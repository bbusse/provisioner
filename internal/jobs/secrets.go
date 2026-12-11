package jobs

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/bbusse/provisioner/internal/machinefile"
	"github.com/bbusse/provisioner/internal/store"
)

var reK8sSecrets = regexp.MustCompile(`^\[k8s\.secrets\..+\][ \t]*$`)

func secretsDir(certs, cluster string) string {
	return filepath.Join(certs, "k8s-"+cluster, "secrets")
}

// literal is s as a multi-line literal string, which keeps its bytes as
// they are. One cannot hold three single quotes or control characters but
// tab and newline, nor end in a quote that would run into the closing ones
func literal(s string) (string, error) {
	if strings.Contains(s, "'''") || strings.HasSuffix(s, "'") {
		return "", fmt.Errorf("holds ''' or ends in '")
	}
	for _, r := range s {
		if (r < 0x20 && r != '\t' && r != '\n') || r == 0x7f {
			return "", fmt.Errorf("holds the control character %U", r)
		}
	}
	return "'''\n" + s + "'''", nil
}

// readSecrets are the Secrets of cluster, NAMESPACE/NAME/KEY in its
// secrets directory
func readSecrets(certs, cluster string) ([]machinefile.Secret, error) {
	dir := secretsDir(certs, cluster)
	keys, _ := filepath.Glob(filepath.Join(dir, "*", "*", "*"))
	sort.Strings(keys)
	var secrets []machinefile.Secret
	for _, path := range keys {
		rel, _ := filepath.Rel(dir, path)
		parts := strings.Split(rel, string(filepath.Separator))
		if strings.HasPrefix(parts[2], ".") {
			continue
		}
		value, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		if n := len(secrets); n == 0 || secrets[n-1].Namespace != parts[0] || secrets[n-1].Name != parts[1] {
			secrets = append(secrets, machinefile.Secret{Namespace: parts[0], Name: parts[1]})
		}
		s := &secrets[len(secrets)-1]
		s.Data = append(s.Data, machinefile.SecretKey{Name: parts[2], Value: string(value)})
	}
	return secrets, nil
}

// secretsSection is a [k8s.secrets."NAMESPACE/NAME"] table for each Secret
// of cluster, empty without any
func secretsSection(certs, cluster string) (string, error) {
	secrets, err := readSecrets(certs, cluster)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	for _, s := range secrets {
		if err := machinefile.CheckSecret(s); err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "\n[k8s.secrets.\"%s/%s\"]\n", s.Namespace, s.Name)
		for _, k := range s.Data {
			v, err := literal(k.Value)
			if err != nil {
				return "", fmt.Errorf("%s/%s/%s %w", s.Namespace, s.Name, k.Name, err)
			}
			fmt.Fprintf(&b, "%q = %s\n", k.Name, v)
		}
	}
	return b.String(), nil
}

// Secret makes NAMESPACE/NAME a Secret of cluster with a key for each
// KEY=FILE, replacing what it held, or removes it, and hands the cluster's
// Secrets to its masters. They are read from files here, so it never runs
// through the API
func (j *Jobs) Secret(cluster, ref string, files []string, remove bool) error {
	if err := store.CheckName(cluster); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(j.S.CertsDir, "k8s-"+cluster, "k8s.toml")); err != nil {
		return fmt.Errorf("no cluster %s, run cluster %s", cluster, cluster)
	}
	ns, name, _ := strings.Cut(ref, "/")
	s := machinefile.Secret{Namespace: ns, Name: name}
	for _, f := range files {
		key, path, ok := strings.Cut(f, "=")
		if !ok {
			return fmt.Errorf("not KEY=FILE: %s", f)
		}
		value, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if _, err := literal(string(value)); err != nil {
			return fmt.Errorf("%s %w", path, err)
		}
		s.Data = append(s.Data, machinefile.SecretKey{Name: key, Value: string(value)})
	}
	if err := machinefile.CheckSecretName(ns, name); err != nil {
		return err
	}
	root := secretsDir(j.S.CertsDir, cluster)
	dir := filepath.Join(root, ns, name)
	if remove {
		if _, err := os.Stat(dir); err != nil {
			return fmt.Errorf("cluster %s has no Secret %s", cluster, ref)
		}
	} else if err := machinefile.CheckSecret(s); err != nil {
		return err
	}

	masters, err := j.plainMasters(cluster)
	if err != nil {
		return err
	}
	signer, err := j.Store.Signer()
	if err != nil {
		return err
	}
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	if remove {
		os.Remove(filepath.Dir(dir))
		j.Log("cluster %s has no Secret %s any more, its masters delete it once they have the new machine file", cluster, ref)
	} else {
		if err := store.PrivateDir(root, filepath.Dir(dir), dir); err != nil {
			return err
		}
		for _, k := range s.Data {
			if err := store.WriteFile(filepath.Join(dir, k.Name), []byte(k.Value), 0o600); err != nil {
				return err
			}
		}
		j.Log("Secret %s of cluster %s in %s", ref, cluster, dir)
	}

	section, err := secretsSection(j.S.CertsDir, cluster)
	if err != nil {
		return err
	}
	if err := j.replaceInMasters(masters, signer, reK8sSecrets, section, "the Secrets"); err != nil {
		return err
	}
	if len(masters) == 0 {
		j.Log("cluster %s has no master in %s yet, k8s MACHINE %s master adds the Secrets", cluster, j.Store.Plain, cluster)
	}
	return nil
}
