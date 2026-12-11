package settings

import (
	"bufio"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

type Settings struct {
	CA           string
	Env          Env
	CAName       string
	CertDays     int
	KeyType      string
	WGInstance   string
	WGKeepalive  int
	K8sParentCA  string
	K8sParentDir string
	K8sCADays    int
	CertsDir     string
	RootHash     string
	NTP          []string
	PlainDir     string
	MachinesDir  string
	Push         bool
	Listen       string
	TLSCert      string
	TLSKey       string
	ClientCA     string
	Admins       []string
	NodeClients  map[string]string
	VMSource     string
	GitHubToken  string
	Libvirt      string
	LibvirtCert  string
	LibvirtKey   string
	LibvirtCA    string
	LibvirtPool  string
	LibvirtSSH   map[string]string
	LibvirtDir   string
	Hypervisors  map[string]Hypervisor
	Tmp          string
}

// Hypervisor is a libvirtd nodes run on, at its TLS address with its driver
type Hypervisor struct {
	Addr   string
	Driver string
}

// hypervisors reads NAME=DRIVER+tls://HOST:PORT/system entries
func hypervisors(entries []string) (map[string]Hypervisor, error) {
	out := map[string]Hypervisor{}
	for _, e := range entries {
		name, uri, _ := strings.Cut(e, "=")
		u, err := url.Parse(uri)
		if err != nil {
			u = &url.URL{}
		}
		driver, transport, _ := strings.Cut(u.Scheme, "+")
		if name == "" || driver == "" || transport != "tls" || u.Port() == "" {
			return nil, fmt.Errorf("PROVISIONER_HYPERVISORS: not NAME=DRIVER+tls://HOST:PORT/system: %s", e)
		}
		out[name] = Hypervisor{Addr: u.Host, Driver: driver}
	}
	return out, nil
}

// libvirtSSH reads HOST:PORT=DESTINATION entries: Where ssh reaches the host
// of the libvirtd at HOST:PORT, which then fetches disk images by itself
func libvirtSSH(entries []string) (map[string]string, error) {
	out := map[string]string{}
	for _, e := range entries {
		addr, dest, _ := strings.Cut(e, "=")
		if addr == "" || dest == "" {
			return nil, fmt.Errorf("PROVISIONER_LIBVIRT_SSH: not HOST:PORT=DESTINATION: %s", e)
		}
		out[addr] = dest
	}
	return out, nil
}

// nodeClients reads CN=CLUSTER entries: Client certificates that may call
// the nodes API and nothing else, each for the nodes of one cluster
func nodeClients(entries, admins []string) (map[string]string, error) {
	out := map[string]string{}
	for _, e := range entries {
		cn, cluster, _ := strings.Cut(e, "=")
		if cn == "" || cluster == "" || out[cn] != "" || slices.Contains(admins, cn) {
			return nil, fmt.Errorf("PROVISIONER_NODE_CLIENTS: not CN=CLUSTER, there twice, or an admin: %s", e)
		}
		out[cn] = cluster
	}
	return out, nil
}

func readEnvFile(path string, env Env) error {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && value[len(value)-1] == value[0] {
			value = value[1 : len(value)-1]
		}
		env[strings.TrimSpace(key)] = os.Expand(value, func(name string) string {
			if v, ok := env[name]; ok {
				return v
			}
			return os.Getenv(name)
		})
	}
	return scanner.Err()
}

type Env map[string]string

func ReadEnv(defaultFile string) (Env, error) {
	env := Env{}
	envFile, ok := os.LookupEnv("PROVISIONER_ENV")
	if !ok {
		envFile, ok = os.LookupEnv("CFG_PROVISION_ENV")
	}
	if !ok {
		envFile = defaultFile
	}
	if envFile != "" {
		if err := readEnvFile(envFile, env); err != nil {
			return nil, err
		}
	}
	return env, nil
}

func ReadFile(path string) (Env, error) {
	env := Env{}
	if err := readEnvFile(path, env); err != nil {
		return nil, err
	}
	return env, nil
}

func (env Env) Lookup(key string) (string, bool) {
	if v, ok := os.LookupEnv(key); ok {
		return v, true
	}
	v, ok := env[key]
	return v, ok
}

func (env Env) Get(key, def string) string {
	if v, ok := env.Lookup(key); ok && v != "" {
		return v
	}
	return def
}

func (env Env) Number(key string, def int) int {
	if n, err := strconv.Atoi(env.Get(key, "")); err == nil {
		return n
	}
	return def
}

func (env Env) List(key string) []string {
	var out []string
	for _, item := range strings.Split(env.Get(key, ""), ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

func Load() (*Settings, error) {
	env, err := ReadEnv("")
	if err != nil {
		return nil, err
	}
	data := env.Get("PROVISIONER_DATA", ".")
	certs := env.Get("CFG_PROVISION_CERTS", filepath.Join(data, "certs"))
	hosts, err := hypervisors(env.List("PROVISIONER_HYPERVISORS"))
	if err != nil {
		return nil, err
	}
	ssh, err := libvirtSSH(env.List("PROVISIONER_LIBVIRT_SSH"))
	if err != nil {
		return nil, err
	}
	admins := env.List("PROVISIONER_ADMINS")
	clients, err := nodeClients(env.List("PROVISIONER_NODE_CLIENTS"), admins)
	if err != nil {
		return nil, err
	}
	push, err := strconv.ParseBool(env.Get("PROVISIONER_PUSH", "false"))
	if err != nil {
		return nil, fmt.Errorf("PROVISIONER_PUSH: %w", err)
	}
	return &Settings{
		CA:           env.Get("PROVISIONER_CA", ""),
		Env:          env,
		CAName:       env.Get("CA_NAME", "e2m-hqb"),
		CertDays:     env.Number("CERT_DAYS", 397),
		KeyType:      env.Get("KEY_TYPE", "ec"),
		WGInstance:   env.Get("WG_INSTANCE", "e2m"),
		WGKeepalive:  env.Number("WG_KEEPALIVE", 25),
		K8sParentCA:  env.Get("K8S_PARENT_CA", "e2m-0"),
		K8sParentDir: env.Get("K8S_PARENT_DIR", ""),
		K8sCADays:    env.Number("K8S_CA_DAYS", 3650),
		CertsDir:     certs,
		RootHash:     env.Get("ROOT_PASSWORD_HASH_FILE", filepath.Join(certs, "root.hash")),
		NTP:          env.List("PROVISIONER_NTP_SERVERS"),
		PlainDir:     env.Get("CFG_PROVISION_PLAIN", filepath.Join(data, "plain")),
		MachinesDir:  env.Get("CFG_PROVISION_MACHINES", filepath.Join(data, "machines")),
		Push:         push,
		Listen:       env.Get("PROVISIONER_LISTEN", ":8444"),
		TLSCert:      env.Get("PROVISIONER_TLS_CERT", ""),
		TLSKey:       env.Get("PROVISIONER_TLS_KEY", ""),
		ClientCA:     env.Get("PROVISIONER_CLIENT_CA", ""),
		Admins:       admins,
		NodeClients:  clients,
		VMSource:     env.Get("PROVISIONER_VM_SOURCE", "https://github.com/bbusse/gentoo-build/actions"),
		GitHubToken:  env.Get("PROVISIONER_GITHUB_TOKEN_FILE", "/config/github.token"),
		Libvirt:      env.Get("PROVISIONER_LIBVIRT", "sohae.e2m:16514"),
		LibvirtCert:  env.Get("PROVISIONER_LIBVIRT_CERT", "/config/libvirt.pem"),
		LibvirtKey:   env.Get("PROVISIONER_LIBVIRT_KEY", "/config/libvirt.key"),
		LibvirtCA:    env.Get("PROVISIONER_LIBVIRT_CA", "/config/ca.pem"),
		LibvirtPool:  env.Get("PROVISIONER_LIBVIRT_POOL", "default"),
		LibvirtSSH:   ssh,
		LibvirtDir:   filepath.Join(data, "libvirt"),
		Hypervisors:  hosts,
		Tmp:          env.Get("PROVISIONER_TMP", os.TempDir()),
	}, nil
}
