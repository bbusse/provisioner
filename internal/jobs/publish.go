package jobs

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/bbusse/provisioner/internal/store"
)

// provideService is what a host that serves machine files announces on mDNS
const provideService = "_provision._tcp"

func runGit(dir string, args ...string) error {
	out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("git %s: %w: %s", args[0], err, strings.TrimSpace(string(out)))
	}
	return nil
}

// publish commits the machine file of name, or its removal, in the repository
// the machines directory is in and pushes it, when PROVISIONER_PUSH is set.
// The hosts that serve machine files fetch them from that repository, so for
// a new file it then asks them to fetch now. Only that one file is
// committed, whatever else the checkout has
func (j *Jobs) publish(name string) error {
	if !j.S.Push {
		return nil
	}
	dir := j.Store.Machines
	file := filepath.Base(j.Store.SealedPath(name))
	added := store.Exists(j.Store.SealedPath(name))
	what := "Add"
	if !added {
		if j.Git(dir, "ls-files", "--error-unmatch", "--", file) != nil {
			return nil
		}
		what = "Remove"
	}
	if err := j.Git(dir, "add", "-A", "--", file); err != nil {
		return err
	}
	if j.Git(dir, "diff", "--cached", "--quiet", "--", file) != nil {
		if err := j.Git(dir, "commit", "-q", "-m", "machines: "+what+" "+name, "--", file); err != nil {
			return err
		}
	}
	if j.Git(dir, "push", "-q") != nil {
		if err := j.Git(dir, "pull", "-q", "--rebase", "--autostash"); err != nil {
			return err
		}
		if err := j.Git(dir, "push", "-q"); err != nil {
			return err
		}
	}
	j.Log("pushed machines/%s", file)
	if added {
		j.fetchNow(name)
	}
	return nil
}

// fetchNow asks every host that announces provide on mDNS to fetch now, with
// the certificate of name, and trusts the CA name trusts. A host that does
// not take it gets the file when name itself asks, or within 15 minutes
func (j *Jobs) fetchNow(name string) {
	hosts, err := j.ProvideHosts()
	if err != nil {
		j.Log("did not ask for fetch-now: %v", err)
		return
	}
	cert, err := tls.LoadX509KeyPair(j.Store.CertPath(name), j.Store.KeyPath(name))
	if err != nil {
		j.Log("did not ask for fetch-now: %v", err)
		return
	}
	caPEM, err := os.ReadFile(filepath.Join(j.Store.CertDir(name), "ca.pem"))
	if err != nil {
		j.Log("did not ask for fetch-now: %v", err)
		return
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		j.Log("did not ask for fetch-now: the ca.pem of %s holds no certificate", name)
		return
	}
	c := &http.Client{
		Transport: &http.Transport{TLSClientConfig: &tls.Config{
			Certificates: []tls.Certificate{cert}, RootCAs: roots, MinVersion: tls.VersionTLS12,
		}, Proxy: nil},
		Timeout: 10 * time.Second,
	}
	for _, addrs := range hosts {
		var last error
		for _, a := range addrs {
			resp, err := c.Post("https://"+a+"/cgi-bin/fetch-now", "", nil)
			if err != nil {
				last = err
				continue
			}
			resp.Body.Close()
			last = nil
			if resp.StatusCode != http.StatusAccepted {
				last = errors.New(resp.Status)
				continue
			}
			j.Log("asked %s to fetch now", a)
			break
		}
		if last != nil {
			j.Log("could not ask %s to fetch now: %v", strings.Join(addrs, ", "), last)
		}
	}
}

func discoverProvide() ([][]string, error) {
	cmd := exec.Command("mdns-discover", "--output=json", "--timeout=5s")
	cmd.Env = append(os.Environ(), "MDNS_SERVICE_FILTER="+provideService)
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("mdns-discover %s: %w", provideService, err)
	}
	return provideHosts(out)
}

// provideHosts are the addresses of each host that announces provide, IPv4
// first, as fetch on a node prefers it too
func provideHosts(data []byte) ([][]string, error) {
	var entries []struct {
		Instance string `json:"instance"`
		Hostname string `json:"hostname"`
		Address  string `json:"address"`
		Port     int    `json:"port"`
	}
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, fmt.Errorf("mdns-discover %s: %w", provideService, err)
	}
	var names []string
	byHost := map[string][]netip.AddrPort{}
	for _, e := range entries {
		addr, err := netip.ParseAddr(e.Address)
		if err != nil || e.Port <= 0 || e.Port >= 65536 || addr.IsLinkLocalUnicast() || addr.IsLoopback() || addr.IsUnspecified() {
			continue
		}
		host := e.Instance
		if host == "" {
			host = e.Hostname
		}
		ap := netip.AddrPortFrom(addr.Unmap(), uint16(e.Port))
		if !slices.Contains(names, host) {
			names = append(names, host)
		}
		if !slices.Contains(byHost[host], ap) {
			byHost[host] = append(byHost[host], ap)
		}
	}
	slices.Sort(names)
	var hosts [][]string
	for _, h := range names {
		aps := byHost[h]
		slices.SortStableFunc(aps, func(a, b netip.AddrPort) int {
			switch {
			case a.Addr().Is4() == b.Addr().Is4():
				return a.Compare(b)
			case a.Addr().Is4():
				return -1
			}
			return 1
		})
		var addrs []string
		for _, ap := range aps {
			addrs = append(addrs, net.JoinHostPort(ap.Addr().String(), strconv.Itoa(int(ap.Port()))))
		}
		hosts = append(hosts, addrs)
	}
	return hosts, nil
}
