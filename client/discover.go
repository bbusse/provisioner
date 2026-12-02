package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Service is what a host that runs provisioner api announces on mDNS, with
// the API's port
const Service = "_provision-api._tcp"

type announced struct {
	Instance string `json:"instance"`
	Hostname string `json:"hostname"`
	Address  string `json:"address"`
	Port     int    `json:"port"`
}

// Discover asks mDNS for the API with mdns-discover, as fetch does for
// provide, and answers the URL of the first of its addresses that takes a
// connection
func Discover(timeout time.Duration) (string, error) {
	cmd := exec.Command("mdns-discover", "--output=json", "--timeout="+timeout.String())
	cmd.Env = append(os.Environ(), "MDNS_SERVICE_FILTER="+Service)
	out, err := cmd.Output()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			err = fmt.Errorf("%w: %s", err, strings.TrimSpace(string(exit.Stderr)))
		}
		return "", fmt.Errorf("mdns-discover %s: %w", Service, err)
	}
	addrs, err := addresses(out)
	if err != nil {
		return "", err
	}
	for _, a := range addrs {
		conn, err := net.DialTimeout("tcp", a, 2*time.Second)
		if err == nil {
			conn.Close()
			return "https://" + a, nil
		}
	}
	return "", fmt.Errorf("%s is announced at %s, none takes a connection", Service, strings.Join(addrs, ", "))
}

// addresses are where the one host that announces the API has it. Two
// hosts are an error and not a choice: Each has its own nodes, and a caller
// that goes from one to the other takes the first one's nodes for gone
func addresses(data []byte) ([]string, error) {
	var entries []announced
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, fmt.Errorf("mdns-discover %s: %w", Service, err)
	}
	var hosts, addrs []string
	for _, e := range entries {
		addr, err := netip.ParseAddr(e.Address)
		if err != nil || e.Port <= 0 || e.Port >= 65536 || addr.IsLinkLocalUnicast() || addr.IsLoopback() || addr.IsUnspecified() {
			continue
		}
		host := e.Instance
		if host == "" {
			host = e.Hostname
		}
		if !slices.Contains(hosts, host) {
			hosts = append(hosts, host)
		}
		if a := net.JoinHostPort(addr.Unmap().String(), strconv.Itoa(e.Port)); !slices.Contains(addrs, a) {
			addrs = append(addrs, a)
		}
	}
	switch len(hosts) {
	case 0:
		return nil, fmt.Errorf("nobody announces %s on mDNS", Service)
	case 1:
		slices.Sort(addrs)
		return addrs, nil
	}
	slices.Sort(hosts)
	return nil, fmt.Errorf("more than one host announces %s on mDNS: %s", Service, strings.Join(hosts, ", "))
}
