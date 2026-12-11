package main

import (
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/bbusse/provisioner/client"
	"github.com/bbusse/provisioner/internal/api"
	"github.com/bbusse/provisioner/internal/fetch"
	"github.com/bbusse/provisioner/internal/jobs"
	"github.com/bbusse/provisioner/internal/mtls"
	_ "github.com/bbusse/provisioner/internal/opnsense"
	"github.com/bbusse/provisioner/internal/profiles"
	"github.com/bbusse/provisioner/internal/provide"
	"github.com/bbusse/provisioner/internal/settings"
)

const usage = `usage: provisioner api
       provisioner provide [-listen :8443] [-cert FILE] [-key FILE] [-ca FILE] [-dir DIR]
       provisioner fetch USER
       provisioner fetch-profiles [-requested]
       provisioner signer
       provisioner server NAME [SAN...]
       provisioner machine NAME
       provisioner config NAME [-user USER] [-roles ROLE,...] [-timezone ZONE] [-ssh-key KEY]... [-k8s CLUSTER:master|client] [-no-wg]
       provisioner cluster NAME [-endpoint HOST:PORT] [-method mdns|dns] [-pod-cidr CIDR] [-service-cidr CIDR]
                           [-proxy URL] [-no-proxy HOST,...]
       provisioner flux CLUSTER ssh://USER@HOST[:PORT]/PATH
       provisioner secret CLUSTER NAMESPACE/NAME KEY=FILE...
       provisioner secret CLUSTER NAMESPACE/NAME -rm
       provisioner k8s MACHINE CLUSTER master|client
       provisioner k8s export MACHINE
       provisioner k8s deploy MACHINE HOST
       provisioner vm NAME -image IMAGE
       provisioner base IMAGE -on HYPERVISOR
       provisioner node NAME -cluster CLUSTER -on HYPERVISOR -template TEMPLATE -image IMAGE [-owner OWNER] [-taint KEY[=VALUE]:EFFECT]...
       provisioner node NAME -rm [-owner OWNER]
       provisioner nodes [CLUSTER]
       provisioner seal [NAME...]
       provisioner open NAME
       provisioner machines
`

type repeated []string

func (r *repeated) String() string     { return strings.Join(*r, ",") }
func (r *repeated) Set(v string) error { *r = append(*r, v); return nil }

type call struct {
	method string
	path   string
	body   any
	local  func(*jobs.Jobs) error
}

func die(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "provisioner: "+format+"\n", args...)
	os.Exit(1)
}

func parse(cmd string, args []string) (call, error) {
	bad := errors.New(usage)
	switch cmd {
	case "signer":
		if len(args) != 0 {
			return call{}, bad
		}
		return call{"POST", "/v1/signer", nil, func(j *jobs.Jobs) error { return j.Signer() }}, nil
	case "server":
		if len(args) < 1 {
			return call{}, bad
		}
		name, sans := args[0], args[1:]
		return call{"POST", "/v1/servers/" + name, map[string]any{"sans": sans},
			func(j *jobs.Jobs) error { return j.Server(name, sans) }}, nil
	case "machine":
		if len(args) != 1 {
			return call{}, bad
		}
		name := args[0]
		return call{"POST", "/v1/machines/" + name, nil, func(j *jobs.Jobs) error { return j.Machine(name) }}, nil
	case "config":
		if len(args) < 1 {
			return call{}, bad
		}
		o := jobs.ConfigOptions{Name: args[0]}
		fs := flag.NewFlagSet("config", flag.ContinueOnError)
		var roles string
		var keys repeated
		fs.StringVar(&o.User, "user", "", "")
		fs.StringVar(&roles, "roles", "", "")
		fs.StringVar(&o.Timezone, "timezone", "", "")
		fs.Var(&keys, "ssh-key", "")
		fs.StringVar(&o.K8s, "k8s", "", "")
		fs.BoolVar(&o.NoWG, "no-wg", false, "")
		if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
			return call{}, bad
		}
		for _, r := range strings.Split(roles, ",") {
			if r = strings.TrimSpace(r); r != "" {
				o.Roles = append(o.Roles, r)
			}
		}
		o.SSHKeys = keys
		return call{"POST", "/v1/machines/" + o.Name + "/config", o, func(j *jobs.Jobs) error { return j.Config(o) }}, nil
	case "cluster":
		if len(args) < 1 {
			return call{}, bad
		}
		o := jobs.ClusterOptions{Name: args[0]}
		fs := flag.NewFlagSet("cluster", flag.ContinueOnError)
		fs.StringVar(&o.Endpoint, "endpoint", "", "")
		fs.StringVar(&o.Method, "method", "", "")
		fs.StringVar(&o.PodCIDR, "pod-cidr", "", "")
		fs.StringVar(&o.ServiceCIDR, "service-cidr", "", "")
		fs.StringVar(&o.Proxy, "proxy", "", "")
		var noProxy string
		fs.StringVar(&noProxy, "no-proxy", "", "")
		if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
			return call{}, bad
		}
		for _, n := range strings.Split(noProxy, ",") {
			if n = strings.TrimSpace(n); n != "" {
				o.NoProxy = append(o.NoProxy, n)
			}
		}
		return call{"POST", "/v1/clusters/" + o.Name, o, func(j *jobs.Jobs) error { return j.Cluster(o) }}, nil
	case "flux":
		if len(args) != 2 {
			return call{}, bad
		}
		cluster, repo := args[0], args[1]
		return call{"POST", "/v1/clusters/" + cluster + "/flux", map[string]string{"url": repo},
			func(j *jobs.Jobs) error { return j.Flux(cluster, repo) }}, nil
	case "k8s":
		if len(args) != 3 {
			return call{}, bad
		}
		machine, cluster, role := args[0], args[1], args[2]
		return call{"POST", "/v1/machines/" + machine + "/k8s", map[string]string{"cluster": cluster, "role": role},
			func(j *jobs.Jobs) error { return j.K8s(machine, cluster, role) }}, nil
	case "vm":
		if len(args) < 1 {
			return call{}, bad
		}
		name := args[0]
		var image string
		fs := flag.NewFlagSet("vm", flag.ContinueOnError)
		fs.StringVar(&image, "image", "", "")
		if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 || image == "" {
			return call{}, bad
		}
		return call{"POST", "/v1/machines/" + name + "/vm", map[string]string{"image": image},
			func(j *jobs.Jobs) error { return j.VM(name, image) }}, nil
	case "base":
		if len(args) < 1 {
			return call{}, bad
		}
		image := args[0]
		var on string
		fs := flag.NewFlagSet("base", flag.ContinueOnError)
		fs.StringVar(&on, "on", "", "")
		if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 || on == "" {
			return call{}, bad
		}
		return call{"POST", "/v1/hypervisors/" + on + "/base", map[string]string{"image": image},
			func(j *jobs.Jobs) error { return j.Base(image, on) }}, nil
	case "node":
		if len(args) < 2 {
			return call{}, bad
		}
		name := args[0]
		var req client.NodeRequest
		var rm bool
		fs := flag.NewFlagSet("node", flag.ContinueOnError)
		fs.BoolVar(&rm, "rm", false, "")
		fs.StringVar(&req.Owner, "owner", "", "")
		fs.StringVar(&req.Cluster, "cluster", "", "")
		fs.StringVar(&req.Hypervisor, "on", "", "")
		fs.StringVar(&req.Template, "template", "", "")
		fs.StringVar(&req.Image, "image", "", "")
		fs.Var((*repeated)(&req.Taints), "taint", "")
		if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
			return call{}, bad
		}
		if rm {
			owner := req.Owner
			if req.NodeSpec != (client.NodeSpec{Owner: owner}) || len(req.Taints) != 0 {
				return call{}, bad
			}
			return call{"DELETE", "/v1/nodes/" + name + "?" + url.Values{"owner": {owner}}.Encode(), nil, func(j *jobs.Jobs) error { return j.NodeDelete(name, owner) }}, nil
		}
		return call{"POST", "/v1/nodes/" + name, req, func(j *jobs.Jobs) error { return j.NodeCreate(name, req) }}, nil
	case "seal":
		names := args
		return call{"POST", "/v1/seal", map[string]any{"names": names}, func(j *jobs.Jobs) error { return j.Seal(names) }}, nil
	case "open":
		if len(args) != 1 {
			return call{}, bad
		}
		name := args[0]
		return call{"POST", "/v1/machines/" + name + "/open", nil, func(j *jobs.Jobs) error { return j.Open(name) }}, nil
	}
	return call{}, bad
}

func serve() {
	s, err := settings.Load()
	if err != nil {
		die("%v", err)
	}
	if s.TLSCert == "" || s.TLSKey == "" {
		die("set PROVISIONER_TLS_CERT and PROVISIONER_TLS_KEY to the server's certificate and key")
	}
	if len(s.Admins) == 0 {
		die("set PROVISIONER_ADMINS to the CNs of the client certificates that may call the API")
	}
	server := &api.Server{Settings: s, NewJobs: jobs.New, Logger: log.New(os.Stderr, "provisioner: ", log.LstdFlags)}
	tlsConfig, err := server.TLSConfig()
	if err != nil {
		die("%v", err)
	}
	httpServer := &http.Server{
		Addr:              s.Listen,
		Handler:           server.Handler(),
		TLSConfig:         tlsConfig,
		ReadHeaderTimeout: 10 * time.Second,
	}
	server.Logger.Printf("listening on %s for %s, data in %s", s.Listen, strings.Join(s.Admins, ", "), s.CertsDir)
	if err := mtls.Serve(httpServer, server.Logger); err != nil {
		die("%v", err)
	}
}

func main() {
	flag.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	flag.Parse()
	args := flag.Args()
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	switch args[0] {
	// serve is the deprecated and undocumented name of api
	case "api", "serve":
		serve()
		return
	// router is the deprecated and undocumented name of provide
	case "provide", "router":
		provide.Run(args[1:])
		return
	case "fetch":
		user := ""
		if len(args) > 1 {
			user = args[1]
		}
		f := &fetch.Fetcher{Stdout: os.Stdout, Stderr: os.Stderr, Getenv: os.Getenv, Sleep: time.Sleep}
		os.Exit(f.Run(user))
	case "fetch-profiles":
		if len(args) > 1 && args[1] == "-requested" && !fetchRequested() {
			return
		}
		os.Exit(fetchProfiles())
	}

	// Jobs run here on the data in PROVISIONER_DATA, or on the daemon at
	// PROVISIONER_URL when that is set
	url := os.Getenv("PROVISIONER_URL")
	if args[0] == "machines" {
		var machines []api.Machine
		if url == "" {
			machines = localJobs().Store.List()
		} else if err := newClient(url).Do("GET", "/v1/machines", nil, &machines); err != nil {
			die("%v", err)
		}
		for _, d := range machines {
			fmt.Printf("%-24s plain=%t sealed=%t cert=%t\n", d.Name, d.Plain, d.Sealed, d.Cert)
		}
		return
	}

	if args[0] == "nodes" {
		cluster := ""
		if len(args) > 1 {
			cluster = args[1]
		}
		var nodes []client.Node
		var err error
		if url == "" {
			nodes, err = localJobs().Nodes(cluster)
		} else {
			nodes, err = newClient(url).Nodes(cluster)
		}
		if err != nil {
			die("%v", err)
		}
		for _, n := range nodes {
			fmt.Printf("%-24s %-8s cluster=%s on=%s template=%s image=%s owner=%s created=%s\n",
				n.Name, n.State, n.Cluster, n.Hypervisor, n.Template, n.Image, n.Owner, n.Created.Format(time.RFC3339))
		}
		return
	}

	// export and deploy hand out the cluster's keys, which the API never
	// does, so they always run here
	if args[0] == "k8s" && len(args) == 3 && args[1] == "export" {
		if err := localJobs().Export(args[2], os.Stdout); err != nil {
			die("%v", err)
		}
		return
	}
	if args[0] == "k8s" && len(args) == 4 && args[1] == "deploy" {
		if err := localJobs().Deploy(args[2], args[3]); err != nil {
			die("%v", err)
		}
		return
	}

	// secret reads its keys from files here
	if args[0] == "secret" {
		rest := args[1:]
		remove := len(rest) == 3 && rest[2] == "-rm"
		if len(rest) < 3 || (!remove && slices.Contains(rest[2:], "-rm")) {
			fmt.Fprint(os.Stderr, usage)
			os.Exit(2)
		}
		files := rest[2:]
		if remove {
			files = nil
		}
		if err := localJobs().Secret(rest[0], rest[1], files, remove); err != nil {
			die("%v", err)
		}
		return
	}

	c, err := parse(args[0], args[1:])
	if err != nil {
		fmt.Fprint(os.Stderr, err)
		os.Exit(2)
	}
	if url == "" {
		if err := c.local(localJobs()); err != nil {
			die("%v", err)
		}
		return
	}
	remote := newClient(url)
	if args[0] == "vm" || args[0] == "base" || args[0] == "node" {
		remote.HTTP.Timeout = 0
	}
	var resp api.Response
	if err := remote.Do(c.method, c.path, c.body, &resp); err != nil {
		die("%v", err)
	}
	for _, line := range resp.Log {
		fmt.Println(line)
	}
	if resp.Error != "" {
		die("%s", resp.Error)
	}
}

func localJobs() *jobs.Jobs {
	s, err := settings.Load()
	if err != nil {
		die("%v", err)
	}
	return jobs.New(s, func(format string, args ...any) { fmt.Printf(format+"\n", args...) })
}

func fetchProfiles() int {
	f := &profiles.Fetcher{
		Root:   os.Getenv("PROVISION_ROOT"),
		Stderr: os.Stderr,
		Config: func(key string) string {
			out, _ := exec.Command("uci", "-q", "get", "provision.main."+key).Output()
			return strings.TrimSpace(string(out))
		},
		Exec: func(name string, args ...string) error {
			return exec.Command(name, args...).Run()
		},
		Chown: func(path, owner string) error {
			name, group, _ := strings.Cut(owner, ":")
			u, err := user.Lookup(name)
			if err != nil {
				return err
			}
			g, err := user.LookupGroup(group)
			if err != nil {
				return err
			}
			uid, _ := strconv.Atoi(u.Uid)
			gid, _ := strconv.Atoi(g.Gid)
			return os.Chown(path, uid, gid)
		},
		Log: func(msg string) {
			exec.Command("logger", "-t", "fetch-profiles", msg).Run()
		},
		Client: &http.Client{Timeout: 2 * time.Minute},
	}
	return f.Run()
}

// fetchRequested takes the request a client left with provide, if any
func fetchRequested() bool {
	err := os.Remove(os.Getenv("PROVISION_ROOT") + provide.FetchNowFile)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		die("%v", err)
	}
	return err == nil
}

func newClient(url string) *client.Client {
	c, err := client.NewClient(url, os.Getenv("PROVISIONER_CERT"), os.Getenv("PROVISIONER_KEY"), os.Getenv("PROVISIONER_SERVER_CA"))
	if err != nil {
		die("%v", err)
	}
	return c
}
