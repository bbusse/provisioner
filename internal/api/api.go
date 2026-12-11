package api

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"path/filepath"
	"runtime/debug"
	"sync"
	"time"

	"github.com/bbusse/provisioner/client"
	"github.com/bbusse/provisioner/internal/jobs"
	"github.com/bbusse/provisioner/internal/mtls"
	"github.com/bbusse/provisioner/internal/settings"
	"github.com/bbusse/provisioner/internal/store"
)

type Response = client.Response

type Machine = store.Machine

type Server struct {
	Settings *settings.Settings
	NewJobs  func(*settings.Settings, func(string, ...any)) *jobs.Jobs
	Logger   *log.Logger
	mu       sync.Mutex
}

func (s *Server) TLSConfig() (*tls.Config, error) {
	caPath := s.Settings.ClientCA
	if caPath == "" {
		caPath = filepath.Join(s.Settings.CertsDir, store.SignerName, "ca.pem")
	}
	return mtls.ServerConfig(s.Settings.TLSCert, s.Settings.TLSKey, caPath)
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "ok\n")
	})
	mux.HandleFunc("GET /v1/machines", s.admin(s.machines))
	mux.HandleFunc("POST /v1/signer", s.job(func(j *jobs.Jobs, r *http.Request, _ []byte) error {
		return j.Signer()
	}))
	mux.HandleFunc("POST /v1/servers/{name}", s.job(func(j *jobs.Jobs, r *http.Request, body []byte) error {
		var req struct {
			SANs []string `json:"sans"`
		}
		if err := decode(body, &req); err != nil {
			return err
		}
		return j.Server(r.PathValue("name"), req.SANs)
	}))
	mux.HandleFunc("POST /v1/machines/{name}", s.job(func(j *jobs.Jobs, r *http.Request, _ []byte) error {
		return j.Machine(r.PathValue("name"))
	}))
	mux.HandleFunc("POST /v1/machines/{name}/config", s.job(func(j *jobs.Jobs, r *http.Request, body []byte) error {
		var o jobs.ConfigOptions
		if err := decode(body, &o); err != nil {
			return err
		}
		o.Name = r.PathValue("name")
		return j.Config(o)
	}))
	mux.HandleFunc("POST /v1/machines/{name}/k8s", s.job(func(j *jobs.Jobs, r *http.Request, body []byte) error {
		var req struct {
			Cluster string `json:"cluster"`
			Role    string `json:"role"`
		}
		if err := decode(body, &req); err != nil {
			return err
		}
		return j.K8s(r.PathValue("name"), req.Cluster, req.Role)
	}))
	mux.HandleFunc("POST /v1/machines/{name}/vm", s.job(func(j *jobs.Jobs, r *http.Request, body []byte) error {
		var req struct {
			Image string `json:"image"`
		}
		if err := decode(body, &req); err != nil {
			return err
		}
		return j.VM(r.PathValue("name"), req.Image)
	}))
	mux.HandleFunc("POST /v1/hypervisors/{name}/base", s.job(func(j *jobs.Jobs, r *http.Request, body []byte) error {
		var req struct {
			Image string `json:"image"`
		}
		if err := decode(body, &req); err != nil {
			return err
		}
		return j.Base(req.Image, r.PathValue("name"))
	}))
	mux.HandleFunc("POST /v1/machines/{name}/open", s.job(func(j *jobs.Jobs, r *http.Request, _ []byte) error {
		return j.Open(r.PathValue("name"))
	}))
	mux.HandleFunc("POST /v1/clusters/{name}", s.job(func(j *jobs.Jobs, r *http.Request, body []byte) error {
		var o jobs.ClusterOptions
		if err := decode(body, &o); err != nil {
			return err
		}
		o.Name = r.PathValue("name")
		return j.Cluster(o)
	}))
	mux.HandleFunc("POST /v1/clusters/{name}/flux", s.job(func(j *jobs.Jobs, r *http.Request, body []byte) error {
		var req struct {
			URL string `json:"url"`
		}
		if err := decode(body, &req); err != nil {
			return err
		}
		return j.Flux(r.PathValue("name"), req.URL)
	}))
	mux.HandleFunc("GET /v1/nodes", s.nodeCaller(s.nodes))
	mux.HandleFunc("GET /v1/nodes/{name}", s.nodeCaller(s.nodes))
	mux.HandleFunc("POST /v1/nodes/{name}", s.nodeCaller(s.locked(func(j *jobs.Jobs, r *http.Request, body []byte) error {
		var req client.NodeRequest
		err := decode(body, &req)
		if err == nil {
			req.Owner, err = caller(r, req.Owner)
		}
		if err != nil {
			return err
		}
		if held := s.held(r); held != "" && req.Cluster != held {
			return badRequest{fmt.Errorf("%s only has the nodes of cluster %s", req.Owner, held)}
		}
		return j.NodeCreate(r.PathValue("name"), req)
	})))
	// A node client needs no holding to its cluster here: It removes only
	// what it made, and it makes nodes of no other cluster
	mux.HandleFunc("DELETE /v1/nodes/{name}", s.nodeCaller(s.locked(func(j *jobs.Jobs, r *http.Request, _ []byte) error {
		owner, err := caller(r, r.URL.Query().Get("owner"))
		if err != nil {
			return err
		}
		return j.NodeDelete(r.PathValue("name"), owner)
	})))
	mux.HandleFunc("POST /v1/seal", s.job(func(j *jobs.Jobs, r *http.Request, body []byte) error {
		var req struct {
			Names []string `json:"names"`
		}
		if err := decode(body, &req); err != nil {
			return err
		}
		return j.Seal(req.Names)
	}))
	return mux
}

type badRequest struct{ error }

type panicked struct{ error }

func decode(body []byte, v any) error {
	if len(bytes.TrimSpace(body)) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return badRequest{fmt.Errorf("bad request: %w", err)}
	}
	return nil
}

func status(err error) int {
	var bad badRequest
	var crash panicked
	switch {
	case err == nil:
		return http.StatusOK
	case errors.As(err, &bad):
		return http.StatusBadRequest
	case errors.As(err, &crash):
		return http.StatusInternalServerError
	case errors.Is(err, jobs.ErrNotFound):
		return http.StatusNotFound
	}
	return http.StatusUnprocessableEntity
}

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

// caller is the owner a nodes request acts as: The CN of its certificate,
// which no request can choose. One that names an owner must name that
func caller(r *http.Request, named string) (string, error) {
	cn := mtls.ClientCN(r)
	if named != "" && named != cn {
		return "", badRequest{fmt.Errorf("the owner is the caller, %s, not %s", cn, named)}
	}
	return cn, nil
}

func (s *Server) allow(allowed func(*http.Request) bool, refusal string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !allowed(r) {
			cn := mtls.ClientCN(r)
			s.Logger.Printf("refused %q: %s %s", cn, r.Method, r.URL.Path)
			reply(w, http.StatusForbidden, Response{Error: refusal})
			return
		}
		next(w, r)
	}
}

func (s *Server) admin(next http.HandlerFunc) http.HandlerFunc {
	return s.allow(mtls.Allowed(s.Settings.Admins), "not an admin", next)
}

// nodeCaller is for the nodes API, which the node clients may call as well
// as the admins. Holding a node client to its cluster is the handler's part
func (s *Server) nodeCaller(next http.HandlerFunc) http.HandlerFunc {
	admin := mtls.Allowed(s.Settings.Admins)
	return s.allow(func(r *http.Request) bool {
		return admin(r) || s.held(r) != ""
	}, "neither an admin nor a node client", next)
}

// held is the cluster a node client's requests are held to, none for an admin
func (s *Server) held(r *http.Request) string {
	return s.Settings.NodeClients[mtls.ClientCN(r)]
}

func (s *Server) job(run func(*jobs.Jobs, *http.Request, []byte) error) http.HandlerFunc {
	return s.admin(s.locked(run))
}

// locked runs one job at a time. One that panics answers with that and
// gives the lock back, or every job after it would wait for good
func (s *Server) locked(run func(*jobs.Jobs, *http.Request, []byte) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			reply(w, http.StatusBadRequest, Response{Error: err.Error()})
			return
		}
		var resp Response
		var started time.Time
		err = func() (err error) {
			s.mu.Lock()
			defer s.mu.Unlock()
			started = time.Now()
			defer func() {
				if p := recover(); p != nil {
					s.Logger.Printf("%s %s panicked: %v\n%s", r.Method, r.URL.Path, p, debug.Stack())
					err = panicked{fmt.Errorf("panic: %v", p)}
				}
			}()
			j := s.NewJobs(s.Settings, func(format string, args ...any) {
				resp.Log = append(resp.Log, fmt.Sprintf(format, args...))
			})
			return run(j, r, body)
		}()
		if err != nil {
			resp.Error = err.Error()
		}
		s.Logger.Printf("%s %s %s: %d in %s", mtls.ClientCN(r), r.Method, r.URL.Path, status(err), time.Since(started).Round(time.Millisecond))
		reply(w, status(err), resp)
	}
}

func (s *Server) machines(w http.ResponseWriter, r *http.Request) {
	st := &store.Store{Certs: s.Settings.CertsDir, Plain: s.Settings.PlainDir, Machines: s.Settings.MachinesDir}
	reply(w, http.StatusOK, st.List())
}

// nodes answers without the jobs' lock: It only reads the hypervisors, and
// making a node holds the lock for minutes. A node client sees the nodes of
// its cluster, the others are not there for it
func (s *Server) nodes(w http.ResponseWriter, r *http.Request) {
	j := s.NewJobs(s.Settings, func(string, ...any) {})
	held := s.held(r)
	var out any
	var err error
	if name := r.PathValue("name"); name != "" {
		var n *client.Node
		if n, err = j.Node(name); err == nil && held != "" && n.Cluster != held {
			err = fmt.Errorf("node %s: %w", name, jobs.ErrNotFound)
		}
		out = n
	} else {
		cluster := r.URL.Query().Get("cluster")
		if held != "" && cluster != "" && cluster != held {
			reply(w, http.StatusBadRequest, Response{Error: fmt.Sprintf("%s only has the nodes of cluster %s", mtls.ClientCN(r), held)})
			return
		}
		if held != "" {
			cluster = held
		}
		out, err = j.Nodes(cluster)
	}
	if err != nil {
		reply(w, status(err), Response{Error: err.Error()})
		return
	}
	reply(w, http.StatusOK, out)
}
