package fetch

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

// waitServer answers the machine's file only from the given GET on, and takes
// requests to fetch now when fetchNow is set
func waitServer(t *testing.T, from int, fetchNow bool) (*httptest.Server, *int, *int) {
	t.Helper()
	gets, posts := 0, 0
	mux := http.NewServeMux()
	mux.HandleFunc("GET /cgi-bin/provision", func(w http.ResponseWriter, r *http.Request) {
		gets++
		if gets >= from {
			io.WriteString(w, "file")
		}
	})
	if fetchNow {
		mux.HandleFunc("POST /cgi-bin/fetch-now", func(w http.ResponseWriter, r *http.Request) {
			posts++
			w.WriteHeader(http.StatusAccepted)
		})
	}
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	return srv, &gets, &posts
}

func waitFetcher(limit int, slept *int) *Fetcher {
	return &Fetcher{
		Stdout: io.Discard,
		Stderr: io.Discard,
		Getenv: func(k string) string {
			if k == "PROVISION_FILE_WAIT" && limit >= 0 {
				return strconv.Itoa(limit)
			}
			return ""
		},
		Sleep: func(time.Duration) { *slept++ },
	}
}

func TestWaitGetsTheFileOnceItIsThere(t *testing.T) {
	srv, gets, posts := waitServer(t, 3, true)
	slept := 0
	body, err := waitFetcher(-1, &slept).wait(srv.Client(), srv.URL)
	if err != nil || string(body) != "file" {
		t.Fatalf("got %q, %v", body, err)
	}
	if *posts != 1 || *gets != 3 || slept != 3 {
		t.Errorf("%d requests to fetch now, %d GETs, slept %d times, want 1, 3, 3", *posts, *gets, slept)
	}
}

func TestWaitGivesUp(t *testing.T) {
	srv, gets, _ := waitServer(t, 100, true)
	slept := 0
	body, err := waitFetcher(45, &slept).wait(srv.Client(), srv.URL)
	if err != nil || len(body) != 0 {
		t.Fatalf("got %q, %v", body, err)
	}
	if *gets != 3 {
		t.Errorf("%d GETs in 45s, want 3", *gets)
	}
}

func TestWaitNotWhereItIsNoUse(t *testing.T) {
	for name, c := range map[string]struct {
		limit    int
		fetchNow bool
	}{
		"server without fetch-now": {-1, false},
		"PROVISION_FILE_WAIT=0":    {0, true},
	} {
		t.Run(name, func(t *testing.T) {
			srv, gets, posts := waitServer(t, 1, c.fetchNow)
			slept := 0
			body, err := waitFetcher(c.limit, &slept).wait(srv.Client(), srv.URL)
			if err != nil || len(body) != 0 || *gets != 0 || slept != 0 {
				t.Errorf("got %q, %v after %d GETs, slept %d times", body, err, *gets, slept)
			}
			if c.limit == 0 && *posts != 0 {
				t.Error("asked to fetch now")
			}
		})
	}
}
