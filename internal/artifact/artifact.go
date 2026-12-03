package artifact

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

// Source is a repository's GitHub Actions artifacts
type Source struct {
	API    string
	Token  string
	Client *http.Client
}

type Artifact struct {
	ID      int64     `json:"id"`
	Name    string    `json:"name"`
	Size    int64     `json:"size_in_bytes"`
	Expired bool      `json:"expired"`
	Created time.Time `json:"created_at"`
	URL     string    `json:"archive_download_url"`
	Run     struct {
		ID int64 `json:"id"`
	} `json:"workflow_run"`
}

// Parse takes https://github.com/OWNER/REPO/actions
func Parse(source, token string) (*Source, error) {
	u, err := url.Parse(source)
	if err != nil {
		return nil, err
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if u.Scheme != "https" || u.Host != "github.com" || len(parts) != 3 || parts[2] != "actions" {
		return nil, fmt.Errorf("not https://github.com/OWNER/REPO/actions: %s", source)
	}
	if token == "" {
		return nil, errors.New("downloading GitHub Actions artifacts needs a token")
	}
	return &Source{
		API:    "https://api.github.com/repos/" + parts[0] + "/" + parts[1],
		Token:  token,
		Client: http.DefaultClient,
	}, nil
}

func (s *Source) request(rawURL string) (*http.Request, error) {
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Authorization", "Bearer "+s.Token)
	return req, nil
}

func (s *Source) get(rawURL string) (*http.Response, error) {
	req, err := s.request(rawURL)
	if err != nil {
		return nil, err
	}
	resp, err := s.Client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		resp.Body.Close()
		return nil, fmt.Errorf("%s: %s %s", rawURL, resp.Status, bytes.TrimSpace(msg))
	}
	return resp, nil
}

// Latest is the newest artifact called name that has not expired
func (s *Source) Latest(name string) (*Artifact, error) {
	resp, err := s.get(s.API + "/actions/artifacts?per_page=100&name=" + url.QueryEscape(name))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var list struct {
		Artifacts []Artifact `json:"artifacts"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		return nil, fmt.Errorf("%s: %w", s.API, err)
	}
	var latest *Artifact
	for i, a := range list.Artifacts {
		if a.Name == name && !a.Expired && (latest == nil || a.Created.After(latest.Created)) {
			latest = &list.Artifacts[i]
		}
	}
	if latest == nil {
		return nil, fmt.Errorf("%s has no artifact %s", s.API, name)
	}
	return latest, nil
}

// Link is where a downloads from without the token. GitHub signs it for
// about a minute, so it is for whoever fetches a right away
func (s *Source) Link(a *Artifact) (string, error) {
	req, err := s.request(a.URL)
	if err != nil {
		return "", err
	}
	c := *s.Client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := c.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	to, err := resp.Location()
	if resp.StatusCode != http.StatusFound || err != nil {
		return "", fmt.Errorf("%s: %s, not the redirect to the download", a.URL, resp.Status)
	}
	return to.String(), nil
}

// Fetch downloads a to dir and unpacks the one file in it, whose path it
// returns. The zip is removed
func (s *Source) Fetch(a *Artifact, dir string) (string, error) {
	zipPath := filepath.Join(dir, a.Name+".zip")
	if err := s.download(a.URL, zipPath); err != nil {
		os.Remove(zipPath)
		return "", err
	}
	defer os.Remove(zipPath)
	r, err := zip.OpenReader(zipPath)
	if err != nil {
		return "", fmt.Errorf("%s: %w", a.Name, err)
	}
	defer r.Close()
	if len(r.File) != 1 || r.File[0].FileInfo().IsDir() {
		return "", fmt.Errorf("%s holds %d files, not one", a.Name, len(r.File))
	}
	out := filepath.Join(dir, path.Base(r.File[0].Name))
	if err := unpack(r.File[0], out); err != nil {
		os.Remove(out)
		return "", fmt.Errorf("%s: %w", a.Name, err)
	}
	return out, nil
}

func (s *Source) download(rawURL, dest string) error {
	resp, err := s.get(rawURL)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	f, err := os.Create(dest)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, resp.Body); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

const block = 1 << 16

// unpack writes f to out, leaving holes where a disk image is zero
func unpack(f *zip.File, out string) error {
	in, err := f.Open()
	if err != nil {
		return err
	}
	defer in.Close()
	w, err := os.Create(out)
	if err != nil {
		return err
	}
	defer w.Close()
	buf := make([]byte, block)
	zero := make([]byte, block)
	var size int64
	for {
		n, rerr := io.ReadFull(in, buf)
		if n > 0 {
			var werr error
			if bytes.Equal(buf[:n], zero[:n]) {
				_, werr = w.Seek(int64(n), io.SeekCurrent)
			} else {
				_, werr = w.Write(buf[:n])
			}
			if werr != nil {
				return werr
			}
			size += int64(n)
		}
		if rerr == io.EOF || rerr == io.ErrUnexpectedEOF {
			break
		}
		if rerr != nil {
			return rerr
		}
	}
	if err := w.Truncate(size); err != nil {
		return err
	}
	return w.Close()
}
