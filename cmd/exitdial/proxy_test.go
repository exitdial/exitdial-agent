package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"exitdial.com/checker/internal/check"
)

// forwardProxy is a plain-HTTP forward proxy on loopback that records the paths it carried.
func forwardProxy(t *testing.T) (*httptest.Server, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !r.URL.IsAbs() {
			http.Error(w, "not a proxy request", 400)
			return
		}
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		out, _ := http.NewRequestWithContext(r.Context(), r.Method, r.URL.String(), r.Body)
		out.Header = r.Header.Clone()
		resp, err := (&http.Transport{Proxy: nil}).RoundTrip(out)
		if err != nil {
			http.Error(w, err.Error(), 502)
			return
		}
		defer resp.Body.Close()
		for k, v := range resp.Header {
			w.Header()[k] = v
		}
		w.WriteHeader(resp.StatusCode)
		io.Copy(w, resp.Body)
	}))
	t.Cleanup(srv.Close)
	return srv, func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), paths...) }
}

func TestCheckThroughProxy(t *testing.T) {
	f := newFakeAPI(t)
	proxy, carried := forwardProxy(t)
	var out, errb bytes.Buffer
	u := strings.Replace(proxy.URL, "http://", "http://user:secret-pass@", 1)
	if code := run([]string{"check", "--proxy", u, "--json", "--no-color"}, &out, &errb); code != 0 {
		t.Fatalf("check --proxy: exit %d\n%s\n%s", code, out.String(), errb.String())
	}
	got := strings.Join(carried(), " ")
	for _, p := range []string{"/api/v1/whoami", "/api/v1/classify"} {
		if !strings.Contains(got, p) {
			t.Errorf("%s did not go through the proxy (carried: %s)", p, got)
		}
	}
	f.mu.Lock()
	n := len(f.classified)
	f.mu.Unlock()
	if n == 0 {
		t.Error("nothing classified")
	}
	if strings.Contains(out.String()+errb.String(), "secret-pass") {
		t.Error("the proxy password was printed")
	}
	if check.ExitProxy() != nil {
		t.Error("the exit proxy outlived the command")
	}
}

func TestProxyFlagErrors(t *testing.T) {
	newFakeAPI(t)
	for _, args := range [][]string{
		{"check", "--proxy", "ftp://h:21"},
		{"check", "--proxy", "socks5://h"},
		{"check", "--proxy", "socks5://h:1080/path"},
		{"check", "--proxy", "socks5://h:1080", "-4"},
		{"agent", "--proxy", "socks5://h:1080", "--reach", "--token", "ed_test_token_ok", "--dry-run"},
		{"agent", "--proxy", "nope", "--token", "ed_test_token_ok", "--dry-run"},
	} {
		var out, errb bytes.Buffer
		if code := run(args, &out, &errb); code != 2 {
			t.Errorf("%v: exit %d, want 2 (%s)", args, code, errb.String())
		}
		check.SetExitProxy(nil)
	}
	var out, errb bytes.Buffer
	if code := run([]string{"agent", "--proxy", "socks5h://u:p@203.0.113.5:1080", "--token", "ed_test_token_ok", "--dry-run"}, &out, &errb); code != 0 {
		t.Errorf("agent --proxy --dry-run: exit %d %s", code, errb.String())
	}
}
