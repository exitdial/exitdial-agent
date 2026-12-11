package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"exitdial.com/checker/internal/check"
	"exitdial.com/checker/internal/report"
)

func TestCheckBase(t *testing.T) {
	for _, ok := range []string{"https://exitdial.com", "https://api.example.com/", "http://localhost:8787", "http://127.0.0.1:8787", "http://[::1]:8787"} {
		if err := CheckBase(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"http://exitdial.com", "http://10.0.0.5:8787", "ftp://x", "exitdial.com", "https://user:pw@exitdial.com", ""} {
		if CheckBase(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestRetryAfterIsCapped(t *testing.T) {
	for in, want := range map[string]time.Duration{"": 0, "x": 0, "-5": 0, "30": 30 * time.Second, "86400": 24 * time.Hour, "999999999999": MaxRetryAfter, "99999999999999999999": 0} {
		if got := retryAfter(in); got != want {
			t.Errorf("retryAfter(%q) = %v, want %v", in, got, want)
		}
	}
}

// The API never redirects; a redirect must not be followed with the agent token.
func TestNoRedirectsWithToken(t *testing.T) {
	var leaked bool
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/ingest", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
	})
	mux.HandleFunc("/elsewhere", func(w http.ResponseWriter, r *http.Request) { leaked = r.Header.Get("Authorization") != "" })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := New(srv.URL, "0.0.0", check.Auto)
	_, err := c.Ingest(context.Background(), "ed_secret_token", report.Document{Schema: report.Schema})
	if ae, ok := err.(*Error); !ok || ae.Status != http.StatusTemporaryRedirect {
		t.Fatalf("err = %v", err)
	}
	if leaked {
		t.Fatal("redirect followed with the token")
	}
}

func TestCheckLinks(t *testing.T) {
	c := &Client{Base: "https://exitdial.com"}
	good := ShareResponse{URL: "https://exitdial.com/r/abc", DeleteURL: "https://exitdial.com/api/v1/results/abc?token=t"}
	if err := c.CheckLinks(good); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []ShareResponse{
		{URL: "https://evil.example/r/abc", DeleteURL: good.DeleteURL},
		{URL: good.URL, DeleteURL: "https://exitdial.com.evil.example/api/v1/results/abc"},
		{URL: "http://exitdial.com/r/abc", DeleteURL: good.DeleteURL},
		{URL: good.URL, DeleteURL: "https://exitdial.com/phish?token=t"},
		{URL: "https://user@exitdial.com/r/abc", DeleteURL: good.DeleteURL},
	} {
		if err := c.CheckLinks(bad); err == nil || !strings.Contains(err.Error(), "unexpected") {
			t.Errorf("%+v accepted", bad)
		}
	}
}
