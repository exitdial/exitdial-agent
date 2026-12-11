package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"exitdial.com/checker/internal/brand"
	"exitdial.com/checker/internal/check"
	"exitdial.com/checker/internal/report"
)

func TestWhoamiAndShare(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/whoami", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"address":"203.0.113.7","version":4,"asn":24940,"org":"Hetzner","country":"DE","city":"Falkenstein"}`))
	})
	mux.HandleFunc("/api/v1/results", func(w http.ResponseWriter, r *http.Request) {
		var d report.Document
		if err := json.NewDecoder(r.Body).Decode(&d); err != nil || d.Schema != report.Schema {
			http.Error(w, "bad", 400)
			return
		}
		w.Write([]byte(`{"id":"abc","url":"https://x/r/abc","deleteUrl":"https://x/d/abc?token=t"}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := New(srv.URL+"/", "0.1.0", check.Auto)
	ip, err := c.Whoami(context.Background())
	if err != nil || ip.ASN != 24940 || ip.Country != "DE" {
		t.Fatalf("whoami: %+v %v", ip, err)
	}
	doc := report.New("0.1.0", testNow, 5, ip, nil)
	r, err := c.Share(context.Background(), doc)
	if err != nil || r.URL == "" || r.DeleteURL == "" {
		t.Fatalf("share: %+v %v", r, err)
	}
	if _, err := New(srv.URL+"/nope", "0", check.Auto).Whoami(context.Background()); err == nil {
		t.Fatal("expected error on 404")
	}
}

func TestIngest(t *testing.T) {
	var gotAuth string
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/ingest", func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		var d report.Document
		if err := json.NewDecoder(r.Body).Decode(&d); err != nil || d.Schema != report.Schema {
			http.Error(w, "bad", 400)
			return
		}
		switch gotAuth {
		case "Bearer ed_good":
			w.Write([]byte(`{"accepted":true,"services":29,"changes":1}`))
		case "Bearer ed_soon":
			w.Header().Set("Retry-After", "120")
			w.WriteHeader(429)
			w.Write([]byte(`{"error":"too_soon","message":"the free plan allows one run per 60 minutes per IP"}`))
		default:
			w.WriteHeader(401)
			w.Write([]byte(`{"error":"unauthorized","message":"missing or invalid agent token"}`))
		}
	})
	srv := httptest.NewServer(mux) // binds 127.0.0.1
	defer srv.Close()
	c := New(srv.URL, "0.2.0", check.Auto)
	doc := report.New("0.2.0", testNow, 5, report.IP{Address: "203.0.113.7"}, nil)
	r, err := c.Ingest(context.Background(), "ed_good", doc)
	if err != nil || !r.Accepted || r.Services != 29 || r.Changes != 1 || gotAuth != "Bearer ed_good" {
		t.Fatalf("ok: %+v %v", r, err)
	}
	_, err = c.Ingest(context.Background(), "ed_soon", doc)
	var ae *Error
	if !errors.As(err, &ae) || ae.Status != 429 || ae.Code != "too_soon" || ae.RetryAfter != 2*time.Minute {
		t.Fatalf("429: %#v", err)
	}
	_, err = c.Ingest(context.Background(), "ed_secret_value", doc)
	if !errors.As(err, &ae) || ae.Status != 401 || ae.Code != "unauthorized" || strings.Contains(err.Error(), "ed_secret_value") {
		t.Fatalf("401: %v", err)
	}
}

func TestUserAgentMode(t *testing.T) {
	var got []string
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/whoami", func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.UserAgent())
		w.Write([]byte(`{"address":"203.0.113.7","version":4}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	for _, mode := range []string{"", ModeAgent, ModeLab} {
		c := New(srv.URL, "0.2.4", check.Auto)
		c.Mode = mode
		if _, err := c.Whoami(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	n := brand.Name + "/0.2.4 "
	if len(got) != 3 || !strings.HasPrefix(got[0], n+"(+") || !strings.HasPrefix(got[1], n+"agent (+") || !strings.HasPrefix(got[2], n+"lab (+") {
		t.Fatalf("user agents: %q", got)
	}
}

// EXITDIAL_LAB=1 (our lab and test servers) turns every mode into "lab", so the cloud never counts them as users.
func TestUserAgentLabEnv(t *testing.T) {
	t.Setenv(brand.LabEnv, "1")
	for _, mode := range []string{"", ModeAgent, ModeExporter} {
		c := New("https://example.invalid", "0.3.1", check.Auto)
		c.Mode = mode
		if got, want := c.UserAgent(), brand.Name+"/0.3.1 lab (+"+brand.Homepage+")"; got != want {
			t.Fatalf("mode %q: %q, want %q", mode, got, want)
		}
	}
}

// The config answer carries the server's Date (AGENT-CONFIG §5.1), on 304 too.
func TestAgentConfigDate(t *testing.T) {
	date := time.Unix(1_765_000_000, 0).UTC()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/agent/config", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Date", date.Format(http.TimeFormat))
		if r.Header.Get("If-None-Match") != "" {
			w.WriteHeader(304)
			return
		}
		w.Write([]byte(`{}`))
	})
	srv := httptest.NewServer(mux) // binds 127.0.0.1
	defer srv.Close()
	c := New(srv.URL+"/", "0.1.0", check.Auto)
	for _, etag := range []string{"", `"e1"`} {
		st, r, err := c.AgentConfig(context.Background(), "eda_x", etag)
		if err != nil || r.Date != date.Unix() || (etag == "") != (st == 200) {
			t.Fatalf("etag %q: %d %+v %v", etag, st, r, err)
		}
	}
}
