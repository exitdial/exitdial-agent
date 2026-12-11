package builtin

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"exitdial.com/checker/internal/api"
	"exitdial.com/checker/internal/brand"
	"exitdial.com/checker/internal/check"
	"exitdial.com/checker/internal/plan"
)

// A fake plan service like the real one: a sample without a token (plus the services named in ?only=),
// the full plan with one.
func sampleServer(t *testing.T) (*httptest.Server, func() []string) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	plan.TestKey("t1", pub)
	var mu sync.Mutex
	var seen []string
	svc := func(id, host string) plan.Service {
		return plan.Service{ID: id, Title: id, Category: "streaming", Homepage: "https://" + host + "/", Steps: []plan.Step{{ID: "a", URL: "https://" + host + "/"}}}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Header.Get("Authorization")+"|"+r.URL.RawQuery)
		mu.Unlock()
		if r.Header.Get("Authorization") == "Bearer edk_revoked" {
			w.WriteHeader(http.StatusUnauthorized)
			w.Write([]byte(`{"error":"key_required","message":"This key is not valid (mistyped, revoked, or its account closed). Sign in at https://exitdial.com/signin (a Free account is enough): your install key (edk_…) is on «Add servers»."}`))
			return
		}
		now := time.Now().Unix()
		p := &plan.Plan{V: 1, ID: "t", Issued: now, Expires: now + 86400, Services: []plan.Service{svc("netflix", "www.netflix.com")}}
		if r.Header.Get("Authorization") == "" {
			p.Scope, p.Total = "sample", 2
			if strings.Contains(strings.ToLower(r.URL.Query().Get("only")), "tubi") {
				p.Services = append(p.Services, svc("tubi", "tubitv.com"))
			}
		} else {
			p.Services = append(p.Services, svc("tubi", "tubitv.com"))
		}
		b, err := plan.Seal(p, "t1", priv)
		if err != nil {
			t.Error(err)
		}
		w.Write(b)
	}))
	t.Cleanup(srv.Close)
	return srv, func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), seen...) }
}

func TestLoaderSample(t *testing.T) {
	srv, seen := sampleServer(t)
	a := api.New(srv.URL, "test", check.Auto)
	a.InstallKey = "ik1.0123456789abcdef01.0123456789abcdef"
	dir := t.TempDir()
	load := func(want ...string) *plan.Plan {
		t.Helper()
		p, err := Loader{API: a, Dir: dir, Want: want}.Load(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	if p := load(); p.Scope != "sample" || len(p.Services) != 1 {
		t.Fatalf("first plan: scope %q, %d services", p.Scope, len(p.Services))
	}
	load() // cached
	if p := load("TUBI"); len(p.Services) != 2 {
		t.Fatalf("a wanted service outside the cached sample: %d services", len(p.Services))
	}
	load("tubi") // the new sample holds it: cached
	a.Token = "edk_account"
	if p := load(); p.Scope != "" || len(p.Services) != 2 {
		t.Fatalf("with a key: scope %q, %d services", p.Scope, len(p.Services))
	}
	load("tubi") // a full plan always serves
	want := []string{"|", "|only=TUBI", "Bearer edk_account|"}
	if got := seen(); strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("requests %q, want %q", got, want)
	}
}

func TestSampleNoteAndRefusal(t *testing.T) {
	srv, _ := sampleServer(t)
	a := api.New(srv.URL, "test", check.Auto)
	p, err := Loader{API: a}.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	n := SampleNote(p)
	if !strings.Contains(n, "1 of its 2") || !strings.Contains(n, brand.KeyEnv+"=edk_") || !strings.Contains(n, "/signin") {
		t.Errorf("note: %q", n)
	}
	a.Token = "edk_revoked"
	_, err = Loader{API: a}.Load(context.Background())
	if err == nil || !strings.Contains(err.Error(), "HTTP 401: This key is not valid") || !strings.Contains(err.Error(), "«Add servers»") {
		t.Errorf("refusal: %v, want the service's whole explanation", err)
	}
	a.Token = "edk_account"
	full, _ := Loader{API: a}.Load(context.Background())
	if SampleNote(full) != "" {
		t.Errorf("a full plan has a note: %q", SampleNote(full))
	}
}
