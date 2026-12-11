package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"exitdial.com/checker/internal/api"
	"exitdial.com/checker/internal/brand"
	"exitdial.com/checker/internal/check"
	"exitdial.com/checker/internal/expect"
	"exitdial.com/checker/internal/plan"
	"exitdial.com/checker/internal/remote"
	"exitdial.com/checker/internal/report"
)

// fakeAPI is the service on loopback: a signed two-service plan, whoami, classify (ok for every service whose
// first step answered 200, flagged otherwise) and ingest. The services themselves answer in-process through
// checkTransport, so no test reaches the network.
type fakeAPI struct {
	srv *httptest.Server

	mu         sync.Mutex
	plans      int
	planAuth   []string // per plan request: Authorization|X-Install-Key|query
	classified []api.ClassifyRequest
	classAuth  []string
	posted     *report.Document
	ingestAuth string
	// classifyStatus, when set, is the HTTP status classify answers with (an outage).
	classifyStatus int
	token          string
	// netflixHits counts requests to the fake Netflix (the plan's requests actually made)
	netflixHits int

	// the agent API (cabinet-first setup): enroll answers with enrollToken for enrollKey; config, when set, is the
	// body for a credential (signed with a key the agent trusts); test results are recorded.
	enrollKey   string
	enrollToken string
	enrolled    []api.EnrollRequest
	config      func(cred string) string
	configAuth  []string
	configETags []string
	testResults []string
}

func newFakeAPI(t *testing.T) *fakeAPI {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	plan.TestKey("t1", pub)
	f := &fakeAPI{token: "ed_test_token_ok"}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/plan", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.plans++
		f.planAuth = append(f.planAuth, r.Header.Get("Authorization")+"|"+r.Header.Get("X-Install-Key")+"|"+r.URL.RawQuery)
		f.mu.Unlock()
		now := time.Now().Unix()
		p := &plan.Plan{V: 1, ID: "test", Issued: now, Expires: now + 86400, Services: []plan.Service{
			{ID: "netflix", Title: "Netflix", Category: "streaming", Homepage: "https://www.netflix.com/",
				Steps: []plan.Step{{ID: "orig", URL: "https://www.netflix.com/title/80018499"}}},
			{ID: "dazn", Title: "DAZN", Category: "streaming", Homepage: "https://www.dazn.com/",
				Steps: []plan.Step{{ID: "start", URL: "https://startup.core.indazn.com/misl/v5/Startup"}}},
		}, Profiles: []expect.Profile{
			{Profile: 1, Name: "demo", Version: 1, Title: "Netflix works", Expect: map[string][]string{"netflix": {"ok"}}},
			{Profile: 1, Name: "demo", Version: 2, Expect: map[string][]string{"netflix": {"ok"}, "dazn": {"ok", "partial"}}},
		}}
		b, err := plan.Seal(p, "t1", priv)
		if err != nil {
			t.Error(err)
		}
		w.Write(b)
	})
	mux.HandleFunc("/api/v1/whoami", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"address":"203.0.113.7","version":4,"asn":31898,"org":"Oracle Corporation","country":"DE","city":"Frankfurt","installKey":"ik1.0123456789abcdef01.0123456789abcdef"}`))
	})
	mux.HandleFunc("/api/v1/classify", func(w http.ResponseWriter, r *http.Request) {
		var req api.ClassifyRequest
		json.NewDecoder(r.Body).Decode(&req)
		f.mu.Lock()
		f.classified = append(f.classified, req)
		f.classAuth = append(f.classAuth, r.Header.Get("Authorization")+"|"+r.Header.Get("X-Install-Key"))
		st := f.classifyStatus
		f.mu.Unlock()
		if st != 0 {
			w.WriteHeader(st)
			w.Write([]byte(`{"error":"unavailable","message":"down"}`))
			return
		}
		var out struct {
			Results []check.Result `json:"results"`
		}
		for _, s := range req.Services {
			res := check.Result{ID: s.ID, Status: check.Flagged, Confidence: check.Confirmed, Detail: "Blocked"}
			for _, o := range s.Steps {
				if o.Status == 200 {
					res = check.Result{ID: s.ID, Status: check.OK, Region: "de", Confidence: check.Confirmed, Detail: "Available"}
				}
			}
			out.Results = append(out.Results, res)
		}
		json.NewEncoder(w).Encode(out)
	})
	mux.HandleFunc("/api/v1/ingest", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.ingestAuth = r.Header.Get("Authorization")
		if f.ingestAuth != "Bearer "+f.token {
			w.WriteHeader(401)
			w.Write([]byte(`{"error":"unauthorized","message":"missing or invalid agent token"}`))
			return
		}
		var d report.Document
		json.NewDecoder(r.Body).Decode(&d)
		f.posted = &d
		w.Write([]byte(`{"accepted":true,"services":2,"changes":0}`))
	})
	cpub, cpriv, _ := ed25519.GenerateKey(rand.Reader)
	remote.TestKey(cpub)
	mux.HandleFunc("/api/v1/agent/enroll", func(w http.ResponseWriter, r *http.Request) {
		var req api.EnrollRequest
		json.NewDecoder(r.Body).Decode(&req)
		f.mu.Lock()
		defer f.mu.Unlock()
		f.enrolled = append(f.enrolled, req)
		if req.Key != f.enrollKey || f.enrollKey == "" {
			w.WriteHeader(401)
			w.Write([]byte(`{"error":"invalid_key","message":"this enrollment key is not valid"}`))
			return
		}
		w.WriteHeader(201)
		fmt.Fprintf(w, `{"agentId":"a1","token":%q,"label":%q}`, f.enrollToken, req.Hostname)
	})
	mux.HandleFunc("/api/v1/agent/config", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		cred := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		f.configAuth = append(f.configAuth, cred)
		f.configETags = append(f.configETags, r.Header.Get("If-None-Match"))
		if f.config == nil {
			http.NotFound(w, r)
			return
		}
		body := []byte(f.config(cred))
		etag := fmt.Sprintf(`"%x"`, sha256.Sum256(body))
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(304)
			return
		}
		w.Header().Set("ETag", etag)
		w.Header().Set(remote.SigHeader, base64.StdEncoding.EncodeToString(ed25519.Sign(cpriv, body)))
		w.Header().Set(remote.KeyHeader, remote.KeyID(cpub))
		w.Write(body)
	})
	mux.HandleFunc("/api/v1/agent/test-result", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     string `json:"id"`
			Result struct {
				Status, Confidence, Detail string
			} `json:"result"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		f.mu.Lock()
		f.testResults = append(f.testResults, req.ID+":"+req.Result.Status+":"+r.Header.Get("Authorization"))
		f.mu.Unlock()
		w.Write([]byte(`{"accepted":true}`))
	})
	f.srv = httptest.NewServer(mux) // 127.0.0.1 only
	t.Cleanup(f.srv.Close)

	// the services: Netflix answers, DAZN refuses
	svc := http.NewServeMux()
	svc.HandleFunc("www.netflix.com/", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.netflixHits++
		f.mu.Unlock()
		w.Write([]byte("<title>Netflix</title>"))
	})
	svc.HandleFunc("startup.core.indazn.com/", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(403) })
	// custom checks: shop.example.com answers 200 (resolved to a public documentation-free address)
	svc.HandleFunc("shop.example.com/", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("shop")) })
	old, oldT, oldR := checkTransport, customTransport, customResolve
	checkTransport = check.NewHandlerTransport(svc)
	customTransport = checkTransport
	customResolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
	}
	t.Cleanup(func() { checkTransport, customTransport, customResolve = old, oldT, oldR })

	t.Setenv(brand.APIEnv, f.srv.URL)
	t.Setenv(brand.StateDirEnv, t.TempDir())
	t.Setenv("STATE_DIRECTORY", "")
	t.Setenv(brand.NoLookupEnv, "1")
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	t.Setenv(brand.KeyEnv, "")
	t.Setenv(brand.TokenEnv, "")
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"} {
		t.Setenv(k, "")
	}
	return f
}
