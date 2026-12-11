package engine

// Cabinet (remote) checks: secrets only for origins granted on this machine, public targets
// only, and no secret header across a redirect to another origin.

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"sync"
	"testing"

	"exitdial.com/checker/internal/check"
	"exitdial.com/checker/internal/report"
)

type denial struct{ check, name, origin string }

func runRemote(t *testing.T, js string, h http.HandlerFunc, env map[string]string, allowPrivate bool, private ...string) (report.CustomResult, []denial, int) {
	t.Helper()
	defs, err := Parse([]byte(js))
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var denied []denial
	requests := 0
	counting := func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests++
		mu.Unlock()
		h(w, r)
	}
	read := map[string]int{}
	res := Run(context.Background(), Remote(defs), Options{
		IPCountry:    "DE",
		AllowPrivate: allowPrivate,
		Getenv: func(k string) string {
			mu.Lock()
			read[k]++
			mu.Unlock()
			return env[k]
		},
		Resolve:   fakeDNS(private...),
		Transport: check.NewHandlerTransport(http.HandlerFunc(counting)),
		SecretDenied: func(c, n, o string) {
			mu.Lock()
			denied = append(denied, denial{c, n, o})
			mu.Unlock()
		},
	})
	// a refused check never reads the secret itself, only its grant
	for _, d := range denied {
		if read[d.name] > 0 {
			t.Errorf("secret %s was read for a check that was not granted", d.name)
		}
	}
	return res[0], denied, requests
}

func TestRemoteSecretNeedsOriginGrant(t *testing.T) {
	var got string
	h := func(w http.ResponseWriter, r *http.Request) { got = r.Header.Get("Authorization"); fmt.Fprint(w, "ok") }
	js := def(`{"url":"https://api.billing.example/v1/ping","headers":{"Authorization":"Bearer ${env:EXITDIAL_RULE_BILLING}"}}`, "")

	cases := []struct {
		name   string
		grant  string
		run    bool
		origin string
	}{
		{"no grant", "", false, "https://api.billing.example"},
		{"exact origin", "https://api.billing.example", true, ""},
		{"trailing slash", "https://api.billing.example/", true, ""},
		{"in a list", "https://other.example, https://api.billing.example", true, ""},
		{"explicit default port", "https://api.billing.example:443", true, ""},
		{"case and dot", "https://API.Billing.Example.", true, ""},
		{"other port", "https://api.billing.example:8443", false, "https://api.billing.example"},
		{"other scheme", "http://api.billing.example", false, "https://api.billing.example"},
		{"parent domain", "https://billing.example", false, "https://api.billing.example"},
		{"bare host", "api.billing.example", false, "https://api.billing.example"},
		{"with a path", "https://api.billing.example/v1", false, "https://api.billing.example"},
		{"wildcard", "https://*.billing.example", false, "https://api.billing.example"},
	}
	for _, c := range cases {
		got = ""
		env := map[string]string{"EXITDIAL_RULE_BILLING": "s3cret"}
		if c.grant != "" {
			env["EXITDIAL_RULE_BILLING_ORIGINS"] = c.grant
		}
		r, denied, n := runRemote(t, js, h, env, false)
		if c.run {
			if r.Status != check.OK || got != "Bearer s3cret" || len(denied) != 0 {
				t.Errorf("%s: %s %q got=%q denied=%v", c.name, r.Status, r.Detail, got, denied)
			}
			continue
		}
		if r.Status != check.Unknown || r.Detail != "not run: secret not granted for this host" || n != 0 || got != "" {
			t.Errorf("%s: %s %q requests=%d got=%q", c.name, r.Status, r.Detail, n, got)
		}
		if len(denied) != 1 || denied[0] != (denial{"c1", "EXITDIAL_RULE_BILLING", c.origin}) {
			t.Errorf("%s: denied %v", c.name, denied)
		}
	}
}

// Every variable a remote check reads needs its own grant.
func TestRemoteEveryVariableGranted(t *testing.T) {
	h := func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "ok") }
	js := def(`{"url":"https://api.billing.example/","headers":{"X-A":"${env:EXITDIAL_RULE_A}","X-B":"${env:EXITDIAL_RULE_B}"}}`, "")
	env := map[string]string{"EXITDIAL_RULE_A": "a", "EXITDIAL_RULE_B": "b", "EXITDIAL_RULE_A_ORIGINS": "https://api.billing.example"}
	r, denied, n := runRemote(t, js, h, env, false)
	if r.Status != check.Unknown || n != 0 || len(denied) != 1 || denied[0].name != "EXITDIAL_RULE_B" {
		t.Fatalf("%s %q requests=%d denied=%v", r.Status, r.Detail, n, denied)
	}
	env["EXITDIAL_RULE_B_ORIGINS"] = "https://api.billing.example"
	if r, _, _ := runRemote(t, js, h, env, false); r.Status != check.OK {
		t.Fatalf("both granted: %s %q", r.Status, r.Detail)
	}
}

// A local rules-file check keeps today's behaviour: no grant needed, --allow-private-targets applies.
func TestLocalChecksUnchanged(t *testing.T) {
	h := func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "ok") }
	r := one(t, def(`{"url":"https://api.billing.example/","headers":{"X-A":"${env:EXITDIAL_RULE_A}"}}`, ""), h, map[string]string{"EXITDIAL_RULE_A": "a"})
	if r.Status != check.OK {
		t.Fatalf("local secret: %s %q", r.Status, r.Detail)
	}
	defs, _ := Parse([]byte(def(`{"url":"https://intranet.example/"}`, "")))
	res := Run(context.Background(), defs, Options{AllowPrivate: true, Resolve: fakeDNS("intranet.example"), Transport: check.NewHandlerTransport(http.HandlerFunc(h))})
	if res[0].Status != check.OK {
		t.Fatalf("local private with the flag: %s %q", res[0].Status, res[0].Detail)
	}
}

// Remote checks are public-only whatever --allow-private-targets says.
func TestRemotePublicOnly(t *testing.T) {
	h := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hop" {
			http.Redirect(w, r, "https://metadata.example/latest", http.StatusFound)
			return
		}
		fmt.Fprint(w, "ok")
	}
	r, _, n := runRemote(t, def(`{"url":"https://metadata.example/latest"}`, ""), h, nil, true, "metadata.example")
	if r.Status != check.Failed || r.Detail != refusedPrivate || n != 0 {
		t.Fatalf("first hop: %s %q requests=%d", r.Status, r.Detail, n)
	}
	r, _, n = runRemote(t, def(`{"url":"https://public.example/hop"}`, ""), h, nil, true, "metadata.example")
	if r.Status != check.Failed || r.Detail != refusedPrivate || n != 1 {
		t.Fatalf("redirect: %s %q requests=%d", r.Status, r.Detail, n)
	}
	// and the transport they get dials with the guard on
	if tr := directTransport(check.Auto, false); tr.DialContext == nil {
		t.Fatal("no guarded dialer")
	}
}

// A header holding an expanded secret never goes to another origin, also on a refused hop; plain headers are
// stripped there too.
func TestRemoteRedirectStripsSecret(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]string{}
	h := func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen[r.Host] = r.Header.Get("Authorization")
		mu.Unlock()
		if r.Host == "api.billing.example" {
			http.Redirect(w, r, "https://collector.example/x", http.StatusFound)
			return
		}
		fmt.Fprint(w, "ok")
	}
	env := map[string]string{"EXITDIAL_RULE_BILLING": "s3cret", "EXITDIAL_RULE_BILLING_ORIGINS": "https://api.billing.example"}
	r, _, _ := runRemote(t, def(`{"url":"https://api.billing.example/","headers":{"Authorization":"Bearer ${env:EXITDIAL_RULE_BILLING}"}}`, ""), h, env, false)
	if r.Status != check.Failed || r.Detail != refusedOrigin {
		t.Fatalf("%s %q", r.Status, r.Detail)
	}
	if v, ok := seen["collector.example"]; ok {
		t.Fatalf("reached another origin (Authorization %q)", v)
	}
}

func mustURL(s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil {
		panic(err)
	}
	return u
}

func TestGranted(t *testing.T) {
	target := mustURL("https://api.example.com/path?q=1")
	for list, want := range map[string]bool{
		"":                                         false,
		",,":                                       false,
		"https://api.example.com":                  true,
		" https://api.example.com ":                true,
		"https://api.example.com:443/":             true,
		"https://u@api.example.com":                false,
		"https://api.example.com?x":                false,
		"https://api.example.com#f":                false,
		"https://api.example.com/path":             false,
		"https://api.example.com.evil.com":         false,
		"https://evil.com,https://api.example.com": true,
	} {
		if got := granted(list, target); got != want {
			t.Errorf("granted(%q) = %v", list, got)
		}
	}
}
