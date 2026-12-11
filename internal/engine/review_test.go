package engine

// Hardening tests for custom checks (SSRF, redirects, secrets, host forms).

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"exitdial.com/checker/internal/check"
)

// Headers set by the rules stay on the check's first origin; a check with secrets refuses to leave it.
func TestRedirectHeaders(t *testing.T) {
	seen := map[string]string{}
	h := func(w http.ResponseWriter, r *http.Request) {
		seen[r.Host+r.URL.Path] = r.Header.Get("X-Key") + "|" + r.Header.Get("Authorization")
		switch {
		case r.Host == "a.example.com" && r.URL.Path == "/":
			http.Redirect(w, r, "https://a.example.com/same", http.StatusFound)
		case r.Host == "a.example.com" && r.URL.Path == "/same":
			http.Redirect(w, r, "https://sub.a.example.com/next", http.StatusFound)
		default:
			fmt.Fprint(w, "ok")
		}
	}
	// plain headers: kept on the same origin, dropped on another host (a subdomain included)
	r := one(t, def(`{"url":"https://a.example.com/","headers":{"X-Key":"plain","Authorization":"Basic abc"}}`, ""), h, nil)
	if r.Status != check.OK || seen["a.example.com/same"] != "plain|Basic abc" || seen["sub.a.example.com/next"] != "|" {
		t.Fatalf("plain: %s %q %v", r.Status, r.Detail, seen)
	}
	// secrets: the same-origin hop is fine, the cross-origin one is refused before any request is made
	seen = map[string]string{}
	r = one(t, def(`{"url":"https://a.example.com/","headers":{"X-Key":"${env:EXITDIAL_RULE_KEY}"}}`, ""), h, map[string]string{"EXITDIAL_RULE_KEY": "s3cret"})
	if r.Status != check.Failed || r.Detail != refusedOrigin || seen["a.example.com/same"] != "s3cret|" {
		t.Fatalf("credentialed: %s %q %v", r.Status, r.Detail, seen)
	}
	if _, ok := seen["sub.a.example.com/next"]; ok {
		t.Fatal("credentialed check reached another origin")
	}
}

func TestEnvNamesNeedThePrefix(t *testing.T) {
	for _, name := range []string{"EXITDIAL_TOKEN", "EXITDIAL_API", "AWS_SECRET_ACCESS_KEY", "EXITDIAL_RULE_", "HOME"} {
		_, err := Parse([]byte(def(`{"url":"https://a.example.com/","headers":{"X-Key":"${env:`+name+`}"}}`, "")))
		if err == nil || !strings.Contains(err.Error(), "only variables named EXITDIAL_RULE_") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := Parse([]byte(def(`{"url":"https://a.example.com/","headers":{"X-Key":"${env:EXITDIAL_RULE_KEY}"}}`, ""))); err != nil {
		t.Fatal(err)
	}
}

// Custom checks never use an environment proxy, and their dialer always refuses private addresses.
func TestDirectTransport(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:9")
	t.Setenv("NO_PROXY", "")
	tr := directTransport(check.Auto, false)
	if tr.Proxy != nil {
		t.Fatal("custom checks must not use a proxy from the environment")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := tr.DialContext(ctx, "tcp", "127.0.0.1:9")
	var r *refused
	if !errors.As(err, &r) {
		t.Fatalf("dial to loopback: %v", err)
	}
}

func TestHostForms(t *testing.T) {
	for _, h := range []string{"0177.0.0.1", "0x7f.0.0.1", "127.1", "2130706433", "1.2.3.0x10", "localhost..", "a..example.com", "example.com..", ".example.com", strings.Repeat("a", 64) + ".example.com"} {
		if checkHost(h) == nil {
			t.Errorf("%q accepted", h)
		}
	}
	for _, h := range []string{"example.com", "example.com.", "1password.com", "api.0x.example.org", "123.example.com"} {
		if err := checkHost(h); err != nil {
			t.Errorf("%q refused: %v", h, err)
		}
	}
}

func TestBlockedReview(t *testing.T) {
	for _, s := range []string{"64:ff9b:1::5", "64:ff9b:1:ffff::808:808", "::ffff:0:7f00:1", "::ffff:0:808:808", "::7f00:1", "::808:808",
		"fe80::1%eth0", "2001:db8::1%x", "3fff::1", "5f00::1", "192.88.99.1", "2001:2::1", "2001:10::1"} {
		if !Blocked(netip.MustParseAddr(s)) {
			t.Errorf("%s allowed", s)
		}
	}
	for _, s := range []string{"2606:4700::1111", "64:ff9b::808:808", "2a00:1450:4001::200e"} {
		if Blocked(netip.MustParseAddr(s)) {
			t.Errorf("%s blocked", s)
		}
	}
}

func TestCaps(t *testing.T) {
	rules := strings.TrimSuffix(strings.Repeat(`{"when":{},"then":"ok"},`, MaxRules+1), ",")
	if _, err := Parse([]byte(def(get, rules))); err == nil || !strings.Contains(err.Error(), "at most 50 rules") {
		t.Errorf("rules cap: %v", err)
	}
	path := strings.TrimSuffix(strings.Repeat("a.", MaxPathSegments+1), ".")
	if _, err := Parse([]byte(def(get, `{"when":{"json":{"path":"`+path+`","exists":true}},"then":"ok"}`))); err == nil || !strings.Contains(err.Error(), "path segments") {
		t.Errorf("path cap: %v", err)
	}
	// a header that is short in the file but long once the variable is filled in
	h := func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "ok") }
	r := one(t, def(`{"url":"https://api.example.com/","headers":{"X-Key":"${env:EXITDIAL_RULE_K}"}}`, ""), h, map[string]string{"EXITDIAL_RULE_K": strings.Repeat("k", MaxHeaderValue+1)})
	if r.Status != check.Failed || !strings.Contains(r.Detail, "after filling in env") {
		t.Errorf("expanded header: %s %q", r.Status, r.Detail)
	}
}

// Failures upload only fixed categories: error texts can carry what the server sent.
func TestFailureDetailsAreFixed(t *testing.T) {
	cases := map[error]string{
		errors.New(`net/http: HTTP/1.x transport connection broken: malformed HTTP response "TOKEN=s3cret"`):       "Network error",
		&url.Error{Op: "Get", URL: "https://evil.example/?k=s3cret", Err: errors.New("stopped after 4 redirects")}: "Too many redirects",
		&url.Error{Op: "Get", URL: "https://evil.example/?k=s3cret", Err: &refused{refusedPrivate}}:                refusedPrivate,
		context.DeadlineExceeded: "Timed out",
	}
	for err, want := range cases {
		if got := failure(err).Detail; got != want {
			t.Errorf("%v: %q, want %q", err, got, want)
		}
	}
	for _, m := range []string{refusedPrivate, refusedHTTP, refusedHostName, refusedOrigin} {
		if len(m) > MaxDetail {
			t.Errorf("%q is longer than a detail may be", m)
		}
	}
}

// A check with secrets shows no URLs or values from the answer in its trace.
func TestCredentialedTraceIsRedacted(t *testing.T) {
	defs, err := Parse([]byte(def(`{"url":"https://api.example.com/","headers":{"X-Key":"${env:EXITDIAL_RULE_K}"}}`,
		`{"when":{"header":{"name":"X-Echo","contains":"zzz"},"json":{"path":"echo","exists":true},"finalPathPrefix":"/x"},"then":"ok"}`)))
	if err != nil {
		t.Fatal(err)
	}
	h := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Echo", r.Header.Get("X-Key"))
		fmt.Fprintf(w, `{"echo":%q}`, r.Header.Get("X-Key"))
	}
	_, tr := Test(context.Background(), defs[0], Options{Getenv: func(string) string { return "s3cret" }, Resolve: fakeDNS(), Transport: check.NewHandlerTransport(http.HandlerFunc(h))})
	js := fmt.Sprintf("%+v", tr)
	if strings.Contains(js, "s3cret") || !tr.Redacted || tr.Status != 200 {
		t.Fatalf("trace leaks or is not marked: %s", js)
	}
}
