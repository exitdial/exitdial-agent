package engine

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
	"exitdial.com/checker/internal/report"
)

// publicDNS answers every name with a public documentation-free address, except names listed in private.
func fakeDNS(private ...string) Resolver {
	return func(_ context.Context, host string) ([]netip.Addr, error) {
		for _, p := range private {
			if host == p {
				return []netip.Addr{netip.MustParseAddr("10.1.2.3")}, nil
			}
		}
		return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
	}
}

func one(t *testing.T, js string, h http.HandlerFunc, env map[string]string, private ...string) report.CustomResult {
	t.Helper()
	defs, err := Parse([]byte(js))
	if err != nil {
		t.Fatal(err)
	}
	res := Run(context.Background(), defs, Options{
		IPCountry: "DE",
		Getenv:    func(k string) string { return env[k] },
		Resolve:   fakeDNS(private...),
		Transport: check.NewHandlerTransport(h),
	})
	return res[0]
}

func def(request, match string) string {
	return fmt.Sprintf(`{"version":1,"checks":[{"id":"c1","title":"Check one","request":%s,"match":[%s]}]}`, request, match)
}

const get = `{"url":"https://api.example.com/health"}`

func TestParseRejects(t *testing.T) {
	cases := map[string]string{
		"plain http":         def(`{"url":"http://api.example.com/"}`, ""),
		"IP literal":         def(`{"url":"https://10.0.0.1/"}`, ""),
		"IPv6 literal":       def(`{"url":"https://[::1]/"}`, ""),
		"localhost":          def(`{"url":"https://localhost/"}`, ""),
		"sub.localhost":      def(`{"url":"https://a.localhost/"}`, ""),
		"single label":       def(`{"url":"https://intranet/"}`, ""),
		"credentials in URL": def(`{"url":"https://u:p@api.example.com/"}`, ""),
		"env in URL":         def(`{"url":"https://api.example.com/?k=${env:KEY}"}`, ""),
		"env in body":        def(`{"method":"POST","url":"https://api.example.com/","body":"${env:KEY}"}`, ""),
		"bad env name":       def(`{"url":"https://api.example.com/","headers":{"X-Key":"${env:key}"}}`, ""),
		"Host header":        def(`{"url":"https://api.example.com/","headers":{"Host":"evil.example"}}`, ""),
		"header line break":  def(`{"url":"https://api.example.com/","headers":{"X-A":"a\nb"}}`, ""),
		"body on GET":        def(`{"url":"https://api.example.com/","body":"x"}`, ""),
		"DELETE":             def(`{"method":"DELETE","url":"https://api.example.com/"}`, ""),
		"timeout over max":   def(`{"url":"https://api.example.com/","timeoutMs":60000}`, ""),
		"unknown field":      def(`{"url":"https://api.example.com/","folow":true}`, ""),
		"bad status":         def(get, `{"when":{"status":["6xx"]},"then":"ok"}`),
		"bad then":           def(get, `{"when":{},"then":"great"}`),
		"bad regex":          def(get, `{"when":{"bodyRegex":"(a"},"then":"ok"}`),
		"long regex":         def(get, `{"when":{"bodyRegex":"`+strings.Repeat("a", 201)+`"},"then":"ok"}`),
		"header both":        def(get, `{"when":{"header":{"name":"X","equals":"a","contains":"b"}},"then":"ok"}`),
		"json neither":       def(get, `{"when":{"json":{"path":"a"}},"then":"ok"}`),
		"json bad path":      def(get, `{"when":{"json":{"path":"a[x]","exists":true}},"then":"ok"}`),
		"long detail":        def(get, `{"when":{},"then":"ok","detail":"`+strings.Repeat("d", 81)+`"}`),
		"wrong version":      `{"version":2,"checks":[{"id":"a","title":"A","request":` + get + `}]}`,
		"bad id":             `{"version":1,"checks":[{"id":"A B","title":"A","request":` + get + `}]}`,
		"duplicate id":       `{"version":1,"checks":[{"id":"a","title":"A","request":` + get + `},{"id":"a","title":"B","request":` + get + `}]}`,
		"no title":           `{"version":1,"checks":[{"id":"a","request":` + get + `}]}`,
		"trailing data":      def(get, "") + `{}`,
	}
	for name, js := range cases {
		if _, err := Parse([]byte(js)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	var many strings.Builder
	many.WriteString(`{"version":1,"checks":[`)
	for i := 0; i <= MaxChecks; i++ {
		if i > 0 {
			many.WriteString(",")
		}
		fmt.Fprintf(&many, `{"id":"c%d","title":"C","request":%s}`, i, get)
	}
	many.WriteString("]}")
	if _, err := Parse([]byte(many.String())); err == nil || !strings.Contains(err.Error(), "at most 500") {
		t.Errorf("more than %d checks: %v", MaxChecks, err)
	}
	var ve *ValidationError
	_, err := Parse([]byte(cases["plain http"]))
	if !errors.As(err, &ve) || !strings.Contains(ve.Problems[0], "checks[0].request.url") {
		t.Errorf("problem not located: %v", err)
	}
}

func TestBlocked(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "10.0.0.1", "172.16.5.4", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0",
		"224.0.0.1", "255.255.255.255", "198.18.0.1", "::1", "::", "fe80::1", "fd00::1", "ff02::1", "::ffff:10.0.0.1",
		"64:ff9b::a00:1", "2002:a00:1::1", "2001::1", "2001:db8::1"} {
		if !Blocked(netip.MustParseAddr(s)) {
			t.Errorf("%s allowed", s)
		}
	}
	for _, s := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "64:ff9b::808:808", "::ffff:8.8.8.8"} {
		if Blocked(netip.MustParseAddr(s)) {
			t.Errorf("%s blocked", s)
		}
	}
}

func TestMatchers(t *testing.T) {
	jsonH := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Region", "EU-West")
		fmt.Fprint(w, `{"status":"up","data":{"items":[{"country":"DE"}],"n":3}}`)
	}
	cases := []struct {
		name, match string
		h           http.HandlerFunc
		want        check.Status
		detail      string
	}{
		{"status class", `{"when":{"status":["2xx"]},"then":"ok","detail":"fine"}`, jsonH, check.OK, "fine"},
		{"status code list", `{"when":{"status":[201,204]},"then":"ok"},{"when":{},"then":"failed","detail":"other"}`, jsonH, check.Failed, "other"},
		{"status range", `{"when":{"status":["200-200"]},"then":"partial"}`, jsonH, check.Partial, "HTTP 200"},
		{"json equals", `{"when":{"json":{"path":"status","equals":"up"}},"then":"ok","detail":"up"}`, jsonH, check.OK, "up"},
		{"json number", `{"when":{"json":{"path":"$.data.n","equals":3}},"then":"ok"}`, jsonH, check.OK, ""},
		{"json index", `{"when":{"json":{"path":"data.items[0].country","equals":"DE"}},"then":"region"}`, jsonH, check.Region, ""},
		{"json exists false", `{"when":{"json":{"path":"data.missing","exists":false}},"then":"partial"}`, jsonH, check.Partial, ""},
		{"json mismatch falls through", `{"when":{"json":{"path":"status","equals":"down"}},"then":"failed"}`, jsonH, check.OK, "HTTP 200"},
		{"header equals", `{"when":{"header":{"name":"x-region","equals":"eu-west"}},"then":"ok","detail":"eu"}`, jsonH, check.OK, "eu"},
		{"header contains", `{"when":{"header":{"name":"X-Region","contains":"west"}},"then":"partial"}`, jsonH, check.Partial, ""},
		{"body contains", `{"when":{"bodyContains":"\"items\""},"then":"partial"}`, jsonH, check.Partial, ""},
		{"body regex", `{"when":{"bodyRegex":"\"n\":\\s*[0-9]+"},"then":"partial"}`, jsonH, check.Partial, ""},
		{"challenge is a signal", `{"when":{"status":[200]},"then":"challenge","detail":"captcha"}`, jsonH, check.Flagged, "captcha"},
		{"latency", `{"when":{"latencyOverMs":20},"then":"partial","detail":"slow"}`, func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(60 * time.Millisecond)
			jsonH(w, r)
		}, check.Partial, "slow"},
		{"wall flag", `{"when":{"wall":true},"then":"challenge"}`, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cf-Mitigated", "challenge")
			w.WriteHeader(403)
		}, check.Flagged, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := one(t, def(get, tc.match), tc.h, nil)
			if r.Status != tc.want || (tc.detail != "" && r.Detail != tc.detail) {
				t.Fatalf("got %s %q", r.Status, r.Detail)
			}
			if r.ID != "c1" || r.Title != "Check one" {
				t.Fatalf("id/title %q %q", r.ID, r.Title)
			}
		})
	}
	r := one(t, def(get, `{"when":{"status":[200]},"then":"challenge"}`), jsonH, nil)
	if r.Confidence != check.Signal || r.Region != "DE" {
		t.Fatalf("challenge: %+v", r)
	}
	r = one(t, def(get, `{"when":{},"then":"region"}`), jsonH, nil)
	if r.Confidence != check.Confirmed || r.Region != "DE" {
		t.Fatalf("region: %+v", r)
	}
}

func TestRedirectConditions(t *testing.T) {
	h := func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "api.example.com" {
			http.Redirect(w, r, "https://www.example.com/de/unavailable", http.StatusFound)
			return
		}
		fmt.Fprint(w, "sorry")
	}
	r := one(t, def(get, `{"when":{"redirected":true,"finalHost":".example.com","finalPathPrefix":"/de/unavail"},"then":"region","detail":"geo redirect"}`), h, nil)
	if r.Status != check.Region || r.Detail != "geo redirect" {
		t.Fatalf("%+v", r)
	}
	r = one(t, def(`{"url":"https://api.example.com/health","followRedirects":false}`, `{"when":{"status":["3xx"],"redirected":false},"then":"partial"}`), h, nil)
	if r.Status != check.Partial {
		t.Fatalf("no-follow: %+v", r)
	}
}

func TestAutoMode(t *testing.T) {
	cases := []struct {
		code int
		hdr  string
		want check.Status
		conf check.Confidence
	}{
		{200, "", check.OK, check.Confirmed},
		{204, "", check.OK, check.Confirmed},
		{451, "", check.Region, check.Signal},
		{403, "", check.Flagged, check.Signal},
		{503, "challenge", check.Flagged, check.Signal},
		{500, "", check.Failed, check.Signal},
		{404, "", check.Failed, check.Signal},
	}
	for _, tc := range cases {
		r := one(t, def(get, ""), func(w http.ResponseWriter, r *http.Request) {
			if tc.hdr != "" {
				w.Header().Set("Cf-Mitigated", tc.hdr)
			}
			w.WriteHeader(tc.code)
		}, nil)
		if r.Status != tc.want || r.Confidence != tc.conf {
			t.Errorf("HTTP %d: got %s/%s %q", tc.code, r.Status, r.Confidence, r.Detail)
		}
	}
	// default status when no rule matches
	r := one(t, `{"version":1,"checks":[{"id":"c1","title":"C","request":`+get+`,"match":[{"when":{"status":[500]},"then":"failed"}],"default":"partial"}]}`,
		func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }, nil)
	if r.Status != check.Partial || r.Detail != "no rule matched (HTTP 200)" {
		t.Fatalf("default: %+v", r)
	}
}

func TestEnvHeaders(t *testing.T) {
	var got string
	h := func(w http.ResponseWriter, r *http.Request) { got = r.Header.Get("Authorization") }
	js := def(`{"url":"https://api.example.com/","headers":{"Authorization":"Bearer ${env:EXITDIAL_RULE_API_TOKEN}"}}`, "")
	r := one(t, js, h, map[string]string{"EXITDIAL_RULE_API_TOKEN": "s3cret-value"})
	if got != "Bearer s3cret-value" || r.Status != check.OK {
		t.Fatalf("header %q, result %+v", got, r)
	}
	if strings.Contains(fmt.Sprintf("%+v", r), "s3cret") {
		t.Fatal("secret in the result")
	}
	got = ""
	r = one(t, js, h, nil)
	if r.Status != check.Failed || r.Detail != "env EXITDIAL_RULE_API_TOKEN is not set" || got != "" {
		t.Fatalf("missing env: %+v (request sent: %v)", r, got != "")
	}
}

func TestPrivateTargetsAndRedirects(t *testing.T) {
	served := 0
	h := func(w http.ResponseWriter, r *http.Request) {
		served++
		switch r.Host {
		case "to-http.example.com":
			http.Redirect(w, r, "http://plain.example.com/", http.StatusFound)
		case "to-internal.example.com":
			http.Redirect(w, r, "https://internal.example.com/", http.StatusFound)
		case "to-ip.example.com":
			http.Redirect(w, r, "https://169.254.169.254/latest/meta-data/", http.StatusFound)
		case "loop.example.com":
			http.Redirect(w, r, "https://loop.example.com/"+fmt.Sprint(served), http.StatusFound)
		default:
			fmt.Fprint(w, "ok")
		}
	}
	cases := map[string]string{
		"https://internal.example.com/":    "private or reserved",
		"https://to-http.example.com/":     "plain http",
		"https://to-internal.example.com/": "private or reserved",
		"https://to-ip.example.com/":       "not a public DNS name",
	}
	for u, want := range cases {
		served = 0
		r := one(t, def(`{"url":"`+u+`"}`, ""), h, nil, "internal.example.com")
		if r.Status != check.Failed || !strings.Contains(r.Detail, want) {
			t.Errorf("%s: %s %q", u, r.Status, r.Detail)
		}
	}
	served = 0
	r := one(t, def(`{"url":"https://loop.example.com/"}`, ""), h, nil)
	if r.Status != check.Failed || served != 1+MaxRedirects {
		t.Errorf("redirect loop: %s %q after %d requests", r.Status, r.Detail, served)
	}
}

func TestDialGuard(t *testing.T) {
	if dialGuard("tcp", "127.0.0.1:443", nil) == nil || dialGuard("tcp", "[fe80::1]:443", nil) == nil {
		t.Fatal("private dial allowed")
	}
	if err := dialGuard("tcp", "8.8.8.8:443", nil); err != nil {
		t.Fatal(err)
	}
	// through the real transport: the guard runs before connecting, and the result names the refusal
	c := check.NewClient(check.ClientOptions{Transport: check.NewTransport(check.Auto, dialGuard)})
	_, err := c.Do(context.Background(), check.Req{URL: "https://127.0.0.1:1/"})
	if r := failure(err); r.Status != check.Failed || !strings.Contains(r.Detail, "refused") {
		t.Fatalf("got %+v from %v", r, err)
	}
}

func TestBudgetSkipsTheRest(t *testing.T) {
	defs, err := Parse([]byte(`{"version":1,"checks":[
		{"id":"a","title":"A","request":{"url":"https://slow.example.com/"}},
		{"id":"b","title":"B","request":{"url":"https://slow.example.com/"}},
		{"id":"c","title":"C","request":{"url":"https://slow.example.com/"}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	h := func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
		}
	}
	res := Run(context.Background(), defs, Options{Resolve: fakeDNS(), Transport: check.NewHandlerTransport(http.HandlerFunc(h)), Concurrency: 1, Budget: 80 * time.Millisecond})
	if res[2].Status != check.Unknown || !strings.Contains(res[2].Detail, "skipped") {
		t.Fatalf("%+v", res)
	}
}

func TestBodyCap(t *testing.T) {
	h := func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, strings.Repeat("x", MaxBody+1024)+"MARKER")
	}
	r := one(t, def(get, `{"when":{"bodyContains":"MARKER"},"then":"failed"}`), h, nil)
	if r.Status != check.OK {
		t.Fatalf("matched past the read cap: %+v", r)
	}
}

func TestDocumentKeepsCustomPrivate(t *testing.T) {
	d := report.Document{IP: report.IP{Address: "192.0.2.77"}, Label: "fra-1", Custom: []report.CustomResult{{Result: check.Result{ID: "a", Detail: "from 192.0.2.77"}, Title: "A"}}}
	if w := d.WithoutCustom(); w.Custom != nil || w.Label != "" {
		t.Fatal("share copy keeps custom results or the exit label")
	}
	if m := d.Masked(); m.Custom[0].Detail != "from 192.0.2.x" || d.Custom[0].Detail != "from 192.0.2.77" {
		t.Fatalf("masking: %q / %q", m.Custom[0].Detail, d.Custom[0].Detail)
	}
	_ = url.URL{}
}

// --allow-private-targets lifts the address rule only: https and DNS names are still required.
func TestAllowPrivate(t *testing.T) {
	defs, err := Parse([]byte(def(`{"url":"https://nas.example.com/"}`, `{"when":{"status":[200]},"then":"ok"}`)))
	if err != nil {
		t.Fatal(err)
	}
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) })
	for _, allow := range []bool{false, true} {
		r := Run(context.Background(), defs, Options{Resolve: fakeDNS("nas.example.com"), Transport: check.NewHandlerTransport(h), AllowPrivate: allow})[0]
		if allow && r.Status != check.OK || !allow && (r.Status != check.Failed || !strings.Contains(r.Detail, "private")) {
			t.Errorf("allow=%v: %+v", allow, r.Result)
		}
	}
	if directTransport(check.Auto, true) == nil {
		t.Fatal("no transport")
	}
	if _, err := Parse([]byte(def(`{"url":"https://10.0.0.1/"}`, ""))); err == nil {
		t.Fatal("IP literal accepted")
	}
}
