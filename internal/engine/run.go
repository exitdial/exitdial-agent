package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"exitdial.com/checker/internal/check"
	"exitdial.com/checker/internal/report"
)

// Options configures Run.
type Options struct {
	Family    check.Family
	IPCountry string
	// Getenv resolves ${env:NAME} (default os.Getenv).
	Getenv func(string) string
	// Resolve looks up target hosts for the address rules (default: the system resolver).
	Resolve Resolver
	// Transport replaces the network transport (tests). The resolve-time address check still applies.
	Transport http.RoundTripper
	// Concurrency limits parallel checks (default 8). Budget bounds the whole set (default Budget).
	Concurrency int
	Budget      time.Duration
	// AllowPrivate lets checks reach private, loopback, link-local and reserved addresses (the agent's
	// --allow-private-targets). The https and DNS-name rules still apply. Never for remote checks (Def.IsRemote).
	AllowPrivate bool
	// SecretDenied, when set, hears of a remote check that was not run because its secret is not granted for the
	// target's origin (name is the variable, origin the target's). It may be called concurrently.
	SecretDenied func(check, name, origin string)
}

// Run executes the custom checks and returns one result per definition, in order.
func Run(ctx context.Context, defs []Def, o Options) []report.CustomResult {
	o.defaults()
	bctx, cancel := context.WithTimeout(ctx, o.Budget)
	defer cancel()

	checks := make([]check.Check, len(defs))
	for i := range defs {
		d := defs[i]
		checks[i] = check.Func(check.Service{ID: d.ID, Title: d.Title}, func(ctx context.Context, c *check.Client) check.Result {
			if ctx.Err() != nil {
				return check.UnknownRes("skipped: time limit for custom checks")
			}
			return runDef(ctx, d, c, o, nil)
		})
	}
	// One client per check; its transport decides the dial guard per target (see newClient).
	results := check.Run(bctx, checks, check.RunOptions{
		Concurrency: o.Concurrency,
		Timeout:     MaxTimeout + 2*time.Second, // each check applies its own timeout inside
		NewClient:   func() *check.Client { return nil },
	})
	out := make([]report.CustomResult, len(results))
	for i, r := range results {
		out[i] = report.CustomResult{Result: r, Title: defs[i].Title}
	}
	return out
}

func (o *Options) defaults() {
	if o.Getenv == nil {
		o.Getenv = os.Getenv
	}
	if o.Resolve == nil {
		o.Resolve = defaultResolve
	}
	if o.Budget <= 0 {
		o.Budget = Budget
	}
}

// newClient connects directly, never through a proxy from the environment, so the dial guard always sees the
// address actually connected to (a proxy would resolve names itself, and NO_PROXY hosts would skip the guard).
func newClient(o Options, allowPrivate bool) *check.Client {
	t := o.Transport
	if t == nil {
		t = directTransport(o.Family, allowPrivate)
	}
	return check.NewClient(check.ClientOptions{Family: o.Family, IPCountry: o.IPCountry, Transport: t})
}

func directTransport(f check.Family, allowPrivate bool) *http.Transport {
	// Through the exit proxy (--proxy) the checks must leave from the exit, or their results would be filed under
	// an address that did not make them. The connection then goes to the proxy, so only the resolve-time address
	// rule applies (checkTarget, before each request and redirect).
	if check.ExitProxy() != nil {
		return check.NewTransport(f, nil)
	}
	guard := dialGuard
	if allowPrivate {
		guard = nil
	}
	t := check.NewTransport(f, guard)
	t.Proxy = nil
	return t
}

// Credentialed reports whether the check sends secrets (a header with ${env:NAME}). Such a check never leaves its
// own origin and never shows what the server answered beyond status, size and timing.
func (d Def) Credentialed() bool {
	for _, v := range d.Request.Headers {
		if envRefRe.MatchString(v) {
			return true
		}
	}
	return false
}

// envRefs lists the variables a check's headers read, once each, in order.
func envRefs(d Def) []string {
	var out []string
	seen := map[string]bool{}
	for _, v := range d.Request.Headers {
		for _, m := range envRefRe.FindAllStringSubmatch(v, -1) {
			if !seen[m[1]] {
				seen[m[1]] = true
				out = append(out, m[1])
			}
		}
	}
	sort.Strings(out)
	return out
}

// granted reports whether list (a NAME_ORIGINS value: comma-separated origins, scheme://host[:port]) names the
// origin of target exactly. Anything that is not a bare origin grants nothing.
func granted(list string, target *url.URL) bool {
	if target == nil {
		return false
	}
	for _, s := range strings.Split(list, ",") {
		s = strings.TrimSpace(s)
		u, err := url.Parse(strings.TrimSuffix(s, "/"))
		if s == "" || err != nil || u.Scheme == "" || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
			continue
		}
		if sameOrigin(u, target) {
			return true
		}
	}
	return false
}

func origin(u *url.URL) string {
	if u == nil {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// runDef runs one check; tr, when set, records the answer and every rule's verdict.
func runDef(ctx context.Context, d Def, _ *check.Client, o Options, tr *Trace) check.Result {
	timeout := DefaultTimeout
	if d.Request.TimeoutMs > 0 {
		timeout = time.Duration(d.Request.TimeoutMs) * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	target, _ := url.Parse(d.Request.URL)
	allowPrivate := o.AllowPrivate && !d.remote
	if d.remote {
		// a cabinet check reads a secret only for an origin this machine grants it to: otherwise the
		// secret is not even read and nothing is sent
		for _, name := range envRefs(d) {
			if !granted(o.Getenv(name+OriginsSuffix), target) {
				if o.SecretDenied != nil {
					o.SecretDenied(d.ID, name, origin(target))
				}
				return check.UnknownRes("not run: secret not granted for this host")
			}
		}
	}
	hdr := http.Header{}
	for k, v := range d.Request.Headers {
		var missing string
		v = envRefRe.ReplaceAllStringFunc(v, func(m string) string {
			name := envRefRe.FindStringSubmatch(m)[1]
			val := o.Getenv(name)
			if val == "" && missing == "" {
				missing = name
			}
			return val
		})
		if missing != "" {
			return check.FailedRes("env " + missing + " is not set")
		}
		if strings.ContainsAny(v, "\r\n\x00") {
			return check.FailedRes("a header value from the environment has a line break")
		}
		if len(v) > MaxHeaderValue {
			return check.FailedRes(fmt.Sprintf("a header value is over %d bytes after filling in env", MaxHeaderValue))
		}
		hdr.Set(k, v)
	}

	if err := checkTarget(ctx, o.Resolve, target, allowPrivate); err != nil {
		return failure(err)
	}
	follow := d.Request.FollowRedirects == nil || *d.Request.FollowRedirects
	var body []byte
	if d.Request.Body != "" {
		body = []byte(d.Request.Body)
	}
	c := newClient(o, allowPrivate)
	cred := d.Credentialed()
	start := time.Now()
	resp, err := c.Do(ctx, check.Req{
		Method:       d.Request.Method,
		URL:          d.Request.URL,
		Header:       hdr,
		Body:         body,
		NoRedirect:   !follow,
		MaxRedirects: MaxRedirects,
		OnRedirect: func(next *http.Request, _ []*http.Request) error {
			if !sameOrigin(next.URL, target) {
				// secrets are bound to the check's own origin; the check's other headers stay there too. The headers
				// go first, so even a refused hop never carries them.
				for k := range hdr {
					next.Header.Del(k)
				}
				if cred {
					return &refused{refusedOrigin}
				}
			}
			if err := checkTarget(ctx, o.Resolve, next.URL, allowPrivate); err != nil {
				return err
			}
			return nil
		},
		MaxBody: MaxBody,
	})
	latency := time.Since(start)
	if err != nil {
		return failure(err)
	}
	ob := &observation{resp: resp, latency: latency}
	if tr != nil {
		// a credentialed check's answer may echo the secret (a header, a JSON field, a redirect URL): its trace keeps
		// only status, size, timing and pass/fail
		tr.Redacted = cred
		if !cred {
			tr.Hops = append(tr.Hops, resp.Hops...)
			if resp.URL != nil {
				tr.FinalURL = resp.URL.String()
			}
		}
		tr.Status, tr.LatencyMs, tr.BodyBytes, tr.Wall = resp.Status, latency.Milliseconds(), len(resp.Body), ob.wallName()
		// every rule is tested, also after the deciding one, so a test run shows what each would do
		decided := -1
		for i, r := range d.Match {
			v := RuleVerdict{Then: r.Then, Held: true, Conds: r.When.verdicts(ob)}
			for j := range v.Conds {
				v.Held = v.Held && v.Conds[j].OK
				if cred && !safeGot[v.Conds[j].kind] {
					v.Conds[j].Got = ""
				}
			}
			if v.Held && decided < 0 {
				decided = i
			}
			tr.Rules = append(tr.Rules, v)
		}
		switch {
		case decided >= 0:
			tr.DecidedBy = fmt.Sprintf("rule %d", decided+1)
		case d.Default != "" && d.Default != "auto":
			tr.DecidedBy = "default"
		default:
			tr.DecidedBy = "auto"
		}
	}
	for _, r := range d.Match {
		if ctx.Err() != nil {
			return check.UnknownRes("skipped: time limit for custom checks")
		}
		if r.When.holds(ob) {
			return decide(r.Then, r.Detail, ob, o.IPCountry)
		}
	}
	if d.Default != "" && d.Default != "auto" {
		return decide(d.Default, fmt.Sprintf("no rule matched (HTTP %d)", resp.Status), ob, o.IPCountry)
	}
	res := auto(resp, o.IPCountry)
	res.LatencyMs = latency.Milliseconds()
	return res
}

// failure turns a request error into a result with a fixed detail. Error texts can carry what the other side sent
// (a malformed status line, a redirect URL), and custom results are uploaded, so only categories are kept.
func failure(err error) check.Result {
	var r *refused
	if errors.As(err, &r) {
		return check.FailedRes(r.msg)
	}
	if strings.Contains(err.Error(), "stopped after") {
		return check.FailedRes("Too many redirects")
	}
	res := check.NetErr(err)
	if strings.HasPrefix(res.Detail, "Network error") {
		res.Detail = "Network error"
	}
	return res
}

// observation is the answer as the matchers see it.
type observation struct {
	resp    *check.Response
	latency time.Duration

	jsonDone bool
	jsonVal  any
	jsonOK   bool
	wallDone bool
	wall     string
}

func (ob *observation) json() (any, bool) {
	if !ob.jsonDone {
		ob.jsonDone = true
		dec := json.NewDecoder(bytes.NewReader(ob.resp.Body))
		ob.jsonOK = dec.Decode(&ob.jsonVal) == nil
	}
	return ob.jsonVal, ob.jsonOK
}

func (ob *observation) wallName() string {
	if !ob.wallDone {
		ob.wallDone = true
		ob.wall = check.Wall(ob.resp)
	}
	return ob.wall
}

func lookup(v any, path []pathSeg) (any, bool) {
	for _, s := range path {
		if s.index < 0 {
			m, ok := v.(map[string]any)
			if !ok {
				return nil, false
			}
			if v, ok = m[s.key]; !ok {
				return nil, false
			}
		} else {
			a, ok := v.([]any)
			if !ok || s.index >= len(a) {
				return nil, false
			}
			v = a[s.index]
		}
	}
	return v, true
}

// decide builds the result for a status named by a rule.
func decide(then, detail string, ob *observation, ipCountry string) check.Result {
	if detail == "" {
		detail = fmt.Sprintf("HTTP %d", ob.resp.Status)
	}
	var res check.Result
	switch then {
	case "ok":
		res = check.OKRes("", detail)
	case "partial":
		res = check.PartialRes("", detail)
	case "region":
		res = check.RegionRes(ipCountry, detail)
	case "challenge":
		res = check.FlaggedRes(ipCountry, detail).AsSignal()
	case "flagged":
		res = check.FlaggedRes(ipCountry, detail)
	default:
		res = check.FailedRes(detail)
	}
	res.LatencyMs = ob.latency.Milliseconds()
	return res
}

// auto is the generic verdict: walls, then 2xx = ok, 451 = region, 403 = possibly blocked, else failed.
func auto(r *check.Response, ipCountry string) check.Result {
	if w := check.Wall(r); w != "" {
		if check.IsChallengeWall(w) {
			return check.FlaggedRes(ipCountry, w+" (a browser may pass)").AsSignal()
		}
		return check.FlaggedRes(ipCountry, w+" shown")
	}
	switch {
	case r.Status >= 200 && r.Status < 300:
		return check.OKRes("", fmt.Sprintf("HTTP %d", r.Status))
	case r.Status == 451:
		return check.RegionRes(ipCountry, "HTTP 451 (unavailable for legal reasons)").AsSignal()
	case r.Status == 403:
		return check.FlaggedRes(ipCountry, "HTTP 403 (possibly blocked for this IP)").AsSignal()
	}
	return check.FailedRes(fmt.Sprintf("HTTP %d", r.Status))
}
