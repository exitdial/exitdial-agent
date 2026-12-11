package plan

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"exitdial.com/checker/internal/check"
)

// Obs is what one step saw. Only facts the plan asked for are kept; bodies never leave the machine.
type Obs struct {
	// Skip says why the step did not run: if (a condition failed), template (no usable value for the URL),
	// allowlist (host not allowed by this binary), unsupported (needs a newer binary).
	Skip   string `json:"skip,omitempty"`
	Status int    `json:"status,omitempty"`
	Host   string `json:"host,omitempty"` // final host, after redirects
	Path   string `json:"path,omitempty"` // final path
	Size   int    `json:"size,omitempty"` // bytes read
	Wall   string `json:"wall,omitempty"` // generic anti-bot wall (check.Wall)
	// Err is a fixed network error category (check.NetErr, without text from the other side); ErrStatus its status.
	Err       string              `json:"err,omitempty"`
	ErrStatus check.Status        `json:"errStatus,omitempty"`
	Ms        int64               `json:"ms,omitempty"`
	X         map[string][]string `json:"x,omitempty"`

	raw map[string][]string
}

// ServiceObs is one service's observations, sent to classify.
type ServiceObs struct {
	ID    string          `json:"id"`
	Ms    int64           `json:"ms"`
	Steps map[string]*Obs `json:"steps"`
	// Panic is set when the run of this service crashed (a bug on our side).
	Panic string `json:"panic,omitempty"`
}

// Options for Run.
type Options struct {
	Concurrency int
	Timeout     time.Duration // per service
	NewClient   func() *check.Client
	// Audit is told every request before it is made (host and path).
	Audit func(host, path string)
	// Refused is told when a step's host is not in the allowlist.
	Refused func(service, host string)
	OnDone  func(ServiceObs)
}

// Run executes the plan's services, several at a time, each with its own client (cookies stay per service).
func Run(ctx context.Context, p *Plan, o Options) []ServiceObs {
	if o.Concurrency <= 0 {
		o.Concurrency = 8
	}
	if o.Timeout <= 0 {
		o.Timeout = 10 * time.Second
	}
	if o.NewClient == nil {
		o.NewClient = func() *check.Client { return check.NewClient(check.ClientOptions{}) }
	}
	out := make([]ServiceObs, len(p.Services))
	sem := make(chan struct{}, o.Concurrency)
	var wg sync.WaitGroup
	var mu sync.Mutex
	for i := range p.Services {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			out[i] = RunService(ctx, &p.Services[i], o.NewClient(), o)
			if o.OnDone != nil {
				mu.Lock()
				o.OnDone(out[i])
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	return out
}

// RunService runs one service's steps in order with client c.
func RunService(ctx context.Context, s *Service, c *check.Client, o Options) (so ServiceObs) {
	if o.Timeout <= 0 {
		o.Timeout = 10 * time.Second
	}
	start := time.Now()
	so = ServiceObs{ID: s.ID, Steps: map[string]*Obs{}}
	defer func() {
		if p := recover(); p != nil {
			so.Panic = fmt.Sprint(p)
		}
		so.Ms = time.Since(start).Milliseconds()
	}()
	cctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	for i := range s.Steps {
		st := &s.Steps[i]
		so.Steps[st.ID] = runStep(cctx, s.ID, st, c, so.Steps, o)
	}
	return so
}

func runStep(ctx context.Context, svc string, st *Step, c *check.Client, done map[string]*Obs, o Options) *Obs {
	if st.Need > Level {
		return &Obs{Skip: "unsupported"}
	}
	for _, cd := range st.If {
		if !cd.holds(done) {
			return &Obs{Skip: "if"}
		}
	}
	raw, ok := fill(st.URL, done)
	if !ok {
		return &Obs{Skip: "template"}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil {
		return &Obs{Skip: "template"}
	}
	if !Allowed(u.Hostname()) {
		if o.Refused != nil {
			o.Refused(svc, u.Hostname())
		}
		return &Obs{Skip: "allowlist"}
	}
	for k, v := range st.Cookies {
		c.SetCookie(u.String(), k, v)
	}
	hdr := http.Header{}
	for k, v := range st.Headers {
		hdr.Set(k, v)
	}
	if o.Audit != nil {
		o.Audit(u.Host, u.Path)
	}
	var body []byte
	if st.Body != "" {
		body = []byte(st.Body)
	}
	t0 := time.Now()
	r, err := c.Do(ctx, check.Req{Method: st.Method, URL: u.String(), Header: hdr, Body: body, NoRedirect: st.NoRedirect,
		NoBrowserHeaders: st.Bare, MaxBody: st.MaxBody, StopAfter: st.StopAfter, StopPad: st.StopPad,
		// a redirect leaves the allowlisted host: https and public targets only, and each hop is in the audit log
		OnRedirect: func(next *http.Request, _ []*http.Request) error {
			if err := check.BuiltinRedirect(next); err != nil {
				return err
			}
			if o.Audit != nil {
				o.Audit(next.URL.Host, next.URL.Path)
			}
			return nil
		}})
	ob := &Obs{Ms: time.Since(t0).Milliseconds()}
	if err != nil {
		res := check.NetErr(err)
		ob.Err, ob.ErrStatus = res.Detail, res.Status
		if strings.HasPrefix(ob.Err, "Network error") {
			ob.Err = "Network error" // the rest can be text the other side sent
		}
		return ob
	}
	ob.Status, ob.Size, ob.Wall = r.Status, len(r.Body), check.Wall(r)
	if r.URL != nil {
		ob.Host, ob.Path = r.URL.Hostname(), r.URL.Path
	}
	ob.raw = extract(st.X, r, c)
	for _, x := range st.X {
		if vs := ob.raw[x.N]; len(vs) > 0 && !x.Tmp {
			if ob.X == nil {
				ob.X = map[string][]string{}
			}
			out := make([]string, len(vs))
			for i, v := range vs {
				out[i] = clipBytes(v, MaxValueBytes)
			}
			ob.X[x.N] = out
		}
	}
	return ob
}

// holds evaluates a condition against the steps run so far.
func (cd Cond) holds(done map[string]*Obs) bool {
	o := done[cd.Step]
	var v string
	var has bool
	if o != nil && o.Skip == "" {
		if cd.X != "" {
			if vs := o.raw[cd.X]; len(vs) > 0 {
				v, has = vs[0], true
			}
		} else {
			switch cd.F {
			case "status":
				if o.Status > 0 {
					v = strconv.Itoa(o.Status)
				}
			case "wall":
				v = o.Wall
			case "host":
				v = o.Host
			case "path":
				v = o.Path
			case "err":
				v = o.Err
			}
			has = v != ""
		}
	}
	switch {
	case cd.Eq != nil:
		return has && v == *cd.Eq
	case cd.Ne != nil:
		return !has || v != *cd.Ne
	case cd.re != nil:
		return has && cd.re.MatchString(v)
	case cd.Has != nil:
		return has == *cd.Has
	}
	return false
}

// fill puts earlier extracts into the URL's {step.name} placeholders; only short path-safe values are used.
func fill(u string, done map[string]*Obs) (string, bool) {
	ok := true
	out := tmplRe.ReplaceAllStringFunc(u, func(m string) string {
		sm := tmplRe.FindStringSubmatch(m)
		if o := done[sm[1]]; o != nil {
			if vs := o.raw[sm[2]]; len(vs) > 0 && tmplValRe.MatchString(vs[0]) {
				return vs[0]
			}
		}
		ok = false
		return ""
	})
	return out, ok
}

func extract(xs []Extract, r *check.Response, c *check.Client) map[string][]string {
	vals := map[string][]string{}
	var doc any
	parsed, valid := false, false
	for _, x := range xs {
		var src []string
		var body []byte
		switch {
		case x.Header != "":
			if v := r.Header.Get(x.Header); v != "" {
				src = []string{v}
			}
		case x.Cookie != "":
			if r.URL != nil {
				if v := c.Cookie(r.URL.String(), x.Cookie); v != "" {
					src = []string{v}
				}
			}
		case x.Title:
			if m := titleRe.FindSubmatch(r.Body); m != nil {
				src = []string{string(m[1])}
			}
		case x.In != "":
			src = vals[x.In]
		case x.JSON != nil:
			if !parsed {
				parsed = true
				dec := json.NewDecoder(bytes.NewReader(r.Body))
				dec.UseNumber()
				valid = dec.Decode(&doc) == nil
			}
			src = jsonExtract(doc, valid, *x.JSON, x.As)
		default:
			body = r.Body
			if x.Lim > 0 && len(body) > x.Lim {
				body = body[:x.Lim]
			}
			if x.Visible {
				body = VisibleText(body)
			}
		}
		var out []string
		switch {
		case x.re == nil:
			out = src
		case body != nil:
			out = match(x.re, body, x.G, x.All)
		default:
			for _, s := range src {
				out = append(out, match(x.re, []byte(s), x.G, x.All)...)
				if len(out) > 0 && !x.All {
					break
				}
			}
		}
		if len(out) > MaxValues {
			out = out[:MaxValues]
		}
		if len(out) > 0 {
			vals[x.N] = out
		}
	}
	return vals
}

func match(re *regexp.Regexp, b []byte, g int, all bool) []string {
	if !all {
		if m := re.FindSubmatchIndex(b); m != nil && m[2*g] >= 0 {
			return []string{string(b[m[2*g]:m[2*g+1]])}
		}
		return nil
	}
	var out []string
	for _, m := range re.FindAllSubmatchIndex(b, MaxValues) {
		if m[2*g] >= 0 {
			out = append(out, string(b[m[2*g]:m[2*g+1]]))
		}
	}
	return out
}

// jsonExtract reads a dotted path (a.b[0].c) from a JSON document. Keys match exactly, else case-insensitively,
// as encoding/json does. as: value (strings as they are, anything else as compact JSON), type, or len (bytes of
// the compact JSON). type is "invalid" when the body is not JSON and "missing" when the path is absent.
func jsonExtract(doc any, valid bool, path, as string) []string {
	if !valid {
		if as == "type" {
			return []string{"invalid"}
		}
		return nil
	}
	v, ok := lookup(doc, path)
	if !ok {
		if as == "type" {
			return []string{"missing"}
		}
		return nil
	}
	switch as {
	case "type":
		switch v.(type) {
		case map[string]any:
			return []string{"object"}
		case []any:
			return []string{"array"}
		case string:
			return []string{"string"}
		case json.Number:
			return []string{"number"}
		case bool:
			return []string{"bool"}
		}
		return []string{"null"}
	case "len":
		b, _ := json.Marshal(v)
		return []string{strconv.Itoa(len(b))}
	}
	if s, ok := v.(string); ok {
		return []string{s}
	}
	b, _ := json.Marshal(v)
	return []string{string(b)}
}

func lookup(v any, path string) (any, bool) {
	path = strings.TrimPrefix(strings.TrimPrefix(path, "$"), ".")
	if path == "" {
		return v, true
	}
	for _, part := range strings.Split(path, ".") {
		key, idx, _ := strings.Cut(part, "[")
		if key != "" {
			m, ok := v.(map[string]any)
			if !ok {
				return nil, false
			}
			if v, ok = m[key]; !ok {
				found := false
				for k, mv := range m {
					if strings.EqualFold(k, key) {
						v, found = mv, true
						break
					}
				}
				if !found {
					return nil, false
				}
			}
		}
		for idx != "" {
			end := strings.IndexByte(idx, ']')
			if end < 0 {
				return nil, false
			}
			n, err := strconv.Atoi(idx[:end])
			a, ok := v.([]any)
			if err != nil || !ok || n < 0 || n >= len(a) {
				return nil, false
			}
			v = a[n]
			idx = strings.TrimPrefix(idx[end+1:], "[")
		}
	}
	return v, true
}

var (
	titleRe       = regexp.MustCompile(`(?is)<title[^>]*>\s*([^<]*?)\s*</title>`)
	scriptStyleRe = regexp.MustCompile(`(?is)<script\b.*?</script\s*>|<style\b.*?</style\s*>`)
	openTagRe     = regexp.MustCompile(`(?i)<script\b|<style\b`)
)

// VisibleText drops <script> and <style> blocks (an unterminated one to the end), leaving what a reader sees.
func VisibleText(b []byte) []byte {
	b = scriptStyleRe.ReplaceAll(b, nil)
	if i := openTagRe.FindIndex(b); i != nil {
		b = b[:i[0]]
	}
	return b
}

func clipBytes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}
