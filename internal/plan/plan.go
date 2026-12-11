// Package plan runs the built-in checks from a signed plan that the service sends (README «What runs where»).
//
// A plan lists, per service, the requests to make and the facts to take from each answer (extracts: a header, a
// cookie, a JSON value, a regex match). It holds no verdicts: the observations go to the classify API, which
// returns the statuses. The binary refuses any plan step whose host is not in its embedded destination allowlist,
// so the service cannot point an agent at a new host; a new built-in service needs a release.
package plan

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"exitdial.com/checker/internal/expect"
)

// Level is the plan feature level this binary executes. A step with a higher "need" is skipped as unsupported,
// so a newer plan still runs on an older binary.
const Level = 1

// Limits on a plan (a signed plan is trusted to be ours; these keep a bug on our side bounded).
const (
	MaxServices   = 600
	MaxProfiles   = 50
	MaxSteps      = 8
	MaxExtracts   = 32
	MaxConds      = 8
	MaxHeaders    = 20
	MaxCookies    = 8
	MaxReqBody    = 16 << 10
	MaxBody       = 4 << 20
	MaxStopPad    = 64 << 10
	MaxRegex      = 400
	MaxValues     = 256 // values per extract (all: true)
	MaxValueBytes = 512 // bytes per value sent to classify
	MaxTemplate   = 40  // bytes of a value put into a URL path
)

// Plan is the signed payload.
type Plan struct {
	V       int    `json:"v"`
	ID      string `json:"id"`
	Issued  int64  `json:"issued"`
	Expires int64  `json:"expires"`
	Canary  string `json:"canary,omitempty"`
	// Scope is "sample" when the service sent part of the plan (no account key): Total says how many services the
	// full plan has. Empty = the full plan.
	Scope    string    `json:"scope,omitempty"`
	Total    int       `json:"total,omitempty"`
	Services []Service `json:"services"`
	// Aliases maps old service ids to the built-in service that replaced them (e.g. "api-anthropic" ->
	// "anthropicapi"): both ids are accepted by --only, profiles and the cabinet; results carry the built-in id.
	Aliases map[string]string `json:"aliases,omitempty"`
	// Profiles are the built-in expectation profiles (check --expect), versioned.
	Profiles []expect.Profile `json:"profiles,omitempty"`
}

// Canonical is the built-in id for id: itself, or the service an alias names.
func (p *Plan) Canonical(id string) string {
	if c, ok := p.Aliases[id]; ok {
		return c
	}
	return id
}

// Service is one built-in service: catalogue facts and its request steps.
type Service struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Category string `json:"category"`
	Homepage string `json:"homepage"`
	// Pack names an opt-in group (e.g. "ai-api"): such a service runs only when asked for (--pack, --only, a
	// profile naming it), never in a default run.
	Pack  string `json:"pack,omitempty"`
	Steps []Step `json:"steps"`
}

// Step is one request and what to take from its answer.
type Step struct {
	ID         string            `json:"id"`
	Need       int               `json:"need,omitempty"`
	Method     string            `json:"method,omitempty"`
	URL        string            `json:"url"`
	Headers    map[string]string `json:"headers,omitempty"`
	Body       string            `json:"body,omitempty"`
	MaxBody    int64             `json:"maxBody,omitempty"`
	StopAfter  string            `json:"stopAfter,omitempty"`
	StopPad    int               `json:"stopPad,omitempty"`
	NoRedirect bool              `json:"noRedirect,omitempty"`
	// Bare sends no browser-like default headers, only a User-Agent (and the step's own headers): an API client.
	Bare bool `json:"bare,omitempty"`
	// Cookies are set for the step's URL before the request (a consent cookie, for example).
	Cookies map[string]string `json:"cookies,omitempty"`
	// If lists conditions on earlier steps; all must hold, otherwise the step is skipped.
	If []Cond    `json:"if,omitempty"`
	X  []Extract `json:"x,omitempty"`
}

// Cond tests an earlier step: an extract (X) or a field (F: status, wall, host, path, err).
type Cond struct {
	Step string  `json:"step"`
	X    string  `json:"x,omitempty"`
	F    string  `json:"f,omitempty"`
	Eq   *string `json:"eq,omitempty"`
	Ne   *string `json:"ne,omitempty"`
	Re   string  `json:"re,omitempty"`
	Has  *bool   `json:"has,omitempty"`

	re *regexp.Regexp
}

// Extract takes a fact from an answer. The source is the body (default), a header, a cookie of the final URL, a
// JSON value, the page title or an earlier extract of the same step (In); an optional regex (Re) then picks from it.
type Extract struct {
	N       string  `json:"n"`
	Header  string  `json:"header,omitempty"`
	Cookie  string  `json:"cookie,omitempty"`
	JSON    *string `json:"json,omitempty"`
	As      string  `json:"as,omitempty"` // for JSON: value (default), type or len
	Title   bool    `json:"title,omitempty"`
	In      string  `json:"in,omitempty"`
	Lim     int     `json:"lim,omitempty"`     // body: only the first Lim bytes
	Visible bool    `json:"visible,omitempty"` // body: drop <script> and <style> first
	Re      string  `json:"re,omitempty"`
	G       int     `json:"g,omitempty"`
	All     bool    `json:"all,omitempty"`
	Tmp     bool    `json:"tmp,omitempty"` // used by later extracts only, not sent

	re *regexp.Regexp
}

var (
	idRe       = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)
	stepIDRe   = regexp.MustCompile(`^[a-z][a-z0-9]{0,15}$`)
	nameRe     = regexp.MustCompile(`^[a-z][a-zA-Z0-9]{0,23}$`)
	tmplRe     = regexp.MustCompile(`\{([a-z][a-z0-9]{0,15})\.([a-z][a-zA-Z0-9]{0,23})\}`)
	tmplValRe  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,40}$`)
	tokenRe    = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,64}$")
	cookieVal  = regexp.MustCompile(`^[A-Za-z0-9!#$%&'()*+./:<=>?@\[\]^_{|}~-]{0,128}$`)
	badHeaders = map[string]bool{"host": true, "content-length": true, "transfer-encoding": true, "connection": true}
	fields     = map[string]bool{"status": true, "wall": true, "host": true, "path": true, "err": true}
	methods    = map[string]bool{"": true, "GET": true, "HEAD": true, "POST": true, "OPTIONS": true}
	jsonAs     = map[string]bool{"": true, "value": true, "type": true, "len": true}
)

// Validate checks the plan's shape and compiles its regexes. Hosts are not checked here: a step outside the
// allowlist is skipped at run time, so the other services still run.
func (p *Plan) Validate() error {
	if p.V != 1 {
		return fmt.Errorf("plan version %d is not supported", p.V)
	}
	if len(p.Services) == 0 || len(p.Services) > MaxServices {
		return fmt.Errorf("plan has %d services", len(p.Services))
	}
	seen := map[string]bool{}
	for i := range p.Services {
		s := &p.Services[i]
		if !idRe.MatchString(s.ID) || seen[s.ID] {
			return fmt.Errorf("service %d: bad or repeated id %q", i, s.ID)
		}
		seen[s.ID] = true
		if s.Title == "" || len(s.Title) > 80 || hasControl(s.Title) || hasControl(s.Category) || hasControl(s.Homepage) {
			return fmt.Errorf("service %s: bad catalogue fields", s.ID)
		}
		if s.Pack != "" && !idRe.MatchString(s.Pack) {
			return fmt.Errorf("service %s: bad pack name", s.ID)
		}
		if len(s.Steps) == 0 || len(s.Steps) > MaxSteps {
			return fmt.Errorf("service %s: %d steps", s.ID, len(s.Steps))
		}
		done := map[string]map[string]bool{}
		for j := range s.Steps {
			if err := s.Steps[j].validate(done); err != nil {
				return fmt.Errorf("service %s step %d: %w", s.ID, j, err)
			}
		}
	}
	for a, id := range p.Aliases {
		if !idRe.MatchString(a) || seen[a] || !seen[id] {
			return fmt.Errorf("alias %q: must be an unused id naming a service of the plan", a)
		}
	}
	if len(p.Profiles) > MaxProfiles {
		return fmt.Errorf("plan has %d profiles", len(p.Profiles))
	}
	refs := map[string]bool{}
	for i := range p.Profiles {
		pr := &p.Profiles[i]
		if err := pr.Validate(); err != nil {
			return err
		}
		if refs[pr.Ref()] {
			return fmt.Errorf("profile %s twice", pr.Ref())
		}
		refs[pr.Ref()] = true
		for k := range pr.Expect {
			if !seen[k] {
				return fmt.Errorf("profile %s names %q, which the plan does not check", pr.Ref(), k)
			}
		}
	}
	return nil
}

func (st *Step) validate(done map[string]map[string]bool) error {
	if !stepIDRe.MatchString(st.ID) || done[st.ID] != nil {
		return fmt.Errorf("bad or repeated step id %q", st.ID)
	}
	names := map[string]bool{}
	defer func() { done[st.ID] = names }()
	if st.Need > Level {
		return nil // skipped at run time; its fields may use features this binary does not know
	}
	if !methods[st.Method] {
		return fmt.Errorf("method %q", st.Method)
	}
	for _, m := range tmplRe.FindAllStringSubmatch(st.URL, -1) {
		if done[m[1]] == nil || !done[m[1]][m[2]] {
			return fmt.Errorf("url uses {%s.%s}, which no earlier step extracts", m[1], m[2])
		}
	}
	u, err := url.Parse(tmplRe.ReplaceAllString(st.URL, "x"))
	if err != nil || u.Scheme != "https" || u.User != nil || u.Host == "" || strings.ContainsAny(st.URL[:min(len(st.URL), len("https://")+len(u.Host))], "{}") {
		return errors.New("url must be https, without user info, with a fixed host")
	}
	if len(st.Headers) > MaxHeaders {
		return errors.New("too many headers")
	}
	for k, v := range st.Headers {
		if !tokenRe.MatchString(k) || badHeaders[strings.ToLower(k)] || len(v) > 1024 || hasControl(v) {
			return fmt.Errorf("header %q", k)
		}
	}
	if len(st.Body) > MaxReqBody || (st.Body != "" && (st.Method == "" || st.Method == "GET" || st.Method == "HEAD")) {
		return errors.New("body too large or not allowed with this method")
	}
	if st.MaxBody < 0 || st.MaxBody > MaxBody || st.StopPad < 0 || st.StopPad > MaxStopPad || len(st.StopAfter) > 200 {
		return errors.New("read limits out of range")
	}
	if len(st.Cookies) > MaxCookies {
		return errors.New("too many cookies")
	}
	for k, v := range st.Cookies {
		if !tokenRe.MatchString(k) || !cookieVal.MatchString(v) {
			return fmt.Errorf("cookie %q", k)
		}
	}
	if len(st.If) > MaxConds {
		return errors.New("too many conditions")
	}
	for i := range st.If {
		c := &st.If[i]
		if done[c.Step] == nil {
			return fmt.Errorf("condition on %q, which is not an earlier step", c.Step)
		}
		if (c.X == "") == (c.F == "") || (c.X != "" && !done[c.Step][c.X]) || (c.F != "" && !fields[c.F]) {
			return fmt.Errorf("condition %d: name one extract of that step or one field", i)
		}
		ops := 0
		for _, set := range []bool{c.Eq != nil, c.Ne != nil, c.Re != "", c.Has != nil} {
			if set {
				ops++
			}
		}
		if ops != 1 {
			return fmt.Errorf("condition %d: exactly one of eq, ne, re, has", i)
		}
		if c.Re != "" {
			if c.re, err = compile(c.Re); err != nil {
				return fmt.Errorf("condition %d: %w", i, err)
			}
		}
	}
	if len(st.X) > MaxExtracts {
		return errors.New("too many extracts")
	}
	for i := range st.X {
		x := &st.X[i]
		if !nameRe.MatchString(x.N) || names[x.N] {
			return fmt.Errorf("extract %d: bad or repeated name %q", i, x.N)
		}
		src := 0
		for _, set := range []bool{x.Header != "", x.Cookie != "", x.JSON != nil, x.Title, x.In != ""} {
			if set {
				src++
			}
		}
		switch {
		case src > 1:
			return fmt.Errorf("extract %s: one source at most", x.N)
		case x.In != "" && !names[x.In]:
			return fmt.Errorf("extract %s: in %q is not an earlier extract of this step", x.N, x.In)
		case x.Header != "" && !tokenRe.MatchString(x.Header), x.Cookie != "" && !tokenRe.MatchString(x.Cookie):
			return fmt.Errorf("extract %s: bad header or cookie name", x.N)
		case !jsonAs[x.As] || (x.As != "" && x.JSON == nil):
			return fmt.Errorf("extract %s: as is for json only (value, type, len)", x.N)
		case x.JSON != nil && len(*x.JSON) > 200:
			return fmt.Errorf("extract %s: json path too long", x.N)
		case x.Lim < 0 || x.Lim > MaxBody || x.G < 0 || x.G > 9:
			return fmt.Errorf("extract %s: lim or g out of range", x.N)
		case (x.Lim > 0 || x.Visible) && src > 0:
			return fmt.Errorf("extract %s: lim and visible apply to the body only", x.N)
		case src == 0 && x.Re == "":
			return fmt.Errorf("extract %s: the body needs a regex", x.N)
		case (x.G > 0 || x.All) && x.Re == "":
			return fmt.Errorf("extract %s: g and all need a regex", x.N)
		}
		if x.Re != "" {
			if x.re, err = compile(x.Re); err != nil {
				return fmt.Errorf("extract %s: %w", x.N, err)
			}
			if x.G > x.re.NumSubexp() {
				return fmt.Errorf("extract %s: the regex has no group %d", x.N, x.G)
			}
		}
		names[x.N] = true
	}
	return nil
}

func compile(s string) (*regexp.Regexp, error) {
	if len(s) > MaxRegex {
		return nil, fmt.Errorf("regex longer than %d characters", MaxRegex)
	}
	return regexp.Compile(s)
}

func hasControl(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f })
}
