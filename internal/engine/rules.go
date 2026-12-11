// Package engine runs declarative checks: one https request and an ordered list of matchers that turn the
// answer into a status. It holds no service-specific rules; custom checks come from the
// customer's own file.
package engine

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"exitdial.com/checker/internal/brand"
)

// Safety limits for custom checks.
const (
	// MaxChecks is the most checks one file may hold (the largest plan's cap; the cloud enforces the plan's own).
	MaxChecks = 500
	// MaxRedirects keeps a check to at most 5 requests: the request and up to 4 redirects.
	MaxRedirects = 4
	// MaxBody is how much of an answer is read and matched.
	MaxBody = 256 << 10
	// MaxRequestBody caps a request body.
	MaxRequestBody = 16 << 10
	// MaxHeaders and MaxHeaderValue cap request headers.
	MaxHeaders     = 20
	MaxHeaderValue = 1024
	// DefaultTimeout and MaxTimeout bound one check; Budget bounds the whole set.
	DefaultTimeout = 10 * time.Second
	MaxTimeout     = 30 * time.Second
	Budget         = 120 * time.Second
	// MaxRegex is the longest bodyRegex pattern.
	MaxRegex = 200
	// MaxFileSize is the largest rules file read.
	MaxFileSize = 1 << 20
	// MaxRules caps the matchers of one check, MaxPathSegments a json path.
	MaxRules        = 50
	MaxPathSegments = 32
	// MaxDetail and MaxTitle match the result document's limits.
	MaxDetail = 80
	MaxTitle  = 60
)

// File is a rules file (version 1, JSON or YAML).
type File struct {
	Version int   `json:"version"`
	Checks  []Def `json:"checks"`
}

// Def is one custom check.
type Def struct {
	ID      string  `json:"id"`
	Title   string  `json:"title"`
	Request Request `json:"request"`
	Match   []Rule  `json:"match"`
	// Default decides when no rule matches: "auto" (default) or a status.
	Default string `json:"default"`

	// remote marks a check that came from the cabinet (the agent's remote config) rather than a local file: it
	// never reaches private targets, and it reads a secret only for an origin granted on this machine.
	remote bool
}

// Remote returns copies of defs marked as coming from the cabinet (see Def.IsRemote).
func Remote(defs []Def) []Def {
	out := make([]Def, len(defs))
	for i, d := range defs {
		d.remote = true
		out[i] = d
	}
	return out
}

// IsRemote reports a check from the cabinet: strict public-only targets whatever --allow-private-targets says, and
// ${env:NAME} only for an origin listed in NAME_ORIGINS on this machine.
func (d Def) IsRemote() bool { return d.remote }

// OriginsSuffix names the variable that grants a secret to origins for cabinet checks:
// EXITDIAL_RULE_BILLING_TOKEN_ORIGINS=https://api.billing.example,https://api2.billing.example:8443
const OriginsSuffix = "_ORIGINS"

// Request is what the check fetches.
type Request struct {
	Method string `json:"method"`
	URL    string `json:"url"`
	// Headers may hold ${env:NAME}, resolved on this machine when the check runs.
	Headers         map[string]string `json:"headers"`
	Body            string            `json:"body"`
	FollowRedirects *bool             `json:"followRedirects"`
	TimeoutMs       int               `json:"timeoutMs"`
}

// Rule maps an answer to a status when every condition in When holds.
type Rule struct {
	When   When   `json:"when"`
	Then   string `json:"then"`
	Detail string `json:"detail"`
}

// When lists conditions; all set ones must hold. An empty When always matches.
type When struct {
	Status          []json.RawMessage `json:"status"`
	FinalHost       string            `json:"finalHost"`
	FinalPathPrefix string            `json:"finalPathPrefix"`
	Redirected      *bool             `json:"redirected"`
	BodyContains    string            `json:"bodyContains"`
	BodyRegex       string            `json:"bodyRegex"`
	Header          *HeaderCond       `json:"header"`
	JSON            *JSONCond         `json:"json"`
	LatencyOverMs   int               `json:"latencyOverMs"`
	Wall            *bool             `json:"wall"`

	ranges [][2]int
	re     *regexp.Regexp
	path   []pathSeg
}

// HeaderCond tests a response header (name is case-insensitive; values compare case-insensitively).
type HeaderCond struct {
	Name     string  `json:"name"`
	Equals   *string `json:"equals"`
	Contains string  `json:"contains"`
}

// JSONCond tests a value in a JSON answer, at a path like data.items[0].country.
type JSONCond struct {
	Path   string          `json:"path"`
	Equals json.RawMessage `json:"equals"`
	Exists *bool           `json:"exists"`
}

type pathSeg struct {
	key   string
	index int // -1 for a key
}

// Statuses a rule may decide. "challenge" is flagged with confidence signal on the wire.
var thenStatuses = map[string]bool{"ok": true, "partial": true, "region": true, "challenge": true, "flagged": true, "failed": true}

var (
	idRe      = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)
	envRefRe  = regexp.MustCompile(`\$\{env:([^}]*)\}`)
	envNameRe = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)
	// numericLabel is a last label that makes the host an IPv4 address in some notation (127.1, 0x7f.1, 0177.0.0.1)
	numericLabel = regexp.MustCompile(`^(?:[0-9]+|0x[0-9a-f]*)$`)
	headerName   = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")
	// headers the HTTP stack owns
	forbiddenHeaders = map[string]bool{"host": true, "content-length": true, "transfer-encoding": true, "connection": true, "te": true, "upgrade": true, "trailer": true}
	methods          = map[string]bool{"GET": true, "HEAD": true, "POST": true, "OPTIONS": true}
)

// Load reads and validates a rules file.
func Load(path string) ([]Def, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read rules: %w", err)
	}
	defer f.Close()
	var buf bytes.Buffer
	n, err := buf.ReadFrom(io.LimitReader(f, MaxFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("cannot read rules: %w", err)
	}
	if n > MaxFileSize {
		return nil, fmt.Errorf("rules file is larger than %d bytes", MaxFileSize)
	}
	if FormatOf(path, buf.Bytes()) == FormatYAML {
		return ParseYAML(buf.Bytes())
	}
	return Parse(buf.Bytes())
}

// Parse decodes and validates rules written in JSON (unknown fields are errors, so a typo does not silently
// disable a rule).
func Parse(data []byte) ([]Def, error) {
	return parseJSON(data, "JSON")
}

func parseJSON(data []byte, format string) ([]Def, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var f File
	if err := dec.Decode(&f); err != nil {
		var ute *json.UnmarshalTypeError
		switch {
		case errors.As(err, &ute) && ute.Field != "":
			return nil, fmt.Errorf("rules: %s: expected %s, got %s", ute.Field, ute.Type, ute.Value)
		case strings.HasPrefix(err.Error(), "json: unknown field "):
			return nil, fmt.Errorf("rules: unknown field %s (check the spelling; see /docs/custom-checks)", strings.TrimPrefix(err.Error(), "json: unknown field "))
		}
		return nil, fmt.Errorf("rules are not valid %s for this format: %w", format, err)
	}
	if dec.More() {
		return nil, errors.New("rules: unexpected data after the JSON object")
	}
	if err := f.validate(); err != nil {
		return nil, err
	}
	return f.Checks, nil
}

// ValidationError lists every problem found, with its place in the file.
type ValidationError struct{ Problems []string }

func (e *ValidationError) Error() string {
	const show = 10
	p := e.Problems
	more := ""
	if len(p) > show {
		more = fmt.Sprintf("\n  ... and %d more", len(p)-show)
		p = p[:show]
	}
	return "invalid rules:\n  " + strings.Join(p, "\n  ") + more
}

func (f *File) validate() error {
	var probs []string
	bad := func(format string, a ...any) { probs = append(probs, fmt.Sprintf(format, a...)) }
	if f.Version != 1 {
		bad("version: must be 1")
	}
	if len(f.Checks) == 0 {
		bad("checks: at least one check is needed")
	}
	if len(f.Checks) > MaxChecks {
		bad("checks: at most %d checks per file", MaxChecks)
	}
	seen := map[string]bool{}
	for i := range f.Checks {
		d := &f.Checks[i]
		p := fmt.Sprintf("checks[%d]", i)
		if !idRe.MatchString(d.ID) {
			bad("%s.id: use 1-40 of a-z, 0-9 and -, starting with a letter or digit", p)
		} else if seen[d.ID] {
			bad("%s.id: %q is used twice", p, d.ID)
		}
		seen[d.ID] = true
		if d.Title == "" || utf8.RuneCountInString(d.Title) > MaxTitle || hasControl(d.Title) {
			bad("%s.title: 1-%d characters, no control characters", p, MaxTitle)
		}
		validateRequest(&d.Request, p+".request", bad)
		if len(d.Match) > MaxRules {
			bad("%s.match: at most %d rules per check", p, MaxRules)
		}
		for j := range d.Match {
			validateRule(&d.Match[j], fmt.Sprintf("%s.match[%d]", p, j), bad)
		}
		if d.Default != "" && d.Default != "auto" && !thenStatuses[d.Default] {
			bad("%s.default: \"auto\" or one of ok, partial, region, challenge, flagged, failed", p)
		}
	}
	if len(probs) > 0 {
		return &ValidationError{Problems: probs}
	}
	return nil
}

func validateRequest(r *Request, p string, bad func(string, ...any)) {
	if r.Method == "" {
		r.Method = "GET"
	}
	r.Method = strings.ToUpper(r.Method)
	if !methods[r.Method] {
		bad("%s.method: GET, HEAD, POST or OPTIONS", p)
	}
	if err := checkURL(r.URL); err != nil {
		bad("%s.url: %s", p, err)
	}
	if strings.Contains(r.URL, "${") || strings.Contains(r.Body, "${env:") {
		bad("%s: ${env:...} is allowed only in header values (secrets must not end up in URLs or bodies)", p)
	}
	if len(r.Body) > MaxRequestBody {
		bad("%s.body: at most %d bytes", p, MaxRequestBody)
	}
	if r.Body != "" && (r.Method == "GET" || r.Method == "HEAD") {
		bad("%s.body: a %s request has no body", p, r.Method)
	}
	if len(r.Headers) > MaxHeaders {
		bad("%s.headers: at most %d", p, MaxHeaders)
	}
	for k, v := range r.Headers {
		switch {
		case !headerName.MatchString(k):
			bad("%s.headers: %q is not a valid header name", p, k)
		case forbiddenHeaders[strings.ToLower(k)]:
			bad("%s.headers: %s cannot be set", p, k)
		}
		if len(v) > MaxHeaderValue || strings.ContainsAny(v, "\r\n\x00") {
			bad("%s.headers.%s: at most %d bytes, one line", p, k, MaxHeaderValue)
		}
		for _, m := range envRefRe.FindAllStringSubmatch(v, -1) {
			switch {
			case !envNameRe.MatchString(m[1]):
				bad("%s.headers.%s: ${env:%s}: names use A-Z, 0-9 and _", p, k, m[1])
			case !strings.HasPrefix(m[1], brand.RuleEnvPrefix) || len(m[1]) == len(brand.RuleEnvPrefix):
				bad("%s.headers.%s: ${env:%s}: only variables named %s... can be read by checks, so a rules file cannot read the agent's own settings or other secrets on the machine", p, k, m[1], brand.RuleEnvPrefix)
			}
		}
	}
	if r.TimeoutMs < 0 || time.Duration(r.TimeoutMs)*time.Millisecond > MaxTimeout {
		bad("%s.timeoutMs: 0 (default %s) to %d", p, DefaultTimeout, MaxTimeout.Milliseconds())
	}
}

// checkURL applies the target rules that need no DNS: https, a DNS name (no IP literal, no localhost), no
// credentials.
func checkURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || raw == "" {
		return errors.New("not a valid URL")
	}
	if u.Scheme != "https" {
		return errors.New("must start with https://: plain http is refused, so answers cannot be altered on the way")
	}
	if u.User != nil {
		return errors.New("must not contain credentials; use a header with ${env:NAME}")
	}
	return checkHost(u.Hostname())
}

func checkHost(host string) error {
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	labels := strings.Split(h, ".")
	switch {
	case h == "":
		return errors.New("has no host")
	case len(h) > 253 || slices.ContainsFunc(labels, func(l string) bool { return l == "" || len(l) > 63 }):
		return errors.New("is not a valid DNS name (empty or over-long label, or repeated dots)")
	case numericLabel.MatchString(labels[len(labels)-1]):
		return errors.New("must name a host, not an IP address in any notation: checks reach public sites by name only, so a rules file cannot point the agent at internal machines")
	case isIPLiteral(h):
		return errors.New("must name a host, not an IP address: checks reach public sites by name only, so a rules file cannot point the agent at internal machines")
	case h == "localhost" || strings.HasSuffix(h, ".localhost"):
		return errors.New("must not be localhost: checks cannot reach the machine they run on")
	case !strings.Contains(h, "."):
		return errors.New("must be a full domain name: single-label names (like \"intranet\") reach internal hosts")
	}
	return nil
}

func isIPLiteral(h string) bool {
	if i := strings.IndexByte(h, '%'); i >= 0 {
		h = h[:i]
	}
	_, err := netip.ParseAddr(h)
	return err == nil
}

func validateRule(r *Rule, p string, bad func(string, ...any)) {
	if !thenStatuses[r.Then] {
		bad("%s.then: one of ok, partial, region, challenge, flagged, failed", p)
	}
	if utf8.RuneCountInString(r.Detail) > MaxDetail || hasControl(r.Detail) {
		bad("%s.detail: at most %d characters, no control characters", p, MaxDetail)
	}
	w := &r.When
	for k, raw := range w.Status {
		lo, hi, err := parseStatus(raw)
		if err != nil {
			bad("%s.when.status[%d]: %s", p, k, err)
			continue
		}
		w.ranges = append(w.ranges, [2]int{lo, hi})
	}
	if w.BodyRegex != "" {
		if len(w.BodyRegex) > MaxRegex {
			bad("%s.when.bodyRegex: at most %d characters", p, MaxRegex)
		} else if re, err := regexp.Compile(w.BodyRegex); err != nil {
			bad("%s.when.bodyRegex: %s", p, err)
		} else {
			w.re = re
		}
	}
	if len(w.BodyContains) > 1024 {
		bad("%s.when.bodyContains: at most 1024 characters", p)
	}
	if w.Header != nil {
		h := w.Header
		if !headerName.MatchString(h.Name) {
			bad("%s.when.header.name: a header name", p)
		}
		if (h.Equals == nil) == (h.Contains == "") {
			bad("%s.when.header: give exactly one of equals, contains", p)
		}
	}
	if w.JSON != nil {
		j := w.JSON
		segs, err := parsePath(j.Path)
		if err != nil {
			bad("%s.when.json.path: %s", p, err)
		}
		w.path = segs
		hasEq := len(j.Equals) > 0
		if hasEq == (j.Exists != nil) {
			bad("%s.when.json: give exactly one of equals, exists", p)
		}
		if hasEq && !json.Valid(j.Equals) {
			bad("%s.when.json.equals: not a JSON value", p)
		}
	}
	if w.LatencyOverMs < 0 || w.LatencyOverMs > int(MaxTimeout.Milliseconds()) {
		bad("%s.when.latencyOverMs: 0 to %d", p, MaxTimeout.Milliseconds())
	}
}

// parseStatus accepts 404, "404", "4xx" and "400-404".
func parseStatus(raw json.RawMessage) (int, int, error) {
	var n int
	if err := json.Unmarshal(raw, &n); err == nil {
		if n < 100 || n > 599 {
			return 0, 0, errors.New("a status code is 100-599")
		}
		return n, n, nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return 0, 0, errors.New(`a code (404) or a string ("4xx", "400-404")`)
	}
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) == 3 && s[1:] == "xx" && s[0] >= '1' && s[0] <= '5' {
		lo := int(s[0]-'0') * 100
		return lo, lo + 99, nil
	}
	a, b, found := strings.Cut(s, "-")
	if !found {
		b = a
	}
	lo, err1 := strconv.Atoi(a)
	hi, err2 := strconv.Atoi(b)
	if err1 != nil || err2 != nil || lo < 100 || hi > 599 || lo > hi {
		return 0, 0, fmt.Errorf("%q is not a code, a class like 4xx or a range like 400-404", s)
	}
	return lo, hi, nil
}

// parsePath reads a.b[0].c (an optional "$." prefix is allowed).
func parsePath(p string) ([]pathSeg, error) {
	p = strings.TrimPrefix(strings.TrimPrefix(p, "$"), ".")
	if p == "" || len(p) > 200 {
		return nil, errors.New("a path like data.items[0].country")
	}
	var segs []pathSeg
	for _, part := range strings.Split(p, ".") {
		key := part
		var idx []int
		if i := strings.IndexByte(part, '['); i >= 0 {
			key = part[:i]
			rest := part[i:]
			for rest != "" {
				if rest[0] != '[' {
					return nil, fmt.Errorf("bad index in %q", part)
				}
				end := strings.IndexByte(rest, ']')
				if end < 0 {
					return nil, fmt.Errorf("unclosed [ in %q", part)
				}
				n, err := strconv.Atoi(rest[1:end])
				if err != nil || n < 0 {
					return nil, fmt.Errorf("bad index in %q", part)
				}
				idx = append(idx, n)
				rest = rest[end+1:]
			}
		}
		if key == "" && len(idx) == 0 {
			return nil, errors.New("empty path segment")
		}
		if key != "" {
			segs = append(segs, pathSeg{key: key, index: -1})
		}
		for _, n := range idx {
			segs = append(segs, pathSeg{index: n})
		}
	}
	if len(segs) > MaxPathSegments {
		return nil, fmt.Errorf("at most %d path segments", MaxPathSegments)
	}
	return segs, nil
}

func hasControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return true
		}
	}
	return false
}
