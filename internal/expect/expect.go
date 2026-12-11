// Package expect checks a run against an expectation profile: for each service, the statuses that count as
// "as expected". Hosts run `check --expect` before handing an address to a customer, CI runs it as a gate.
//
// Built-in profiles come in the signed check plan, versioned (name@version), so they can be tuned without a
// release; a local file (JSON or YAML) works the same way and may also name custom checks as "custom:<id>".
package expect

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"exitdial.com/checker/internal/check"
	"exitdial.com/checker/internal/engine"
	"exitdial.com/checker/internal/report"
)

// Format is the profile file format version.
const Format = 1

// Limits.
const (
	MaxEntries  = 200
	MaxFileSize = 64 << 10
)

// Exit codes of `check --expect`.
const (
	ExitPass         = 0
	ExitFail         = 3 // a service answered differently from the profile
	ExitInconclusive = 4 // nothing failed, but some service could not be judged (unknown, failed, not checked)
)

// Words are the statuses a profile may accept; "challenge" is a flagged result that rests on a challenge page.
var Words = []string{"ok", "partial", "region", "challenge", "flagged", "failed", "unknown"}

// Profile is one expectation profile.
type Profile struct {
	Profile int                 `json:"profile"`
	Name    string              `json:"name"`
	Version int                 `json:"version"`
	Title   string              `json:"title,omitempty"`
	Expect  map[string][]string `json:"expect"`
}

var (
	nameRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)
	keyRe   = regexp.MustCompile(`^(?:[a-z0-9][a-z0-9-]{0,39}|custom:[A-Za-z0-9][A-Za-z0-9._-]{0,63})$`)
	wordSet = map[string]bool{}
)

func init() {
	for _, w := range Words {
		wordSet[w] = true
	}
}

// Ref is "name" or "name@version".
func (p Profile) Ref() string { return p.Name + "@" + strconv.Itoa(p.Version) }

// Validate checks a profile's fields.
func (p *Profile) Validate() error {
	if p.Profile != Format {
		return fmt.Errorf("profile: format %d is not supported (want \"profile\": %d)", p.Profile, Format)
	}
	if !nameRe.MatchString(p.Name) {
		return fmt.Errorf("profile: name %q: use 1-40 of a-z, 0-9 and '-'", p.Name)
	}
	if p.Version < 1 || p.Version > 9999 {
		return fmt.Errorf("profile %s: version must be 1-9999", p.Name)
	}
	if len(p.Title) > 120 || strings.ContainsAny(p.Title, "\x00\r\n\x1b") {
		return fmt.Errorf("profile %s: bad title", p.Name)
	}
	if len(p.Expect) == 0 || len(p.Expect) > MaxEntries {
		return fmt.Errorf("profile %s: expect must name 1-%d services", p.Name, MaxEntries)
	}
	for k, ws := range p.Expect {
		if !keyRe.MatchString(k) {
			return fmt.Errorf("profile %s: %q is not a service id (or custom:<id>)", p.Name, k)
		}
		if len(ws) == 0 {
			return fmt.Errorf("profile %s: %s accepts no status", p.Name, k)
		}
		seen := map[string]bool{}
		for _, w := range ws {
			if !wordSet[w] {
				return fmt.Errorf("profile %s: %s: %q is not a status (use %s)", p.Name, k, w, strings.Join(Words, ", "))
			}
			if seen[w] {
				return fmt.Errorf("profile %s: %s: %q twice", p.Name, k, w)
			}
			seen[w] = true
		}
	}
	return nil
}

// ResolveAliases rewrites keys that are old service ids (canon maps them to the built-in id), so a profile written
// with "api-anthropic" judges the result of "anthropicapi". A key already present under the built-in id wins.
func (p *Profile) ResolveAliases(canon func(string) string) {
	for k, v := range p.Expect {
		if strings.HasPrefix(k, "custom:") {
			continue
		}
		if c := canon(k); c != k {
			delete(p.Expect, k)
			if _, ok := p.Expect[c]; !ok {
				p.Expect[c] = v
			}
		}
	}
}

// Services returns the built-in service ids the profile names, sorted.
func (p Profile) Services() []string {
	var out []string
	for k := range p.Expect {
		if !strings.HasPrefix(k, "custom:") {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// IsFile reports whether arg names a file rather than a built-in profile.
func IsFile(arg string) bool {
	return strings.ContainsAny(arg, `/\`) || strings.HasSuffix(arg, ".json") || strings.HasSuffix(arg, ".yaml") || strings.HasSuffix(arg, ".yml")
}

// Load reads a profile file (JSON, or YAML by extension or content).
func Load(path string) (*Profile, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("profile: %w", err)
	}
	if st.Size() > MaxFileSize {
		return nil, fmt.Errorf("profile: %s is over %d KiB", path, MaxFileSize>>10)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("profile: %w", err)
	}
	if engine.FormatOf(path, b) == engine.FormatYAML {
		if b, err = engine.YAMLToJSON(b); err != nil {
			return nil, fmt.Errorf("profile %s: %w", filepath.Base(path), err)
		}
	}
	var p Profile
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("profile %s: %w", filepath.Base(path), err)
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

// Find picks a built-in profile: "name" is its newest version, "name@N" exactly that one.
func Find(list []Profile, ref string) (*Profile, error) {
	name, ver, pinned := strings.Cut(ref, "@")
	want := 0
	if pinned {
		n, err := strconv.Atoi(ver)
		if err != nil || n < 1 {
			return nil, fmt.Errorf("profile %q: write name or name@version", ref)
		}
		want = n
	}
	var best *Profile
	var have []string
	for i := range list {
		p := &list[i]
		if p.Name != name {
			continue
		}
		have = append(have, p.Ref())
		if (want == 0 && (best == nil || p.Version > best.Version)) || p.Version == want {
			best = p
		}
	}
	if best == nil {
		if len(have) > 0 {
			return nil, fmt.Errorf("profile %s: no such version (the service has %s)", ref, strings.Join(have, ", "))
		}
		var names []string
		for _, p := range list {
			names = append(names, p.Ref())
		}
		sort.Strings(names)
		return nil, fmt.Errorf("no profile %q (built-in: %s; or give a file path)", name, strings.Join(names, ", "))
	}
	return best, nil
}

// Line is the verdict on one entry.
type Line struct {
	Key    string   `json:"service"`
	Got    string   `json:"got"` // a status word, or "not checked"
	Want   []string `json:"want"`
	Result string   `json:"result"` // "ok", "fail" or "inconclusive"
}

// Outcome is the verdict on a run.
type Outcome struct {
	Profile string `json:"profile"`
	Code    int    `json:"code"`
	Lines   []Line `json:"lines"`
}

// Word is the status word a result is judged by.
func Word(r check.Result) string {
	if r.IsChallenge() {
		return "challenge"
	}
	return string(r.Status)
}

// Evaluate judges results (built-in) and custom (custom checks) against p.
func Evaluate(p *Profile, results []check.Result, custom []report.CustomResult) Outcome {
	got := map[string]string{}
	for _, r := range results {
		got[r.ID] = Word(r)
	}
	for _, r := range custom {
		got["custom:"+r.ID] = Word(r.Result)
	}
	keys := make([]string, 0, len(p.Expect))
	for k := range p.Expect {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	o := Outcome{Profile: p.Ref(), Code: ExitPass}
	for _, k := range keys {
		want := p.Expect[k]
		l := Line{Key: k, Want: want, Got: "not checked", Result: "inconclusive"}
		if w, ok := got[k]; ok {
			l.Got = w
			switch {
			case contains(want, w):
				l.Result = "ok"
			case w == "failed" || w == "unknown":
				l.Result = "inconclusive"
			default:
				l.Result = "fail"
			}
		}
		switch {
		case l.Result == "fail":
			o.Code = ExitFail
		case l.Result == "inconclusive" && o.Code == ExitPass:
			o.Code = ExitInconclusive
		}
		o.Lines = append(o.Lines, l)
	}
	return o
}

func contains(ws []string, w string) bool {
	for _, x := range ws {
		if x == w {
			return true
		}
	}
	return false
}

// Verdict is the one-word summary of a code.
func Verdict(code int) string {
	switch code {
	case ExitPass:
		return "PASS"
	case ExitFail:
		return "FAIL"
	}
	return "INCONCLUSIVE"
}
