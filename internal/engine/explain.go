package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"time"

	"exitdial.com/checker/internal/report"
)

// CondVerdict is one condition of a rule, tested against an answer.
type CondVerdict struct {
	Cond string `json:"cond"`
	OK   bool   `json:"ok"`
	// Got is what the answer had, where that helps (status code, final host, a header or JSON value). Hidden for
	// checks that send secrets, except the status, redirect, latency and wall facts.
	Got string `json:"got,omitempty"`

	kind string
}

// safeGot lists the conditions whose observation cannot echo a secret back.
var safeGot = map[string]bool{"status": true, "redirected": true, "latency": true, "wall": true}

// RuleVerdict is one rule's outcome: it decides the status when every condition holds.
type RuleVerdict struct {
	Then  string        `json:"then"`
	Held  bool          `json:"held"`
	Conds []CondVerdict `json:"conds"`
}

// Trace records how a check reached its result (exitdial rules test).
type Trace struct {
	Request   string        `json:"request"`
	Hops      []string      `json:"hops,omitempty"`
	FinalURL  string        `json:"finalUrl,omitempty"`
	Status    int           `json:"status,omitempty"`
	LatencyMs int64         `json:"latencyMs,omitempty"`
	BodyBytes int           `json:"bodyBytes,omitempty"`
	Wall      string        `json:"wall,omitempty"`
	Rules     []RuleVerdict `json:"rules,omitempty"`
	// DecidedBy is "rule N" (1-based), "default" or "auto"; empty when the request itself failed.
	DecidedBy string `json:"decidedBy,omitempty"`
	// Redacted: the check sends secrets, so URLs, headers and JSON values of the answer are not shown.
	Redacted bool `json:"redacted,omitempty"`
}

// Test runs one check once and records every rule's verdict. It applies the same limits and address rules as Run.
func Test(ctx context.Context, d Def, o Options) (report.CustomResult, Trace) {
	o.defaults()
	tr := Trace{Request: d.Request.Method + " " + d.Request.URL}
	res := runDef(ctx, d, nil, o, &tr)
	return report.CustomResult{Result: res, Title: d.Title}, tr
}

// Explain describes a check in words, without running it (exitdial rules check).
func Explain(d Def) []string {
	r := d.Request
	out := []string{fmt.Sprintf("%s %s", r.Method, r.URL)}
	var notes []string
	if r.FollowRedirects != nil && !*r.FollowRedirects {
		notes = append(notes, "redirects are not followed")
	} else {
		notes = append(notes, fmt.Sprintf("follows up to %d redirects", MaxRedirects))
	}
	t := DefaultTimeout
	if r.TimeoutMs > 0 {
		t = time.Duration(r.TimeoutMs) * time.Millisecond
	}
	notes = append(notes, "timeout "+t.String())
	if r.Body != "" {
		notes = append(notes, fmt.Sprintf("body %d bytes", len(r.Body)))
	}
	out = append(out, "  "+strings.Join(notes, ", "))
	names := make([]string, 0, len(r.Headers))
	for k := range r.Headers {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		v := r.Headers[k]
		if envRefRe.MatchString(v) {
			out = append(out, fmt.Sprintf("  header %s: %s (filled in from the environment on this machine)", k, v))
		} else {
			out = append(out, fmt.Sprintf("  header %s: %s", k, v))
		}
	}
	for i, rule := range d.Match {
		conds := rule.When.describe()
		when := "always"
		if len(conds) > 0 {
			when = strings.Join(conds, " and ")
		}
		line := fmt.Sprintf("  rule %d: if %s -> %s", i+1, when, rule.Then)
		if rule.Detail != "" {
			line += fmt.Sprintf(" (%q)", rule.Detail)
		}
		out = append(out, line)
	}
	if d.Default != "" && d.Default != "auto" {
		out = append(out, "  otherwise -> "+d.Default)
	} else if len(d.Match) > 0 {
		out = append(out, "  otherwise -> auto (wall = challenge or flagged, 2xx = ok, 451 = region, 403 = flagged signal, else failed)")
	} else {
		out = append(out, "  no rules: auto (wall = challenge or flagged, 2xx = ok, 451 = region, 403 = flagged signal, else failed)")
	}
	return out
}

// EnvNames lists the ${env:NAME} references in a check's headers.
func EnvNames(d Def) []string {
	seen := map[string]bool{}
	var out []string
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

// describe lists the set conditions in words.
func (w *When) describe() []string {
	var c []string
	if len(w.Status) > 0 {
		parts := make([]string, len(w.Status))
		for i, s := range w.Status {
			parts[i] = strings.Trim(string(s), `"`)
		}
		c = append(c, "status "+strings.Join(parts, "|"))
	}
	if w.FinalHost != "" {
		c = append(c, "final host "+w.FinalHost)
	}
	if w.FinalPathPrefix != "" {
		c = append(c, "final path starts with "+w.FinalPathPrefix)
	}
	if w.Redirected != nil {
		c = append(c, fmt.Sprintf("redirected=%t", *w.Redirected))
	}
	if w.BodyContains != "" {
		c = append(c, fmt.Sprintf("body contains %q", w.BodyContains))
	}
	if w.BodyRegex != "" {
		c = append(c, fmt.Sprintf("body matches /%s/", w.BodyRegex))
	}
	if h := w.Header; h != nil {
		if h.Equals != nil {
			c = append(c, fmt.Sprintf("header %s = %q", h.Name, *h.Equals))
		} else {
			c = append(c, fmt.Sprintf("header %s contains %q", h.Name, h.Contains))
		}
	}
	if j := w.JSON; j != nil {
		if j.Exists != nil {
			c = append(c, fmt.Sprintf("json %s exists=%t", j.Path, *j.Exists))
		}
		if len(j.Equals) > 0 {
			c = append(c, fmt.Sprintf("json %s = %s", j.Path, j.Equals))
		}
	}
	if w.LatencyOverMs > 0 {
		c = append(c, fmt.Sprintf("latency over %d ms", w.LatencyOverMs))
	}
	if w.Wall != nil {
		c = append(c, fmt.Sprintf("wall=%t", *w.Wall))
	}
	return c
}

// verdicts tests every set condition against the answer. The descriptions are the same as describe's, in order.
func (w *When) verdicts(ob *observation) []CondVerdict {
	desc := w.describe()
	var out []CondVerdict
	add := func(kind string, ok bool, got string) {
		out = append(out, CondVerdict{Cond: desc[len(out)], OK: ok, Got: got, kind: kind})
	}
	r := ob.resp
	if len(w.Status) > 0 {
		in := false
		for _, rg := range w.ranges {
			if r.Status >= rg[0] && r.Status <= rg[1] {
				in = true
				break
			}
		}
		add("status", in, fmt.Sprintf("HTTP %d", r.Status))
	}
	host, path := "", ""
	if r.URL != nil {
		host, path = strings.ToLower(strings.TrimSuffix(r.URL.Hostname(), ".")), r.URL.Path
	}
	if w.FinalHost != "" {
		want := strings.ToLower(w.FinalHost)
		ok := host == want
		if strings.HasPrefix(want, ".") {
			ok = host == want[1:] || strings.HasSuffix(host, want)
		}
		add("finalHost", ok, host)
	}
	if w.FinalPathPrefix != "" {
		add("finalPath", strings.HasPrefix(path, w.FinalPathPrefix), path)
	}
	if w.Redirected != nil {
		red := len(r.Hops) > 0
		add("redirected", red == *w.Redirected, fmt.Sprintf("redirected=%t", red))
	}
	if w.BodyContains != "" {
		add("body", bytes.Contains(r.Body, []byte(w.BodyContains)), "")
	}
	if w.BodyRegex != "" {
		add("body", w.re != nil && w.re.Match(r.Body), "")
	}
	if h := w.Header; h != nil {
		vals := r.Header.Values(h.Name)
		found := false
		for _, v := range vals {
			if (h.Equals != nil && strings.EqualFold(strings.TrimSpace(v), *h.Equals)) ||
				(h.Contains != "" && strings.Contains(strings.ToLower(v), strings.ToLower(h.Contains))) {
				found = true
				break
			}
		}
		got := "absent"
		if len(vals) > 0 {
			got = short(strings.Join(vals, ", "))
		}
		add("header", found, got)
	}
	if j := w.JSON; j != nil {
		root, ok := ob.json()
		val, exists := lookup(root, w.path)
		exists = ok && exists
		got := "absent"
		switch {
		case !ok:
			got = "not JSON"
		case exists:
			b, _ := json.Marshal(val)
			got = short(string(b))
		}
		if j.Exists != nil {
			add("json", exists == *j.Exists, got)
		}
		if len(j.Equals) > 0 {
			var want any
			add("json", exists && json.Unmarshal(j.Equals, &want) == nil && reflect.DeepEqual(val, want), got)
		}
	}
	if w.LatencyOverMs > 0 {
		add("latency", ob.latency > time.Duration(w.LatencyOverMs)*time.Millisecond, fmt.Sprintf("%d ms", ob.latency.Milliseconds()))
	}
	if w.Wall != nil {
		wall := ob.wallName()
		got := "none"
		if wall != "" {
			got = wall
		}
		add("wall", (wall != "") == *w.Wall, got)
	}
	return out
}

// holds reports whether every set condition holds.
func (w *When) holds(ob *observation) bool {
	for _, c := range w.verdicts(ob) {
		if !c.OK {
			return false
		}
	}
	return true
}

func short(s string) string {
	const max = 60
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}
