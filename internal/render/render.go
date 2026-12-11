// Package render prints the result table.
package render

import (
	"fmt"
	"io"
	"strings"

	"exitdial.com/checker/internal/check"
	"exitdial.com/checker/internal/report"
	"exitdial.com/checker/internal/term"
)

// Options controls the output.
type Options struct {
	Color  bool
	ShowIP bool
	// ASCII uses + ~ - x ? instead of ● ◐ ◌ × ○ (a terminal without UTF-8, or one whose font lacks them).
	ASCII bool
	// Catalog gives titles, categories and packs (from the check plan); results of unknown ids go under "other".
	Catalog []check.Service
}

// The words people read for each status, the same on the site, in the dashboard and here. The machine ids (ok,
// region, flagged, ...) stay in --json, --expect and the API.
type kind struct {
	word, mark, ascii, color string
	problem                  bool // a fault of this address: shown at full brightness
}

var (
	kWorks     = kind{"works", "●", "+", "32", false}
	kPartial   = kind{"partial", "◐", "~", "33", true}
	kChallenge = kind{"challenge", "◐", "~", "33", true}
	kRegion    = kind{"not in region", "◌", "-", "36", false} // not a fault: the service is not offered there
	kBlocked   = kind{"blocked", "×", "x", "31", true}
	kFailed    = kind{"check failed", "○", "?", "2", false} // our check broke, not the service
	kUnknown   = kind{"no reading", "○", "?", "2", false}
	// kinds in summary order
	kinds = []kind{kWorks, kPartial, kChallenge, kRegion, kBlocked, kFailed, kUnknown}
)

func kindOf(r check.Result) kind {
	switch {
	case r.IsChallenge():
		return kChallenge
	case r.Status == check.OK:
		return kWorks
	case r.Status == check.Partial:
		return kPartial
	case r.Status == check.Region:
		return kRegion
	case r.Status == check.Flagged:
		return kBlocked
	case r.Status == check.Failed:
		return kFailed
	}
	return kUnknown
}

// label is the status cell: mark and word, with a trailing "*" when the verdict is a signal rather than confirmed.
func label(r check.Result, ascii bool) string {
	k := kindOf(r)
	mark := k.mark
	if ascii {
		mark = k.ascii
	}
	s := mark + " " + k.word
	if r.Confidence == check.Signal && k != kChallenge && k != kFailed && k != kUnknown {
		s += "*"
	}
	return s
}

func paint(on bool, code, s string) string {
	if !on || code == "" {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

// Header renders the one-line IP summary.
func Header(doc report.Document, o Options) string {
	ip := doc.IP
	if ip.Address == "" {
		return "IP: unknown"
	}
	addr := report.MaskIP(ip.Address)
	if o.ShowIP {
		addr = ip.Address
	}
	parts := []string{fmt.Sprintf("IP %s (IPv%d)", addr, ip.Version)}
	if ip.ASN != 0 || ip.Org != "" {
		parts = append(parts, strings.TrimSpace(fmt.Sprintf("AS%d %s", ip.ASN, term.Safe(ip.Org))))
	}
	loc := term.Safe(strings.TrimSpace(ip.Country + " " + ip.City))
	if loc != "" {
		parts = append(parts, loc)
	}
	return strings.Join(parts, "  |  ")
}

type row struct {
	name string
	r    check.Result
}

type group struct {
	heading string
	rows    []row
}

// packTitles names the opt-in packs the plan has today; another pack is headed by its id.
var packTitles = map[string]string{"ai-api": "AI APIs"}

// Table writes the grouped table, a verdict line and the counts.
func Table(w io.Writer, doc report.Document, o Options) {
	cat := map[string]check.Service{}
	for _, s := range o.Catalog {
		cat[s.ID] = s
	}
	byCat := map[check.Category][]row{}
	byPack := map[string][]row{}
	var packOrder []string
	for _, r := range doc.Results {
		s, ok := cat[r.ID]
		name := r.ID
		if ok {
			name = s.Title
		}
		switch {
		case ok && s.Pack != "":
			if byPack[s.Pack] == nil {
				packOrder = append(packOrder, s.Pack)
			}
			byPack[s.Pack] = append(byPack[s.Pack], row{name, r})
		case ok:
			byCat[s.Category] = append(byCat[s.Category], row{name, r})
		default:
			byCat[check.Other] = append(byCat[check.Other], row{name, r})
		}
	}
	var groups []group
	for _, c := range check.Categories {
		if len(byCat[c]) > 0 {
			groups = append(groups, group{categoryLabel(c), byCat[c]})
		}
	}
	for _, p := range packOrder {
		t := packTitles[p]
		if t == "" {
			t = p
		}
		groups = append(groups, group{t + " (pack " + p + ")", byPack[p]})
	}
	if len(doc.Custom) > 0 {
		g := group{heading: "Custom checks"}
		for _, r := range doc.Custom {
			g.rows = append(g.rows, row{term.Safe(r.Title), r.Result})
		}
		groups = append(groups, g)
	}

	nameW := 7
	for _, g := range groups {
		for _, x := range g.rows {
			if n := len([]rune(x.name)); n > nameW {
				nameW = n
			}
		}
	}
	const statusW = 16 // "◌ not in region*"

	fmt.Fprintln(w, paint(o.Color, "1", Header(doc, o)))
	counts := map[kind]int{}
	signals := 0
	var all []row
	for _, g := range groups {
		fmt.Fprintf(w, "\n%s\n", paint(o.Color, "1;4", g.heading))
		for _, x := range g.rows {
			k := kindOf(x.r)
			counts[k]++
			all = append(all, x)
			lb := label(x.r, o.ASCII)
			if strings.HasSuffix(lb, "*") {
				signals++
			}
			// healthy rows recede, problems stay at full brightness
			detailColor := ""
			if !k.problem {
				detailColor = "2"
			}
			nameColor := ""
			if k == kFailed || k == kUnknown {
				nameColor = "2"
			}
			fmt.Fprintf(w, "  %s  %s  %-2s  %6s  %s\n",
				paint(o.Color, nameColor, fmt.Sprintf("%-*s", nameW, x.name)),
				paint(o.Color, k.color, fmt.Sprintf("%-*s", statusW, lb)),
				term.Safe(x.r.Region), latency(x.r.LatencyMs), paint(o.Color, detailColor, term.Safe(x.r.Detail)))
		}
	}

	fmt.Fprintln(w)
	if v, color := verdict(all, doc.IP.Country); v != "" {
		fmt.Fprintln(w, paint(o.Color, color, v))
	}
	sep := " · "
	if o.ASCII {
		sep = ", "
	}
	var sum []string
	for _, k := range kinds {
		if n := counts[k]; n > 0 || k == kWorks || k == kBlocked {
			sum = append(sum, paint(o.Color && n > 0, k.color, fmt.Sprintf("%d %s", n, k.word)))
		}
	}
	fmt.Fprintf(w, "%s%s%d checks in %.1fs\n", strings.Join(sum, sep), sep, len(all), float64(doc.DurationMs)/1000)
	if counts[kChallenge] > 0 {
		fmt.Fprintln(w, "challenge = a challenge or captcha page, not a confirmed block; a real browser may pass it.")
	}
	if signals > 0 {
		fmt.Fprintln(w, "* = inferred from indirect signs, not stated by the service.")
	}
}

// verdict is the one line that answers "does this address work?", and the colour to print it in.
func verdict(rows []row, country string) (string, string) {
	names := map[kind][]string{}
	for _, x := range rows {
		k := kindOf(x.r)
		names[k] = append(names[k], x.name)
	}
	if len(rows) == 0 || len(names[kFailed])+len(names[kUnknown]) == len(rows) {
		return "No verdict: no check gave a reading.", "2"
	}
	var head []string
	color := "1;32"
	if len(names[kBlocked]) == 0 && len(names[kChallenge]) == 0 {
		head = append(head, "Clean: nothing refuses this address.")
	} else {
		color = "1;33"
		if n := names[kBlocked]; len(n) > 0 {
			head = append(head, fmt.Sprintf("Blocked by %d: %s.", len(n), list(n)))
			color = "1;31"
		}
		if n := names[kChallenge]; len(n) > 0 {
			head = append(head, fmt.Sprintf("Challenged by %d: %s.", len(n), list(n)))
		}
	}
	var more []string
	if n := len(names[kRegion]); n > 0 {
		where := "this country"
		if country != "" {
			where = term.Safe(country)
		}
		more = append(more, fmt.Sprintf("%d not offered in %s", n, where))
	}
	if n := names[kPartial]; len(n) > 0 {
		s := fmt.Sprintf("%d partial", len(n))
		if len(n) <= 3 {
			s += " (" + strings.Join(n, ", ") + ")"
		}
		more = append(more, s)
	}
	if n := len(names[kFailed]); n > 0 {
		more = append(more, plural(n, "check", "checks")+" failed")
	}
	if n := len(names[kUnknown]); n > 0 {
		more = append(more, plural(n, "check", "checks")+" without a reading")
	}
	out := strings.Join(head, " ")
	if len(more) > 0 {
		out += " " + strings.Join(more, ", ") + "."
	}
	return out, color
}

// list names up to five, then says how many more.
func list(n []string) string {
	if len(n) <= 5 {
		return strings.Join(n, ", ")
	}
	return strings.Join(n[:5], ", ") + fmt.Sprintf(" and %d more", len(n)-5)
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func latency(ms int64) string {
	if ms <= 0 {
		return "-"
	}
	if ms >= 10000 {
		return fmt.Sprintf("%.0fs", float64(ms)/1000)
	}
	return fmt.Sprintf("%dms", ms)
}

func categoryLabel(c check.Category) string {
	switch c {
	case check.AI:
		return "AI"
	case check.Streaming:
		return "Streaming"
	case check.Social:
		return "Social"
	case check.Music:
		return "Music"
	case check.Gaming:
		return "Games"
	case check.Shopping:
		return "Shopping and payments"
	case check.Dev:
		return "Developer tools"
	}
	return "Other"
}

// CategoryLabel is the heading of a category, as the table prints it.
func CategoryLabel(c check.Category) string { return categoryLabel(c) }

// PackTitle is the heading of an opt-in pack, as the table prints it.
func PackTitle(p string) string {
	if t := packTitles[p]; t != "" {
		return t
	}
	return p
}
