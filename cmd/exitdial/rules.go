package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"

	"exitdial.com/checker/internal/brand"
	"exitdial.com/checker/internal/check"
	"exitdial.com/checker/internal/engine"
	"exitdial.com/checker/internal/term"
)

var rulesUsage = strings.NewReplacer("NAME", brand.Name).Replace(`Usage:
  NAME rules check FILE                 validate a custom checks file and explain each check (no network)
  NAME rules test FILE [--once] [--only id,id] [--json] [-4|-6]
                                         run each check once and print every rule's verdict
FILE is JSON (.json) or YAML (.yaml, .yml). Nothing is sent to the ` + brand.Name + ` service.
`)

func runRules(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, rulesUsage)
		return 2
	}
	switch args[0] {
	case "check":
		return rulesCheck(args[1:], stdout, stderr)
	case "test":
		return rulesTest(args[1:], stdout, stderr)
	case "help", "--help", "-h":
		fmt.Fprint(stdout, rulesUsage)
		return 0
	}
	fmt.Fprintf(stderr, "unknown rules command %q\n\n%s", args[0], rulesUsage)
	return 2
}

// parseWithFile parses flags given before or after the one FILE argument.
func parseWithFile(fs *flag.FlagSet, args []string, stderr io.Writer) (string, int) {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return "", 0
		}
		return "", 2
	}
	rest := fs.Args()
	if len(rest) == 0 {
		fmt.Fprintf(stderr, "%s needs a FILE\n\n%s", fs.Name(), rulesUsage)
		return "", 2
	}
	file := rest[0]
	if err := fs.Parse(rest[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return "", 0
		}
		return "", 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "%s takes one FILE (extra: %s)\n", fs.Name(), strings.Join(fs.Args(), " "))
		return "", 2
	}
	return file, -1
}

func loadRules(file string, stderr io.Writer) ([]engine.Def, bool) {
	defs, err := engine.Load(file)
	if err != nil {
		fmt.Fprintln(stderr, term.SafeLines(err.Error()))
		return nil, false
	}
	return defs, true
}

func rulesCheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("rules check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	file, code := parseWithFile(fs, args, stderr)
	if code >= 0 {
		return code
	}
	defs, ok := loadRules(file, stderr)
	if !ok {
		return 2
	}
	data, _ := os.ReadFile(file)
	fmt.Fprintf(stdout, "%s: valid %s, %d custom checks\n", term.Safe(file), engine.FormatOf(file, data), len(defs))
	for _, d := range defs {
		fmt.Fprintf(stdout, "\n%s (%s)\n", term.Safe(d.Title), d.ID)
		for _, l := range engine.Explain(d) {
			fmt.Fprintln(stdout, term.Safe(l))
		}
		for _, n := range engine.EnvNames(d) {
			if os.Getenv(n) == "" {
				fmt.Fprintf(stdout, "  note: %s is not set in this shell; the check fails where it is not set\n", n)
			}
		}
	}
	return 0
}

func rulesTest(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("rules test", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		_      = fs.Bool("once", true, "run each check once (the only mode for now)")
		only   = fs.String("only", "", "comma separated check ids from the file")
		asJSON = fs.Bool("json", false, "print results and verdicts as JSON")
		v4     = fs.Bool("4", false, "force IPv4")
		v6     = fs.Bool("6", false, "force IPv6")
	)
	file, code := parseWithFile(fs, args, stderr)
	if code >= 0 {
		return code
	}
	if *v4 && *v6 {
		fmt.Fprintln(stderr, "-4 and -6 are mutually exclusive")
		return 2
	}
	defs, ok := loadRules(file, stderr)
	if !ok {
		return 2
	}
	if *only != "" {
		want := map[string]bool{}
		for _, id := range strings.Split(*only, ",") {
			want[strings.TrimSpace(id)] = true
		}
		var picked []engine.Def
		for _, d := range defs {
			if want[d.ID] {
				picked = append(picked, d)
				delete(want, d.ID)
			}
		}
		if len(want) > 0 {
			var missing []string
			for id := range want {
				missing = append(missing, id)
			}
			fmt.Fprintf(stderr, "not in %s: %s\n", file, strings.Join(missing, ", "))
			return 2
		}
		defs = picked
	}
	fam := check.Auto
	if *v4 {
		fam = check.IPv4
	}
	if *v6 {
		fam = check.IPv6
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	// the same time budget as an agent run: checks not started in time are reported as skipped
	ctx, cancel := context.WithTimeout(ctx, engine.Budget)
	defer cancel()

	type item struct {
		ID     string       `json:"id"`
		Title  string       `json:"title"`
		Status string       `json:"status"`
		Detail string       `json:"detail,omitempty"`
		Trace  engine.Trace `json:"trace"`
	}
	var items []item
	for _, d := range defs {
		if ctx.Err() != nil {
			items = append(items, item{ID: d.ID, Title: d.Title, Status: "unknown", Detail: "skipped: time limit for custom checks", Trace: engine.Trace{Request: d.Request.Method + " " + d.Request.URL}})
			continue
		}
		res, tr := engine.Test(ctx, d, engine.Options{Family: fam})
		items = append(items, item{ID: d.ID, Title: d.Title, Status: shownStatus(res.Result), Detail: res.Detail, Trace: tr})
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(items)
		return 0
	}
	for i, it := range items {
		if i > 0 {
			fmt.Fprintln(stdout)
		}
		t := it.Trace
		fmt.Fprintf(stdout, "%s (%s): %s", term.Safe(it.Title), it.ID, it.Status)
		if it.Detail != "" {
			fmt.Fprintf(stdout, " - %s", term.Safe(it.Detail))
		}
		fmt.Fprintln(stdout)
		fmt.Fprintf(stdout, "  %s\n", term.Safe(t.Request))
		for _, h := range t.Hops {
			fmt.Fprintf(stdout, "  via %s\n", term.Safe(h))
		}
		if t.Status == 0 {
			fmt.Fprintln(stdout, "  no answer: the request failed before the rules ran")
			continue
		}
		from := ""
		if t.FinalURL != "" {
			from = " from " + term.Safe(t.FinalURL)
		}
		fmt.Fprintf(stdout, "  answer: HTTP %d%s, %d bytes read, %d ms", t.Status, from, t.BodyBytes, t.LatencyMs)
		if t.Wall != "" {
			fmt.Fprintf(stdout, ", wall: %s", term.Safe(t.Wall))
		}
		fmt.Fprintln(stdout)
		if t.Redacted {
			fmt.Fprintln(stdout, "  (this check sends secrets: the answer's URLs, headers and values are not shown)")
		}
		for j, r := range t.Rules {
			mark := "no "
			if r.Held {
				mark = "YES"
			}
			deciding := ""
			if t.DecidedBy == fmt.Sprintf("rule %d", j+1) {
				deciding = "  <- decides"
			}
			fmt.Fprintf(stdout, "  rule %d %s -> %s%s\n", j+1, mark, r.Then, deciding)
			for _, c := range r.Conds {
				ok := "fail"
				if c.OK {
					ok = "ok  "
				}
				got := ""
				if c.Got != "" {
					got = " (got " + c.Got + ")"
				}
				fmt.Fprintf(stdout, "      %s %s%s\n", ok, term.Safe(c.Cond), term.Safe(got))
			}
			if len(r.Conds) == 0 {
				fmt.Fprintln(stdout, "      ok   (no conditions: always)")
			}
		}
		switch t.DecidedBy {
		case "default":
			fmt.Fprintln(stdout, "  no rule held: the default decides")
		case "auto":
			fmt.Fprintln(stdout, "  no rule held: auto verdict")
		}
	}
	return 0
}

// shownStatus is the status as the table shows it: flagged with confidence signal reads "challenge".
func shownStatus(r check.Result) string {
	if r.Status == check.Flagged && r.Confidence == check.Signal {
		return "challenge"
	}
	return string(r.Status)
}
