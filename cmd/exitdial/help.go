package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"exitdial.com/checker/internal/brand"
	"exitdial.com/checker/internal/term"
)

// Help texts are written by hand (not Go's flag dump): grouped, within 80 columns, with examples.

var topHelp = expand(`NAME checks which services work from this machine's IP address.

Start here
  check             run every check once and print a table
  list              the checks by category, the packs and the profiles
  update            replace this binary with the newest signed release
  doctor            find what is wrong with this setup and how to fix it;
                    doctor --fix fixes what it safely can

Monitoring
  agent             run the checks on a schedule and post them to your monitor;
                    agent --enroll KEY adds this server (key from Add servers)
  exporter          serve the latest results as Prometheus metrics

Custom checks and transparency
  rules             write and try your own checks:
                    rules check FILE, rules test FILE --once
  plan              the requests the built-in checks make: plan --show;
                    the hosts this binary may reach: plan --hosts

Other
  reach             preview: which countries this server reaches
  version           print the version
  help [COMMAND]    help for a command; help env: the environment variables

Examples
  NAME check
  NAME check --only netflix,chatgpt --share
  NAME check --expect ai@1     exit 0 pass, 3 fail, 4 inconclusive

Docs: HOME/docs/cli
`)

var envHelp = expand(`Environment variables

  EXITDIAL_API              API base for the address lookup, --share and agent
                            posts (default HOME)
  EXITDIAL_TOKEN            agent token, when not given as a flag or file (also
                            read from a systemd credential named "token")
  EXITDIAL_ENROLL           enrollment key for agent, like --enroll
  EXITDIAL_LABEL            this exit's name for the dashboard, like --label
  EXITDIAL_PROXY            the exit proxy to check through, like --proxy
                            (keeps its password out of ps)
  EXITDIAL_STATE_DIR        where the check plan and the install id are kept
                            (default: the user cache directory)
  EXITDIAL_NO_LOOKUP        1 = like --no-lookup: no RIPEstat fallback for the
                            network name
  EXITDIAL_NO_STATS         1 = like --no-stats: leave runs out of the service's
                            daily statistics (DO_NOT_TRACK=1 too)
  EXITDIAL_NO_UPDATE_CHECK  1 = do not look up the newest release (check does,
                            at most once a day)
  EXITDIAL_NO_HINTS         1 = no tip after the first check on this machine
  EXITDIAL_ASCII            1 = the marks + ~ - x ? instead of ● ◐ ◌ × ○
  NO_COLOR                  any value turns colours off (like --no-color)
  HTTPS_PROXY               check through a proxy (see its exit)
`)

var checkHelp = expand(`Usage: NAME check [flags]

Runs every built-in check once from this machine and prints a table.

Choose the checks
  --only ID,ID        only these services (ids from: NAME list)
  --pack PACK,PACK    also run opt-in packs, e.g. --pack ai-api
  --rules FILE        also run your own checks (JSON or YAML; never shared)

Output
  --json              the result as JSON (schema 2) instead of the table
  --share             upload the result; prints a public link and a delete link
  --show-ip           the full address instead of a.b.c.x (table and --json)
  --no-color          no colours (also NO_COLOR, or output not to a terminal)

Judge the result
  --expect PROFILE    compare with a profile: a built-in name[@version]
                      (NAME list --profiles) or a JSON/YAML file;
                      exit 0 pass, 3 fail, 4 inconclusive

Network
  --timeout 10s       timeout per check (8 run at a time)
  -4, -6              IPv4 or IPv6 only
  --proxy URL         check an exit from here, through its proxy:
                      socks5://, socks5h://, http:// or https://
                      (user:pass@host:port); every request, the address
                      lookup and --share leave through it
  --no-lookup         if our address lookup fails, do not ask RIPEstat
  --no-stats          leave this run out of HOST's daily statistics

Examples
  NAME check
  NAME check --proxy socks5h://user:pass@203.0.113.5:1080
  NAME check --only netflix,chatgpt
  NAME check --pack ai-api --json > result.json
  NAME check --expect ai@1 || echo "this address fails the AI profile"

Statuses: works, partial, challenge, not in region, blocked, check failed,
no reading; * = inferred from indirect signs.
Details: HOME/docs/statuses
`)

func expand(s string) string {
	return strings.NewReplacer("NAME", brand.Name, "HOME", brand.Homepage, "HOST", strings.TrimPrefix(brand.Homepage, "https://")).Replace(s)
}

// commands are the names `help` and the did-you-mean suggestion know (agent-hook is not for people).
var commands = []string{"check", "list", "update", "doctor", "agent", "exporter", "rules", "plan", "reach", "version", "help"}

func runHelp(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stdout, topHelp)
		return 0
	}
	switch args[0] {
	case "env", "environment":
		fmt.Fprint(stdout, envHelp)
		return 0
	case "check":
		fmt.Fprint(stdout, checkHelp)
		return 0
	case "help":
		fmt.Fprint(stdout, topHelp)
		return 0
	}
	for _, c := range commands {
		if c == args[0] {
			return run([]string{c, "-h"}, stdout, stderr)
		}
	}
	unknownCommand(stderr, args[0])
	return 2
}

// unknownCommand says so in one line, with the nearest command when there is one.
func unknownCommand(w io.Writer, name string) {
	if s := suggest(name); s != "" {
		fmt.Fprintf(w, "%s: unknown command %q. Did you mean %q?\n", brand.Name, name, s)
		return
	}
	fail(w, fmt.Sprintf("unknown command %q", name), brand.Name+" help lists the commands")
}

// suggest returns the command within two edits of name, if any.
func suggest(name string) string {
	best, bestD := "", 3
	for _, c := range commands {
		if d := editDistance(strings.ToLower(name), c); d < bestD {
			best, bestD = c, d
		}
	}
	return best
}

func editDistance(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	prev := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		cur := make([]int, len(rb)+1)
		cur[0] = i
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev = cur
	}
	return prev[len(rb)]
}

// fail prints an error the same way everywhere: "exitdial: <what>", then "→ <how to fix>" when there is a fix.
func fail(w io.Writer, what, fix string) {
	fmt.Fprintf(w, "%s: %s\n", brand.Name, what)
	if fix != "" {
		fmt.Fprintf(w, "→ %s\n", fix)
	}
}

// HelpFormatEnv set to "flags" makes -h print Go's flag list (flag.PrintDefaults) instead of the hand-written help:
// the docs build its flag tables from that. Not for people.
const HelpFormatEnv = "EXITDIAL_HELP_FORMAT"

// parseFlags parses a command's flags with a hand-written help text: -h prints help on stdout (exit 0), a bad flag
// is one error line and a pointer to the help (exit 2). ok is false when the command must return code.
func parseFlags(fs *flag.FlagSet, args []string, help string, stdout, stderr io.Writer) (code int, ok bool) {
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	err := fs.Parse(args)
	switch {
	case err == nil:
		return 0, true
	case errors.Is(err, flag.ErrHelp) && os.Getenv(HelpFormatEnv) == "flags":
		fs.SetOutput(stdout)
		fs.PrintDefaults()
		return 0, false
	case errors.Is(err, flag.ErrHelp):
		fmt.Fprint(stdout, help)
		return 0, false
	}
	fail(stderr, fs.Name()+": "+err.Error(), brand.Name+" "+fs.Name()+" --help lists the flags")
	return 2, false
}

// NoHintsEnv set to 1 turns off the tip after the first `check` on a machine.
const NoHintsEnv = "EXITDIAL_NO_HINTS"

// hintFile in the state directory records that the first-run tip was shown.
const hintFile = "hint-shown"

// firstRunHint prints one dim tip after the first `check` on this machine: how to share the result and where the
// monitoring is. Only on a terminal, never with --json or --share, never in CI, and never twice (a marker file in
// the state directory; without a state directory it is not shown at all). The caller skips it in a run that printed
// the update note.
func firstRunHint(w io.Writer, args []string) {
	f, ok := w.(*os.File)
	if !ok || !term.IsTTY(f) || os.Getenv(NoHintsEnv) == "1" || os.Getenv("CI") != "" || hasFlag(args, "json", "share") {
		return
	}
	dir := stateDir()
	if dir == "" {
		return
	}
	p := filepath.Join(dir, hintFile)
	if _, err := os.Stat(p); err == nil {
		return
	}
	if os.MkdirAll(dir, 0o700) != nil || os.WriteFile(p, nil, 0o600) != nil {
		return // without the marker it would show on every run
	}
	sep := " · "
	if !term.UTF8() {
		sep = "; "
	}
	host := strings.TrimPrefix(brand.Homepage, "https://")
	hint := "share this result: " + brand.Name + " check --share" + sep + "monitor it hourly, free for 1 IP: " + host + "/app"
	if term.UseColor(f, false) {
		hint = "\x1b[2m" + hint + "\x1b[0m"
	}
	fmt.Fprintln(w, hint)
}

// hasFlag reports whether args set one of the boolean flags names (-x, --x, --x=true).
func hasFlag(args []string, names ...string) bool {
	for _, a := range args {
		if a == "--" {
			break
		}
		if !strings.HasPrefix(a, "-") {
			continue
		}
		name, val, hasVal := strings.Cut(strings.TrimLeft(a, "-"), "=")
		for _, n := range names {
			if name == n && (!hasVal || val != "false") {
				return true
			}
		}
	}
	return false
}
