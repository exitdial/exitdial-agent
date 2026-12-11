package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"exitdial.com/checker/internal/api"
	"exitdial.com/checker/internal/brand"
	"exitdial.com/checker/internal/check"
	"exitdial.com/checker/internal/engine"
	"exitdial.com/checker/internal/plan"
	"exitdial.com/checker/internal/term"
	"exitdial.com/checker/internal/update"
)

// `exitdial doctor` looks at this machine's setup: the binary, the network to the service, the clock, the cached
// check plan and state directory, the agent service the installer set up, and a custom checks file. Each finding is
// ok, a note, a tip (works, but could be better), a warning (may give wrong or missing results) or a problem (stops
// something from working), with the command that fixes it. `--fix` applies the fixes that are safe to make
// unattended: they change only this binary (a verified update), the state directory and, as root, the agent's files.
//
// It contacts only the release server (the newest version and the server's clock, one request), the API (one fresh
// check plan) and 1.1.1.1 / 2606:4700:4700::1111 on port 443 (a TCP connect, as -4/-6 do). It never looks up this
// machine's address and runs no checks, so it is not counted as a run.

type level int

const (
	lvOK level = iota
	lvNote
	lvTip
	lvWarn
	lvProblem
)

var levelNames = [...]string{"ok", "note", "tip", "warning", "problem"}

func (l level) String() string { return levelNames[l] }

func (l level) MarshalText() ([]byte, error) { return []byte(l.String()), nil }

func (l *level) UnmarshalText(b []byte) error {
	for i, n := range levelNames {
		if n == string(b) {
			*l = level(i)
			return nil
		}
	}
	return fmt.Errorf("unknown level %q", b)
}

type finding struct {
	Group string `json:"group"`
	Level level  `json:"level"`
	Text  string `json:"text"`
	// Fix is what to run or do; Auto says `doctor --fix` can do it.
	Fix      string `json:"fix,omitempty"`
	Auto     bool   `json:"autoFix,omitempty"`
	Fixed    bool   `json:"fixed,omitempty"`
	FixError string `json:"fixError,omitempty"`
	apply    func(ctx context.Context, out io.Writer) error
}

// Groups in the order they are printed.
var doctorGroups = []struct{ id, title string }{
	{"binary", "This binary"},
	{"network", "Network and clock"},
	{"plan", "Check plan and state"},
	{"agent", "Agent service"},
	{"rules", "Custom checks"},
	{"terminal", "Terminal"},
}

// doctorSystem is what doctor reads from the machine beyond its own files: replaced in tests.
type doctorSystem struct {
	probe      func(ctx context.Context) (update.ProbeResult, error)
	family     func(ctx context.Context, fam check.Family) bool
	lookPath   func(name string) (string, error)
	runVersion func(ctx context.Context, bin string) (string, error)
	systemctl  func(ctx context.Context, args ...string) (string, error)
	readLink   func(string) (string, error)
	isRoot     func() bool
	goos       string
	// the installer's layout (install.sh)
	unitPath, tokenPath, binPath, confDir, agentState string
}

var doctorSys = doctorSystem{
	probe:    update.Probe,
	family:   hasFamily,
	lookPath: exec.LookPath,
	runVersion: func(ctx context.Context, bin string) (string, error) {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, bin, "version").Output()
		v, ok := strings.CutPrefix(strings.TrimSpace(firstLine(string(out))), brand.Name+" ")
		if err == nil && !ok {
			err = errors.New("unexpected answer")
		}
		return v, err
	},
	systemctl: func(ctx context.Context, args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "systemctl", args...).Output()
		return string(out), err
	},
	readLink:   os.Readlink,
	isRoot:     func() bool { return os.Geteuid() == 0 },
	goos:       runtime.GOOS,
	unitPath:   "/etc/systemd/system/" + brand.Name + "-agent.service",
	tokenPath:  "/etc/" + brand.Name + "/token",
	binPath:    "/usr/local/bin/" + brand.Name,
	confDir:    "/etc/" + brand.Name,
	agentState: "/var/lib/private/" + brand.Name,
}

var doctorHelp = expand(`Usage: NAME doctor [flags]

Looks at this machine's setup and says what stops NAME from
working, what may give wrong results and what could be better, each
with the command that fixes it: this binary and its updates, the
connection to HOST, the clock, the cached check plan, the agent
service and a custom checks file.

  --fix           also apply the fixes that are safe to make unattended:
                  a verified update of this binary, the state directory's
                  files and, as root, the agent service's files
  --rules FILE    also look at this custom checks file
  --json          the findings as JSON (for a script, or to send to support)
  --no-color      no colours

It looks up no address and runs no checks: it asks HOST for the
newest release and a fresh check plan, and connects to 1.1.1.1 and
2606:4700:4700::1111 on port 443 to see which IP versions work.
Run it with sudo to include the agent service's own files.

Exit codes: 0 no problem left (warnings and tips may remain), 1 at least
one problem left, 2 bad flags.

Examples
  NAME doctor
  NAME doctor --fix
  sudo NAME doctor --fix
  NAME doctor --rules checks.yaml
`)

func runDoctor(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fix := fs.Bool("fix", false, "apply the safe fixes")
	rules := fs.String("rules", "", "also look at this custom checks file")
	asJSON := fs.Bool("json", false, "print the findings as JSON")
	noColor := fs.Bool("no-color", false, "disable colours")
	if code, ok := parseFlags(fs, args, doctorHelp, stdout, stderr); !ok {
		return code
	}
	if fs.NArg() > 0 {
		fail(stderr, fmt.Sprintf("doctor: unexpected argument %q", fs.Arg(0)), brand.Name+" doctor --help lists the flags")
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	progress := !*asJSON && isTTYWriter(stderr)
	if progress {
		fmt.Fprint(stderr, "looking...")
	}
	d := &doctor{sys: doctorSys, rules: *rules, interactive: !*asJSON && isTTYWriter(stdout)}
	d.diagnose(ctx)
	if progress {
		fmt.Fprint(stderr, "\r\x1b[K")
	}

	color := !*asJSON && term.UseColor(osFile(stdout), *noColor)
	if !*asJSON {
		d.print(stdout, color)
	}
	if *fix {
		out := stdout
		if *asJSON {
			out = stderr // keep stdout one JSON document
		}
		d.applyFixes(ctx, out)
	}
	if *asJSON {
		d.writeJSON(stdout)
	} else {
		d.summary(stdout, *fix, color)
	}
	for _, f := range d.findings {
		if f.Level == lvProblem && !f.Fixed {
			return 1
		}
	}
	return 0
}

func osFile(w io.Writer) *os.File {
	if f, ok := w.(*os.File); ok {
		return f
	}
	return nil
}

func isTTYWriter(w io.Writer) bool {
	f := osFile(w)
	return f != nil && term.IsTTY(f)
}

type doctor struct {
	sys         doctorSystem
	rules       string
	interactive bool
	findings    []finding

	// what the lookups found
	probe    update.ProbeResult
	probeErr error
	base     string
	baseErr  error
	planRaw  []byte
	planErr  error
	fresh    *plan.Plan
	v4, v6   bool
	exe      string
	exeErr   error
}

func (d *doctor) add(f finding) { d.findings = append(d.findings, f) }

func (d *doctor) diagnose(ctx context.Context) {
	d.exe, d.exeErr = selfPath()
	d.base, d.baseErr = apiBase()

	// the network lookups run at once
	var wg sync.WaitGroup
	wg.Add(4)
	go func() {
		defer wg.Done()
		pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		d.probe, d.probeErr = d.sys.probe(pctx)
	}()
	go func() {
		defer wg.Done()
		if d.baseErr != nil {
			return
		}
		pctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		a := api.New(d.base, version, check.Auto)
		loadInstallKey(a, stateDir())
		if d.planRaw, d.planErr = a.Plan(pctx, nil); d.planErr == nil {
			d.fresh, d.planErr = plan.Open(d.planRaw, time.Now())
		}
	}()
	go func() { defer wg.Done(); d.v4 = d.sys.family(ctx, check.IPv4) }()
	go func() { defer wg.Done(); d.v6 = d.sys.family(ctx, check.IPv6) }()
	wg.Wait()

	d.checkBinary(ctx)
	d.checkNetwork()
	d.checkState()
	d.checkAgent(ctx)
	d.checkRules()
	d.checkTerminal()
}

// ---------- this binary ----------

func (d *doctor) checkBinary(ctx context.Context) {
	g := "binary"
	temp := selfTemporary()
	latest := d.probe.Latest
	switch {
	case d.probeErr != nil:
		d.add(finding{Group: g, Level: lvNote, Text: fmt.Sprintf("%s %s; the newest release could not be looked up (see below)", brand.Name, version)})
	case !update.Newer(latest, version):
		d.add(finding{Group: g, Level: lvOK, Text: fmt.Sprintf("%s %s is the newest release", brand.Name, version)})
	case temp:
		d.add(finding{Group: g, Level: lvNote, Text: fmt.Sprintf("%s %s is out; this temporary copy is %s (the install command always downloads the newest)", brand.Name, latest, version)})
	default:
		f := finding{Group: g, Level: lvWarn, Text: fmt.Sprintf("%s %s is out (you have %s): newer releases bring new checks and fixes", brand.Name, latest, version)}
		asset := update.CLIAsset()
		switch {
		case inContainer():
			f.Fix = "pull the new image"
		case asset == "":
			f.Fix = "build it from source: no release is built for " + runtime.GOOS + "/" + runtime.GOARCH
		case d.exeErr != nil:
			f.Fix = brand.Name + " update"
		case !dirWritable(filepath.Dir(d.exe)):
			f.Fix = "sudo " + brand.Name + " update"
			if d.sys.goos == "windows" {
				f.Fix = brand.Name + " update, in a terminal opened as administrator"
			}
		default:
			f.Fix, f.Auto = brand.Name+" update", true
			exe := d.exe
			f.apply = func(ctx context.Context, out io.Writer) error {
				dctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
				defer cancel()
				if replaceSelf(dctx, exe, asset, latest, out, out) != 0 {
					return errors.New("the update did not go through; nothing was changed")
				}
				return nil
			}
		}
		d.add(f)
	}

	if d.exeErr != nil {
		return
	}
	if temp {
		f := finding{Group: g, Level: lvTip, Text: "this is a temporary copy, deleted after the run"}
		if d.sys.goos == "windows" {
			f.Fix = "keep " + filepath.Base(d.exe) + " in a folder on your Path to run it again"
		} else {
			f.Fix = "keep one in ~/.local/bin: curl --proto '=https' --tlsv1.2 -fsSL " + brand.Homepage + "/install.sh | sh -s -- --install"
		}
		d.add(f)
		return
	}
	onPath, err := d.sys.lookPath(brand.Name)
	if err != nil {
		f := finding{Group: g, Level: lvTip, Text: fmt.Sprintf("%s is not on your PATH (this copy is %s)", brand.Name, term.Safe(d.exe))}
		if d.sys.goos == "windows" {
			f.Fix = "add " + term.Safe(filepath.Dir(d.exe)) + " to the Path environment variable"
		} else {
			f.Fix = "move it to /usr/local/bin, or add " + term.Safe(filepath.Dir(d.exe)) + " to PATH"
		}
		d.add(f)
		return
	}
	if real, err := filepath.EvalSymlinks(onPath); err == nil {
		onPath = real
	}
	if abs, err := filepath.Abs(onPath); err == nil {
		onPath = abs
	}
	if sameFile(onPath, d.exe) {
		return
	}
	other, err := d.sys.runVersion(ctx, onPath)
	f := finding{Group: g, Level: lvTip, Text: fmt.Sprintf("`%s` on your PATH is another copy: %s", brand.Name, term.Safe(onPath)),
		Fix: "keep one copy: remove the other, or put " + term.Safe(filepath.Dir(d.exe)) + " first on PATH"}
	if err == nil && other != version {
		f.Level = lvWarn
		f.Text = fmt.Sprintf("`%s` on your PATH is another copy, version %s: %s", brand.Name, term.Safe(other), term.Safe(onPath))
	}
	d.add(f)
}

func sameFile(a, b string) bool {
	fa, err1 := os.Stat(a)
	fb, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(fa, fb)
}

// dirWritable tries to create a file in dir.
func dirWritable(dir string) bool {
	f, err := os.CreateTemp(dir, "."+brand.Name+"-doctor-*")
	if err != nil {
		return false
	}
	f.Close()
	os.Remove(f.Name())
	return true
}

// ---------- network and clock ----------

func (d *doctor) checkNetwork() {
	g := "network"
	home := strings.TrimPrefix(brand.Homepage, "https://")
	proxyVar, proxyHost := proxyInUse()
	if proxyVar != "" {
		d.add(finding{Group: g, Level: lvNote, Text: fmt.Sprintf("the built-in checks go through the proxy in %s (%s): results describe the proxy's exit, not this machine's; custom checks connect directly", proxyVar, term.Safe(proxyHost))})
	}
	if d.baseErr != nil {
		d.add(finding{Group: g, Level: lvProblem, Text: term.Safe(d.baseErr.Error()), Fix: "use https://, or http:// for a server on this machine, or unset " + brand.APIEnv})
	} else if strings.TrimRight(d.base, "/") != brand.DefaultAPI {
		d.add(finding{Group: g, Level: lvNote, Text: fmt.Sprintf("%s points the API at %s", brand.APIEnv, term.Safe(d.base))})
	}

	if d.probeErr != nil {
		text, fix := netCause(d.probeErr, home)
		d.add(finding{Group: g, Level: lvProblem, Text: "cannot reach " + home + ": " + text, Fix: fix})
	} else {
		d.add(finding{Group: g, Level: lvOK, Text: fmt.Sprintf("%s answers (%d ms)", home, d.probe.Took.Milliseconds())})
	}
	// the API, when it is elsewhere (with the default it is the same host as the probe)
	if d.baseErr == nil && strings.TrimRight(d.base, "/") != brand.DefaultAPI && d.planErr != nil && isNetErr(d.planErr) {
		text, fix := netCause(d.planErr, hostOfURL(d.base))
		d.add(finding{Group: g, Level: lvProblem, Text: "cannot reach the API: " + text, Fix: fix})
	}

	d.checkClock(g)

	switch {
	case d.v4 && d.v6:
		d.add(finding{Group: g, Level: lvOK, Text: "IPv4 and IPv6 both work"})
		d.add(finding{Group: g, Level: lvTip, Text: "services can treat this machine's IPv6 address differently from its IPv4 one",
			Fix: "check both: " + brand.Name + " check -4, then " + brand.Name + " check -6"})
	case d.v4:
		d.add(finding{Group: g, Level: lvOK, Text: "IPv4 works (no IPv6 here)"})
	case d.v6:
		d.add(finding{Group: g, Level: lvOK, Text: "IPv6 works (no IPv4 here)"})
	case proxyVar != "":
		d.add(finding{Group: g, Level: lvNote, Text: "no direct connection to the internet on port 443 (only through the proxy); -4 and -6 cannot be used"})
	case d.probeErr == nil:
		d.add(finding{Group: g, Level: lvWarn, Text: "1.1.1.1 and 2606:4700:4700::1111 cannot be reached on port 443, so -4 and -6 report no connectivity",
			Fix: "allow outgoing port 443 to them in the firewall, or run without -4/-6"})
	default:
		d.add(finding{Group: g, Level: lvProblem, Text: "no connection to the internet on port 443 (IPv4 or IPv6)",
			Fix: "check the network connection, routes and the firewall for outgoing port 443"})
	}
}

// checkClock compares this machine's clock with the release server's Date header (whole seconds).
func (d *doctor) checkClock(g string) {
	var ce x509.CertificateInvalidError
	if d.probeErr != nil && errors.As(d.probeErr, &ce) && ce.Reason == x509.Expired {
		d.add(finding{Group: g, Level: lvProblem, Text: "certificates look expired or not yet valid: this machine's clock is probably wrong (it says " + time.Now().UTC().Format("2006-01-02 15:04 UTC") + ")", Fix: clockFix(d.sys.goos)})
		return
	}
	if d.probe.ServerTime.IsZero() {
		return
	}
	off := time.Since(d.probe.ServerTime.Add(d.probe.Took / 2))
	abs := off
	if abs < 0 {
		abs = -abs
	}
	way := "ahead"
	if off < 0 {
		way = "behind"
	}
	switch {
	case abs < time.Minute:
		d.add(finding{Group: g, Level: lvOK, Text: "the clock is right"})
	case abs < plan.Skew:
		d.add(finding{Group: g, Level: lvWarn, Text: fmt.Sprintf("the clock is %s %s: at %s signed check plans are refused", roundDur(abs), way, roundDur(plan.Skew)), Fix: clockFix(d.sys.goos)})
	default:
		d.add(finding{Group: g, Level: lvProblem, Text: fmt.Sprintf("the clock is %s %s, so signed check plans are refused and no built-in check runs", roundDur(abs), way), Fix: clockFix(d.sys.goos)})
	}
}

func clockFix(goos string) string {
	switch goos {
	case "windows":
		return "turn on Set time automatically (Settings › Time), or run w32tm /resync as administrator"
	case "darwin":
		return "turn on Set time and date automatically, or: sudo sntp -sS time.apple.com"
	}
	return "sync the clock: sudo timedatectl set-ntp true (or start chrony / ntpd)"
}

func roundDur(d time.Duration) string {
	switch {
	case d >= 48*time.Hour:
		return fmt.Sprintf("%d days", int(d.Round(24*time.Hour).Hours()/24))
	case d >= 2*time.Hour:
		return fmt.Sprintf("%d hours", int(d.Round(time.Hour).Hours()))
	case d >= 2*time.Minute:
		return fmt.Sprintf("%d minutes", int(d.Round(time.Minute).Minutes()))
	}
	return fmt.Sprintf("%d seconds", int(d.Round(time.Second).Seconds()))
}

// proxyInUse names the proxy variable the built-in checks use, and its host (never the credentials in it).
func proxyInUse() (name, host string) {
	if strings.TrimSpace(os.Getenv("NO_PROXY")+os.Getenv("no_proxy")) == "*" {
		return "", ""
	}
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"} {
		if v := os.Getenv(k); v != "" {
			if !strings.Contains(v, "://") {
				v = "http://" + v
			}
			h := "unreadable URL"
			if u, err := url.Parse(v); err == nil && u.Host != "" {
				h = u.Host
			}
			return k, h
		}
	}
	return "", ""
}

func hostOfURL(s string) string {
	if u, err := url.Parse(s); err == nil && u.Host != "" {
		return u.Host
	}
	return s
}

// isNetErr reports an error from the connection rather than from what the server said.
func isNetErr(err error) bool {
	var ne net.Error
	var ue *url.Error
	return errors.As(err, &ne) || errors.As(err, &ue)
}

// netCause turns a request error into what went wrong and what to do about it.
func netCause(err error, host string) (text, fix string) {
	s := err.Error()
	var dns *net.DNSError
	var unknownCA x509.UnknownAuthorityError
	var badHost x509.HostnameError
	var ne net.Error
	switch {
	case strings.Contains(s, "proxyconnect"):
		return "the proxy in HTTPS_PROXY cannot be reached or refused the connection", "check the proxy address in HTTPS_PROXY, or unset it"
	case errors.As(err, &dns):
		return host + " does not resolve (DNS)", "check this machine's DNS servers (on Linux: resolvectl status or /etc/resolv.conf)"
	case errors.As(err, &unknownCA), errors.As(err, &badHost):
		return "its TLS certificate is not the real one: something on the path (a proxy, firewall or antivirus) intercepts HTTPS",
			"let " + host + " through without HTTPS inspection, or add that product's CA certificate to the system's trust store"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return "no answer in time", "a firewall may block outgoing port 443; check the routes and the firewall"
	case strings.Contains(s, "connection refused"), strings.Contains(s, "actively refused"):
		return "the connection was refused", "something blocks outgoing port 443 to " + host + "; check the firewall"
	case strings.Contains(s, "network is unreachable"), strings.Contains(s, "no route to host"):
		return "no route to it", "check the network connection and the default route"
	case httpErrRe.MatchString(s):
		return "it answered with an error (" + term.Safe(firstHTTP(s)) + ")", "try again in a few minutes"
	}
	return term.Safe(firstLine(s)), "check the network connection, then run " + brand.Name + " doctor again"
}

var httpErrRe = regexp.MustCompile(`HTTP [45]\d\d`)

func firstHTTP(s string) string {
	if m := httpErrRe.FindString(s); m != "" {
		return m
	}
	return s
}

// ---------- check plan and state directory ----------

func (d *doctor) checkState() {
	g := "plan"
	dir := stateDir()
	switch fi, err := os.Stat(dir); {
	case dir == "":
		d.add(finding{Group: g, Level: lvWarn, Text: "no state directory: the check plan is fetched again on every run, and the update check and first-run tip are not saved",
			Fix: "set " + brand.StateDirEnv + " to a folder this user can write"})
	case errors.Is(err, os.ErrNotExist):
		d.add(finding{Group: g, Level: lvNote, Text: fmt.Sprintf("state directory %s does not exist yet (the first check creates it)", term.Safe(dir))})
	case err != nil:
		d.add(finding{Group: g, Level: lvWarn, Text: fmt.Sprintf("state directory %s cannot be read: %s", term.Safe(dir), term.Safe(err.Error()))})
		dir = ""
	case !fi.IsDir():
		d.add(finding{Group: g, Level: lvProblem, Text: fmt.Sprintf("state directory %s is a file, not a folder", term.Safe(dir)),
			Fix: "remove or rename it, or set " + brand.StateDirEnv + " to another folder"})
		dir = ""
	case !dirWritable(dir):
		f := finding{Group: g, Level: lvWarn, Text: fmt.Sprintf("this user cannot write to %s: the plan cache, the update check and the first-run tip are not saved", term.Safe(dir))}
		if d.sys.goos == "windows" {
			f.Fix = "give your user write access to it, or set " + brand.StateDirEnv + " to another folder"
		} else {
			f.Fix = "it was probably made by sudo: sudo chown -R \"$(id -un)\" " + shellQuote(dir)
		}
		d.add(f)
	default:
		if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 { // file modes mean nothing on Windows
			path := dir
			d.add(finding{Group: g, Level: lvTip, Text: fmt.Sprintf("state directory %s can be read by other users (mode %04o)", term.Safe(dir), fi.Mode().Perm()),
				Fix: "chmod 700 " + shellQuote(dir), Auto: true,
				apply: func(context.Context, io.Writer) error { return os.Chmod(path, 0o700) }})
		}
	}

	// the cached plan
	cachedOK := false
	if dir != "" {
		path := filepath.Join(dir, "plan.json")
		if b, err := os.ReadFile(path); err == nil {
			_, err := plan.Open(b, time.Now())
			switch {
			case err == nil:
				cachedOK = true
			case strings.Contains(err.Error(), "expired"):
				d.add(finding{Group: g, Level: lvNote, Text: "the cached check plan has expired; the next run fetches a new one"})
			default:
				raw := d.planRaw
				fresh := d.fresh != nil
				f := finding{Group: g, Level: lvWarn, Text: "the cached check plan is damaged (" + term.Safe(err.Error()) + "), so every run has to fetch a new one",
					Fix: "remove " + shellQuote(path), Auto: true}
				if fresh {
					f.Fix = "replace it with a fresh plan"
				}
				f.apply = func(context.Context, io.Writer) error {
					if fresh {
						tmp := path + ".tmp"
						if err := os.WriteFile(tmp, raw, 0o600); err != nil {
							return err
						}
						return os.Rename(tmp, path)
					}
					return os.Remove(path)
				}
				d.add(f)
			}
		}
	}

	// a fresh plan from the service
	switch {
	case d.baseErr != nil:
		return
	case d.planErr != nil && isNetErr(d.planErr):
		if cachedOK {
			d.add(finding{Group: g, Level: lvNote, Text: "no fresh check plan (no connection, see above); the cached one is still valid, but results need the service to be classified"})
		}
		return
	case d.planErr != nil && strings.Contains(d.planErr.Error(), "expired"):
		d.add(finding{Group: g, Level: lvProblem, Text: "the service's check plan looks expired or not yet valid here: this machine's clock is wrong", Fix: clockFix(d.sys.goos)})
		return
	case d.planErr != nil && strings.Contains(strings.ToLower(d.planErr.Error()), "key"):
		d.add(finding{Group: g, Level: lvProblem, Text: "the service's check plan is signed with a key this binary does not know (" + term.Safe(firstLine(d.planErr.Error())) + ")",
			Fix: brand.Name + " update"})
		return
	case d.planErr != nil:
		d.add(finding{Group: g, Level: lvProblem, Text: "no check plan from the service: " + term.Safe(firstLine(d.planErr.Error())), Fix: "try again in a few minutes"})
		return
	}
	var outdated []string
	n := 0
	for _, s := range d.fresh.Services {
		if s.Pack == "" {
			n++
		}
		for _, st := range s.Steps {
			if h := hostOf(st.URL); st.Need > plan.Level || (h != "" && !plan.Allowed(h)) {
				outdated = append(outdated, s.ID)
				break
			}
		}
	}
	if len(outdated) == 0 {
		d.add(finding{Group: g, Level: lvOK, Text: fmt.Sprintf("check plan verified: %d built-in checks, all supported by this binary", n)})
		return
	}
	sort.Strings(outdated)
	d.add(finding{Group: g, Level: lvWarn, Text: fmt.Sprintf("%d built-in checks need a newer %s and show \"Needs a newer version\": %s", len(outdated), brand.Name, strings.Join(outdated, ", ")),
		Fix: brand.Name + " update"})
}

var plainPathRe = regexp.MustCompile(`^[A-Za-z0-9_./~:\\-]+$`)

// shellQuote quotes a path for a copy-pasted command when it needs it.
func shellQuote(s string) string {
	s = term.Safe(s)
	if plainPathRe.MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// ---------- the agent service (install.sh --agent) ----------

func (d *doctor) checkAgent(ctx context.Context) {
	g := "agent"
	if d.sys.goos != "linux" {
		d.monitoringTip(g)
		return
	}
	unit, err := os.ReadFile(d.sys.unitPath)
	if err != nil {
		d.monitoringTip(g)
		return
	}
	root := d.sys.isRoot()
	name := strings.TrimSuffix(filepath.Base(d.sys.unitPath), ".service")
	logs := "journalctl -u " + name + " -n 50"
	reinstall := "with a key from Add servers in the cabinet: curl --proto '=https' --tlsv1.2 -fsSL " + brand.Homepage + "/install.sh | sudo sh -s -- --agent --enroll edk_KEY"

	// the service's state
	props := map[string]string{}
	if out, err := d.sys.systemctl(ctx, "show", name, "-p", "ActiveState,SubState,ExecMainStatus,UnitFileState,MainPID,NRestarts"); err == nil {
		for _, l := range strings.Split(out, "\n") {
			if k, v, ok := strings.Cut(strings.TrimSpace(l), "="); ok {
				props[k] = v
			}
		}
	}
	status := props["ExecMainStatus"]
	switch state := props["ActiveState"]; {
	case len(props) == 0:
		d.add(finding{Group: g, Level: lvNote, Text: "the agent service is installed, but systemctl could not tell its state"})
	case state == "active":
		d.add(finding{Group: g, Level: lvOK, Text: "the agent service is running"})
	case status == fmt.Sprint(exitBadToken):
		d.add(finding{Group: g, Level: lvProblem, Text: "the agent stopped: the cloud rejected its token (rotated, or the monitor was deleted)", Fix: "install it again " + reinstall})
	case status == fmt.Sprint(exitRemoved):
		d.add(finding{Group: g, Level: lvNote, Text: "this exit was removed in the cabinet, so the agent stopped for good",
			Fix: "to remove what is left: curl --proto '=https' --tlsv1.2 -fsSL " + brand.Homepage + "/install.sh | sudo sh -s -- --uninstall"})
	case status == "2":
		d.add(finding{Group: g, Level: lvProblem, Text: "the agent stopped: it refused the flags in its unit", Fix: logs + " says which; then install it again with the installer"})
	case state == "activating" && props["SubState"] == "auto-restart":
		d.add(finding{Group: g, Level: lvProblem, Text: "the agent service keeps failing and restarting (" + term.Safe(props["NRestarts"]) + " restarts)", Fix: logs})
	default:
		f := finding{Group: g, Level: lvProblem, Text: "the agent service is not running (" + term.Safe(state) + ")", Fix: "sudo systemctl restart " + name + "; if it stops again: " + logs}
		if root {
			f.Fix, f.Auto = "systemctl restart "+name, true
			f.apply = func(ctx context.Context, _ io.Writer) error {
				_, err := d.sys.systemctl(ctx, "restart", name)
				return err
			}
		}
		d.add(f)
	}
	if props["UnitFileState"] == "disabled" && status != fmt.Sprint(exitRemoved) {
		d.add(finding{Group: g, Level: lvWarn, Text: "the agent service does not start at boot", Fix: "sudo systemctl enable " + name})
	}

	// a binary replaced under a running agent (an update without a restart)
	if pid := props["MainPID"]; root && props["ActiveState"] == "active" && pid != "" && pid != "0" {
		if target, err := d.sys.readLink("/proc/" + pid + "/exe"); err == nil && strings.HasSuffix(target, " (deleted)") {
			d.add(finding{Group: g, Level: lvWarn, Text: "the agent still runs the binary it started with; the file has been replaced since (an update?)",
				Fix: "systemctl restart " + name, Auto: true,
				apply: func(ctx context.Context, _ io.Writer) error {
					_, err := d.sys.systemctl(ctx, "restart", name)
					return err
				}})
		}
	}

	// the unit's command line
	var execStart string
	for _, l := range strings.Split(string(unit), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "ExecStart="); ok {
			execStart = v
		}
	}
	if strings.Contains(execStart, "--token ") || strings.Contains(execStart, "--token=") {
		d.add(finding{Group: g, Level: lvWarn, Text: "the unit passes the token with --token, so every user on this machine can read it in the process list",
			Fix: "install it again with the installer, which hands the token over as a systemd credential"})
	}
	if strings.Contains(execStart, "--no-auto-update") {
		d.add(finding{Group: g, Level: lvNote, Text: "the agent never updates itself (--no-auto-update)"})
	}

	// the token file
	switch fi, err := os.Stat(d.sys.tokenPath); {
	case errors.Is(err, os.ErrNotExist) && status != fmt.Sprint(exitRemoved):
		d.add(finding{Group: g, Level: lvProblem, Text: "the agent's token file " + d.sys.tokenPath + " is missing, so the service cannot start", Fix: "install it again " + reinstall})
	case err == nil && runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0:
		f := finding{Group: g, Level: lvWarn, Text: fmt.Sprintf("the agent's token file %s can be read by other users (mode %04o)", d.sys.tokenPath, fi.Mode().Perm()), Fix: "sudo chmod 600 " + d.sys.tokenPath}
		if root {
			p := d.sys.tokenPath
			f.Fix, f.Auto = "chmod 600 "+p, true
			f.apply = func(context.Context, io.Writer) error { return os.Chmod(p, 0o600) }
		}
		d.add(f)
	}

	// the installed binary, when it is not this one
	agentVer := version
	if !sameFile(d.sys.binPath, d.exe) {
		if v, err := d.sys.runVersion(ctx, d.sys.binPath); err == nil {
			agentVer = v
			if update.Newer(d.probe.Latest, v) {
				d.add(finding{Group: g, Level: lvWarn, Text: fmt.Sprintf("the agent's binary %s is %s; the newest release is %s", d.sys.binPath, term.Safe(v), d.probe.Latest),
					Fix: "sudo " + d.sys.binPath + " update && sudo systemctl restart " + name + ", or allow automatic updates in the cabinet"})
			}
		}
	}

	// the agent's state directory (root only): a refused update
	if b, err := os.ReadFile(filepath.Join(d.sys.agentState, attemptFile)); err == nil {
		if v, _, ok := strings.Cut(strings.TrimSpace(string(b)), " "); ok && update.Newer(v, agentVer) {
			d.add(finding{Group: g, Level: lvWarn, Text: fmt.Sprintf("the agent downloaded %s, but the unit's stop step did not install it", term.Safe(v)),
				Fix: "journalctl -u " + name + " | grep agent-hook says why"})
		}
	}

	// the installer's custom checks file
	for _, n := range []string{"checks.json", "checks.yaml"} {
		p := filepath.Join(d.sys.confDir, n)
		if _, err := os.Stat(p); err != nil {
			continue
		}
		f, err := os.Open(p)
		if err != nil {
			break // root only
		}
		f.Close()
		d.checkRulesFile(g, p, "the agent's custom checks "+p)
		break
	}
	if !root {
		d.add(finding{Group: g, Level: lvNote, Text: "the agent's own files are readable by root only", Fix: "sudo " + brand.Name + " doctor looks at them too"})
	}
}

func (d *doctor) monitoringTip(g string) {
	if inContainer() || os.Getenv(TokenEnv) != "" || os.Getenv("CREDENTIALS_DIRECTORY") != "" {
		return
	}
	d.add(finding{Group: g, Level: lvTip, Text: "no agent on this machine: a one-off check does not tell you when a service starts blocking this address",
		Fix: "monitor it on a schedule, free for 1 IP: " + brand.Homepage + "/app"})
}

// ---------- custom checks ----------

func (d *doctor) checkRules() {
	if d.rules != "" {
		d.checkRulesFile("rules", d.rules, term.Safe(d.rules))
	}
}

var envRef = regexp.MustCompile(`\$\{env:([A-Z0-9_]+)\}`)

func (d *doctor) checkRulesFile(g, path, what string) {
	defs, err := engine.Load(path)
	if err != nil {
		d.add(finding{Group: g, Level: lvProblem, Text: what + ": " + term.Safe(firstLine(err.Error())), Fix: brand.Name + " rules check " + shellQuote(path) + " explains each check"})
		return
	}
	d.add(finding{Group: g, Level: lvOK, Text: fmt.Sprintf("%s: %d custom checks, all valid", what, len(defs))})
	missing := map[string][]string{}
	for _, def := range defs {
		for _, v := range def.Request.Headers {
			for _, m := range envRef.FindAllStringSubmatch(v, -1) {
				if os.Getenv(m[1]) == "" {
					missing[m[1]] = append(missing[m[1]], def.ID)
				}
			}
		}
	}
	names := make([]string, 0, len(missing))
	for k := range missing {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		d.add(finding{Group: g, Level: lvWarn, Text: fmt.Sprintf("%s is not set here, so these checks fail: %s", k, term.Safe(strings.Join(missing[k], ", "))),
			Fix: "set " + k + " in the environment that runs " + brand.Name})
	}
}

// ---------- terminal ----------

func (d *doctor) checkTerminal() {
	if !d.interactive || term.UTF8() || os.Getenv("EXITDIAL_ASCII") == "1" {
		return
	}
	f := finding{Group: "terminal", Level: lvTip, Text: "this terminal shows the status marks in ASCII (+ ~ - x ?)"}
	if d.sys.goos == "windows" {
		f.Fix = "Windows Terminal shows ● ◐ ◌ ×"
	} else {
		f.Fix = "use a UTF-8 locale, for example: export LANG=C.UTF-8"
	}
	d.add(f)
}

// ---------- output ----------

func (d *doctor) print(w io.Writer, color bool) {
	utf := term.UTF8()
	sep := " · "
	if !utf {
		sep = " - "
	}
	fmt.Fprintf(w, "%s doctor%s%s%s%s/%s\n", brand.Name, sep, version, sep, runtime.GOOS, runtime.GOARCH)
	for _, grp := range doctorGroups {
		var fs []finding
		for _, f := range d.findings {
			if f.Group == grp.id {
				fs = append(fs, f)
			}
		}
		if len(fs) == 0 {
			continue
		}
		fmt.Fprintf(w, "\n%s\n", grp.title)
		for _, f := range fs {
			mark, code := doctorMark(f.Level, utf)
			if color && code != "" {
				mark = "\x1b[" + code + "m" + mark + "\x1b[0m"
			}
			text := f.Text
			if f.Level == lvTip {
				text = "tip: " + text
			}
			fmt.Fprintf(w, "  %s %s\n", mark, text)
			if f.Fix != "" {
				arrow := "→"
				if !utf {
					arrow = "->"
				}
				auto := ""
				if f.Auto {
					auto = "  (doctor --fix does this)"
				}
				fmt.Fprintf(w, "    %s %s%s\n", arrow, f.Fix, auto)
			}
		}
	}
}

func doctorMark(l level, utf bool) (mark, color string) {
	marks := map[level][2]string{lvOK: {"✓", "+"}, lvNote: {"·", "."}, lvTip: {"○", "o"}, lvWarn: {"!", "!"}, lvProblem: {"×", "x"}}
	colors := map[level]string{lvOK: "32", lvNote: "2", lvTip: "36", lvWarn: "33", lvProblem: "31"}
	m := marks[l][0]
	if !utf {
		m = marks[l][1]
	}
	return m, colors[l]
}

func (d *doctor) counts() (problems, warnings, tips, fixable int) {
	for _, f := range d.findings {
		if f.Fixed {
			continue
		}
		switch f.Level {
		case lvProblem:
			problems++
		case lvWarn:
			warnings++
		case lvTip:
			tips++
		}
		if f.Auto {
			fixable++
		}
	}
	return
}

func plural(n int, one string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %ss", n, one)
}

func (d *doctor) summary(w io.Writer, fixed bool, color bool) {
	problems, warnings, tips, fixable := d.counts()
	var parts []string
	if problems > 0 {
		parts = append(parts, plural(problems, "problem"))
	}
	if warnings > 0 {
		parts = append(parts, plural(warnings, "warning"))
	}
	if tips > 0 {
		parts = append(parts, plural(tips, "tip"))
	}
	line := ""
	switch {
	case problems == 0 && warnings == 0:
		line = "Nothing to fix."
		if tips > 0 {
			line += " " + plural(tips, "tip") + " above."
		}
	default:
		line = strings.Join(parts, ", ") + "."
		if !fixed && fixable > 0 {
			line += fmt.Sprintf(" %d can be fixed for you: %s doctor --fix", fixable, brand.Name)
		}
	}
	if color && problems > 0 {
		line = "\x1b[31m" + line + "\x1b[0m"
	}
	fmt.Fprintf(w, "\n%s\n", line)
}

// applyFixes runs the automatic fixes in order: files first, the update last.
func (d *doctor) applyFixes(ctx context.Context, w io.Writer) {
	var todo []int
	for i, f := range d.findings {
		if f.Auto && f.apply != nil {
			todo = append(todo, i)
		}
	}
	if len(todo) == 0 {
		fmt.Fprintln(w, "\nNothing that can be fixed automatically.")
		return
	}
	sort.SliceStable(todo, func(a, b int) bool {
		return d.findings[todo[a]].Group != "binary" && d.findings[todo[b]].Group == "binary"
	})
	fmt.Fprintln(w, "\nFixing")
	for _, i := range todo {
		f := &d.findings[i]
		fmt.Fprintf(w, "  %s\n", f.Fix)
		if err := f.apply(ctx, w); err != nil {
			f.FixError = err.Error()
			fmt.Fprintf(w, "    failed: %s\n", term.Safe(err.Error()))
			continue
		}
		f.Fixed = true
		fmt.Fprintln(w, "    done")
	}
}

func (d *doctor) writeJSON(w io.Writer) {
	problems, warnings, tips, fixable := d.counts()
	doc := struct {
		Tool     string    `json:"tool"`
		Version  string    `json:"version"`
		OS       string    `json:"os"`
		Findings []finding `json:"findings"`
		Summary  struct {
			Problems int `json:"problems"`
			Warnings int `json:"warnings"`
			Tips     int `json:"tips"`
			Fixable  int `json:"fixable"`
		} `json:"summary"`
	}{Tool: brand.Name, Version: version, OS: runtime.GOOS + "/" + runtime.GOARCH, Findings: d.findings}
	if doc.Findings == nil {
		doc.Findings = []finding{}
	}
	doc.Summary.Problems, doc.Summary.Warnings, doc.Summary.Tips, doc.Summary.Fixable = problems, warnings, tips, fixable
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(doc)
}
