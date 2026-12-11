package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"exitdial.com/checker/internal/api"
	"exitdial.com/checker/internal/brand"
	"exitdial.com/checker/internal/builtin"
	"exitdial.com/checker/internal/check"
	"exitdial.com/checker/internal/engine"
	"exitdial.com/checker/internal/expect"
	"exitdial.com/checker/internal/plan"
	"exitdial.com/checker/internal/render"
	"exitdial.com/checker/internal/report"
	"exitdial.com/checker/internal/term"
)

// stateDir holds the cached plan, the install key and (agent) the audit log: systemd's StateDirectory, else
// $EXITDIAL_STATE_DIR, else the user's cache directory.
func stateDir() string {
	if d := os.Getenv("STATE_DIRECTORY"); d != "" {
		return strings.Split(d, ":")[0]
	}
	if d := os.Getenv(brand.StateDirEnv); d != "" {
		return d
	}
	if d, err := os.UserCacheDir(); err == nil {
		return filepath.Join(d, brand.Name)
	}
	return ""
}

// loadInstallKey puts the account key from the environment (EXITDIAL_KEY, else EXITDIAL_TOKEN) and the stored
// install key into a; saveInstallKey stores a new one from whoami.
func loadInstallKey(a *api.Client, dir string) {
	if a.Token == "" {
		for _, name := range []string{brand.KeyEnv, brand.TokenEnv} {
			if k := strings.TrimSpace(os.Getenv(name)); k != "" && !strings.ContainsAny(k, " \t\r\n") {
				a.Token = k
				break
			}
		}
	}
	if dir == "" {
		return
	}
	if b, err := os.ReadFile(filepath.Join(dir, "install-key")); err == nil && api.ValidInstallKey(strings.TrimSpace(string(b))) {
		a.InstallKey = strings.TrimSpace(string(b))
	}
}

func saveInstallKey(a *api.Client, dir string) {
	if dir == "" || a.InstallKey == "" {
		return
	}
	p := filepath.Join(dir, "install-key")
	if _, err := os.Stat(p); err == nil {
		return
	}
	_ = os.MkdirAll(dir, 0o700)
	_ = os.WriteFile(p, []byte(a.InstallKey+"\n"), 0o600)
}

// planClient fetches plans: any address family will do, since a plan does not depend on the address.
func planClient(base string, from *api.Client) *api.Client {
	c := api.New(base, version, check.Auto)
	c.Mode, c.InstallKey, c.Token = from.Mode, from.InstallKey, from.Token
	return c
}

// loadPlan loads the signed plan; want names the services the run needs (--only). Without a key the service asks
// for the install key whoami hands out, so a first run gets it before the plan.
func loadPlan(ctx context.Context, a *api.Client, dir string, want ...string) (*plan.Plan, error) {
	pctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if a.Token == "" && a.InstallKey == "" {
		if _, err := a.Whoami(pctx); err == nil {
			saveInstallKey(a, dir)
		}
	}
	return builtin.Loader{API: a, Dir: dir, Want: want}.Load(pctx)
}

// ids splits a comma-separated --only value.
func ids(s string) []string {
	var out []string
	for _, k := range strings.Split(s, ",") {
		if k = strings.TrimSpace(k); k != "" {
			out = append(out, k)
		}
	}
	return out
}

// runList prints the built-in checks of the current plan by category, then the opt-in packs and the profiles;
// --profiles prints each profile's expectations, --plain one tab-separated line per check for scripts.
func runList(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	profiles := fs.Bool("profiles", false, "print the built-in expectation profiles (check --expect) with what each expects")
	plain := fs.Bool("plain", false, "one line per check for scripts: id, category, pack, title (tab separated)")
	if code, ok := parseFlags(fs, args, listHelp, stdout, stderr); !ok {
		return code
	}
	base, err := apiBase()
	if err != nil {
		fail(stderr, err.Error(), "use https://, or http:// for a server on this machine")
		return 2
	}
	dir := stateDir()
	a := api.New(base, version, check.Auto)
	loadInstallKey(a, dir)
	p, err := loadPlan(context.Background(), a, dir)
	if err != nil {
		fail(stderr, term.Safe(err.Error()), "check that this machine can reach "+base+", then try again")
		return 1
	}
	if n := builtin.SampleNote(p); n != "" {
		defer fmt.Fprintln(stderr, term.Safe(n))
	}
	if *profiles {
		for _, pr := range p.Profiles {
			fmt.Fprintf(stdout, "%-14s %s\n", term.Safe(pr.Ref()), term.Safe(pr.Title))
			for _, k := range sortedKeys(pr.Expect) {
				fmt.Fprintf(stdout, "  %-16s %s\n", term.Safe(k), term.Safe(strings.Join(pr.Expect[k], ", ")))
			}
		}
		return 0
	}
	if *plain {
		for _, s := range p.Services {
			fmt.Fprintf(stdout, "%s\t%s\t%s\t%s\n", s.ID, s.Category, s.Pack, term.Safe(s.Title))
		}
		return 0
	}
	byCat := map[check.Category][]plan.Service{}
	byPack := map[string][]plan.Service{}
	for _, s := range p.Services {
		if s.Pack != "" {
			byPack[s.Pack] = append(byPack[s.Pack], s)
		} else {
			byCat[check.Category(s.Category)] = append(byCat[check.Category(s.Category)], s)
		}
	}
	w := 0
	for _, s := range p.Services {
		w = max(w, len(s.ID))
	}
	section := func(heading string, ss []plan.Service) {
		fmt.Fprintf(stdout, "%s\n", heading)
		for _, s := range ss {
			fmt.Fprintf(stdout, "  %-*s  %s\n", w, s.ID, term.Safe(s.Title))
		}
		fmt.Fprintln(stdout)
	}
	n := 0
	for _, c := range check.Categories {
		if ss := byCat[c]; len(ss) > 0 {
			section(render.CategoryLabel(c), ss)
			n += len(ss)
		}
	}
	for _, k := range builtin.Packs(p) {
		section(fmt.Sprintf("%s (pack %s: opt-in, add --pack %s)", render.PackTitle(k), k, k), byPack[k])
	}
	if len(p.Profiles) > 0 {
		fmt.Fprintf(stdout, "Profiles (check --expect NAME; details: %s list --profiles)\n", brand.Name)
		for _, pr := range p.Profiles {
			fmt.Fprintf(stdout, "  %-*s  %s\n", w, term.Safe(pr.Ref()), term.Safe(pr.Title))
		}
		fmt.Fprintln(stdout)
	}
	fmt.Fprintf(stdout, "%d checks run by default. Use the ids with: %s check --only ID,ID\n", n, brand.Name)
	return 0
}

var listHelp = expand(`Usage: NAME list [--profiles | --plain]

Prints the built-in checks of the current signed plan, by category, then the
opt-in packs and the expectation profiles.

  --profiles   each profile with the statuses it expects per service
  --plain      one line per check for scripts: id, category, pack, title
               (tab separated)
`)

func sortedKeys(m map[string][]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// writeExpect prints the verdict of check --expect.
func writeExpect(w io.Writer, o expect.Outcome, color bool) {
	code := map[int]string{expect.ExitPass: "32", expect.ExitFail: "31"}[o.Code]
	if code == "" {
		code = "33"
	}
	v := expect.Verdict(o.Code)
	if color {
		v = "\x1b[" + code + "m" + v + "\x1b[0m"
	}
	fmt.Fprintf(w, "\nExpect %s: %s (exit %d)\n", term.Safe(o.Profile), v, o.Code)
	for _, l := range o.Lines {
		mark := map[string]string{"ok": "ok  ", "fail": "FAIL", "inconclusive": "??  "}[l.Result]
		want := ""
		if l.Result != "ok" {
			want = "  (want " + strings.Join(l.Want, ", ") + ")"
		}
		fmt.Fprintf(w, "  %s  %-16s %s%s\n", mark, term.Safe(l.Key), l.Got, want)
	}
}

// runPlan: `plan --show` prints every request a run will make; `plan --hosts` the allowlist built into this
// binary. Nothing is checked.
func runPlan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("plan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	show := fs.Bool("show", false, "print the requests the built-in checks make (the current signed plan)")
	hosts := fs.Bool("hosts", false, "print the hosts this binary allows a plan to request")
	asJSON := fs.Bool("json", false, "with --show: print the verified plan as JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *hosts {
		hs := plan.Hosts()
		sort.Strings(hs)
		for _, h := range hs {
			fmt.Fprintln(stdout, h)
		}
		return 0
	}
	if !*show {
		fmt.Fprintln(stderr, "usage: "+brand.Name+" plan --show [--json] | plan --hosts")
		return 2
	}
	base, err := apiBase()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	dir := stateDir()
	a := api.New(base, version, check.Auto)
	loadInstallKey(a, dir)
	p, err := loadPlan(context.Background(), a, dir)
	if err != nil {
		fmt.Fprintln(stderr, term.Safe(err.Error()))
		return 1
	}
	if n := builtin.SampleNote(p); n != "" {
		defer fmt.Fprintln(stderr, term.Safe(n))
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(p)
		return 0
	}
	fmt.Fprintf(stdout, "plan %s, valid until %s (signed; verified)\n", term.Safe(p.ID), time.Unix(p.Expires, 0).UTC().Format(time.RFC3339))
	for _, s := range p.Services {
		fmt.Fprintf(stdout, "%s\n", term.Safe(s.ID))
		for _, st := range s.Steps {
			m := st.Method
			if m == "" {
				m = "GET"
			}
			note := ""
			switch {
			case st.Need > plan.Level:
				note = "  (needs a newer " + brand.Name + "; skipped)"
			case len(st.If) > 0:
				note = "  (only if earlier answers call for it)"
			}
			if u := hostOf(st.URL); u != "" && !plan.Allowed(u) {
				note = "  (refused: host not in this binary's allowlist)"
			}
			fmt.Fprintf(stdout, "  %s %s%s\n", m, term.Safe(st.URL), note)
		}
	}
	return 0
}

func hostOf(u string) string {
	u = strings.TrimPrefix(u, "https://")
	if i := strings.IndexAny(u, "/?#"); i >= 0 {
		u = u[:i]
	}
	return u
}

// checkTransport replaces the network for the built-in checks (tests only; nil = the real network).
var checkTransport http.RoundTripper

func newCheckClient(fam check.Family, ipCountry string) *check.Client {
	t := checkTransport
	if t == nil {
		// connections to this machine or its local network are refused after DNS (redirects of an allowlisted
		// site included); behind a configured proxy the connection goes to the proxy, so only redirects are checked
		var guard func(network, address string, c syscall.RawConn) error
		if !check.ProxyConfigured() {
			guard = check.InternalDialGuard
		}
		t = check.NewTransport(fam, guard)
	}
	return check.NewClient(check.ClientOptions{Family: fam, IPCountry: ipCountry, Transport: t})
}

// collector makes one unattended run (agent and exporter): address, plan, the plan's requests, classification,
// then the custom checks.
type collector struct {
	api, plans *api.Client
	dir        string
	fam        check.Family
	lookup     bool
	only       string
	packs      string
	timeout    time.Duration
	label      string
	rulesPath  string
	custom     []engine.Def
	audit      func(host, path string)
	log        *slog.Logger
	// allowPrivate lets custom checks reach private addresses (--allow-private-targets).
	allowPrivate bool
	// unclassified keeps a run's observations when classification failed, so the retry that follows asks the
	// service again instead of repeating every request of the plan (one sweep is hundreds of services).
	unclassified *pendingRun
	// settings, when set, gives each run's settings (the agent's remote config merged with local flags); apiFor
	// gives the API client for an address family. Without them the fields above apply.
	settings func() runSettings
	apiFor   func(check.Family) *api.Client
	// lastFam is the family of the last run (its post and the config polls use the same one).
	lastFam check.Family
}

// customTransport and customResolve replace the network for custom checks and test requests (tests only).
var (
	customTransport http.RoundTripper
	customResolve   engine.Resolver
)

// engineOptions are the custom checks' options for a run.
func engineOptions(fam check.Family, country string, allowPrivate bool, log *slog.Logger) engine.Options {
	return engine.Options{Family: fam, IPCountry: country, AllowPrivate: allowPrivate, Transport: customTransport, Resolve: customResolve,
		SecretDenied: func(id, name, origin string) { secretDenied.log(log, id, name, origin) }}
}

// secretDenied logs a cabinet check whose secret is not granted for its target once per check, variable and
// origin, with how to grant it.
var secretDenied = &onceLog{seen: map[string]bool{}}

type onceLog struct {
	mu   sync.Mutex
	seen map[string]bool
}

func (o *onceLog) log(log *slog.Logger, id, name, origin string) {
	if log == nil {
		return
	}
	o.mu.Lock()
	k := id + "\x00" + name + "\x00" + origin
	first := !o.seen[k]
	o.seen[k] = true
	o.mu.Unlock()
	if first {
		log.Warn("a cabinet check that reads a secret was not run: the secret is not granted for its host",
			"check", id, "variable", name, "origin", origin, "grant", name+engine.OriginsSuffix+"="+origin)
	}
}

// runSettings are one run's settings.
type runSettings struct {
	only       string
	noBuiltins bool // services: [] from the cabinet: custom checks only
	fam        check.Family
	timeout    time.Duration
	// remoteCustom are the cabinet's custom checks; a local check with the same id replaces one.
	remoteCustom []engine.Def
}

// mergeCustom puts local checks first; a remote check runs unless a local one has its id.
func mergeCustom(local, remote []engine.Def) []engine.Def {
	if len(remote) == 0 {
		return local
	}
	have := map[string]bool{}
	out := append([]engine.Def(nil), local...)
	for _, d := range local {
		have[d.ID] = true
	}
	for _, d := range remote {
		if !have[d.ID] && len(out) < engine.MaxChecks {
			have[d.ID] = true
			out = append(out, d)
		}
	}
	return out
}

// pendingRun is a run whose requests were made but whose classification failed.
type pendingRun struct {
	start time.Time
	ip    report.IP
	sel   string
	obs   []plan.ServiceObs
}

// unclassifiedTTL is how long observations wait for a classification retry before the requests are made again.
const unclassifiedTTL = 15 * time.Minute

func (c *collector) current() runSettings {
	if c.settings != nil {
		return c.settings()
	}
	return runSettings{only: c.only, fam: c.fam, timeout: c.timeout}
}

func (c *collector) collect(ctx context.Context) (report.Document, error) {
	start := time.Now()
	s := c.current()
	a := c.api
	if c.apiFor != nil {
		a = c.apiFor(s.fam)
	}
	c.lastFam = s.fam
	if s.fam != check.Auto && !hasFamily(ctx, s.fam) {
		return report.Document{}, errors.New("no connectivity for the forced IP version")
	}
	ip := identify(ctx, a, s.fam, c.lookup, logWriter{c.log})
	if ip.Address == "" {
		return report.Document{}, errors.New("own IP address unknown (whoami and Cloudflare trace failed)")
	}
	saveInstallKey(a, c.dir)
	// the built-in checks: the signed plan (cached), its steps, then statuses from the service
	p, err := loadPlan(ctx, c.plans, c.dir, ids(s.only)...)
	if err != nil {
		return report.Document{}, err
	}
	if bad := builtin.CheckPacks(p, c.packs); len(bad) > 0 {
		c.log.Error("--pack names packs the plan does not have; they are skipped", "packs", strings.Join(bad, ","))
	}
	p, missing := builtin.Select(p, s.only, c.packs)
	if len(missing) > 0 {
		c.log.Error("services named (--only or the cabinet) that the plan does not have are skipped", "ids", strings.Join(missing, ","))
	}
	if s.noBuiltins {
		q := *p
		q.Services = nil
		p = &q
	}
	sel := fmt.Sprintf("%d|%s|%s|%t|%s", s.fam, s.only, c.packs, s.noBuiltins, p.ID)
	var obs []plan.ServiceObs
	if u := c.unclassified; u != nil && time.Since(u.start) < unclassifiedTTL && u.ip.Address == ip.Address && u.sel == sel {
		obs, start = u.obs, u.start
		c.log.Info("classifying the previous run's observations again", "services", len(obs), "age", time.Since(u.start).Round(time.Second).String())
	} else {
		obs = plan.Run(ctx, p, plan.Options{
			Concurrency: 8,
			Timeout:     s.timeout,
			NewClient: func() *check.Client {
				return newCheckClient(s.fam, ip.Country)
			},
			Audit: c.audit,
			Refused: func(svc, host string) {
				c.log.Error("plan step refused: host not in this binary's allowlist", "service", svc, "host", host)
			},
		})
	}
	c.unclassified = nil
	var results []check.Result
	if len(obs) > 0 {
		if results, err = builtin.Classify(ctx, a, ip, obs); err != nil {
			if ctx.Err() == nil {
				c.unclassified = &pendingRun{start: start, ip: ip, sel: sel, obs: obs}
			}
			return report.Document{}, fmt.Errorf("results not classified: %w", err)
		}
	}
	// The rules file is re-read each run, so an edit applies without a restart; a broken edit keeps the
	// last good set.
	if c.rulesPath != "" {
		if fresh, err := engine.Load(c.rulesPath); err != nil {
			c.log.Error("custom checks not reloaded; keeping the previous set", "err", err.Error())
		} else {
			c.custom = fresh
		}
	}
	doc := report.New(version, start, time.Since(start), ip, results)
	doc.Label = c.label
	if custom := mergeCustom(c.custom, s.remoteCustom); len(custom) > 0 {
		doc.Custom = engine.Run(ctx, custom, engineOptions(s.fam, ip.Country, c.allowPrivate, c.log))
		doc.DurationMs = time.Since(start).Milliseconds()
	}
	return doc, nil
}
