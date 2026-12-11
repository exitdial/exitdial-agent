package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"exitdial.com/checker/internal/agent"
	"exitdial.com/checker/internal/api"
	"exitdial.com/checker/internal/brand"
	"exitdial.com/checker/internal/check"
	"exitdial.com/checker/internal/engine"
	"exitdial.com/checker/internal/plan"
	"exitdial.com/checker/internal/reach"
	"exitdial.com/checker/internal/remote"
	"exitdial.com/checker/internal/report"
	"exitdial.com/checker/internal/term"
)

// exitBadToken is EX_CONFIG: the systemd unit does not restart on it
// (RestartPreventExitStatus=78), because a rejected token never heals itself.
const exitBadToken = 78

// TokenEnv carries the agent token when it is not given as a flag or file.
const TokenEnv = brand.TokenEnv

var tokenRe = regexp.MustCompile(`^\S{8,200}$`)

// readToken picks the token: --token, --token-file, $EXITDIAL_TOKEN, then a
// systemd credential named "token" ($CREDENTIALS_DIRECTORY/token).
func readToken(flagToken, flagFile string) (tok, source string, err error) {
	switch {
	case flagToken != "":
		tok, source = flagToken, "--token"
	case flagFile != "":
		b, err := os.ReadFile(flagFile)
		if err != nil {
			return "", "", fmt.Errorf("cannot read --token-file: %w", err)
		}
		tok, source = string(b), "--token-file"
	case os.Getenv(TokenEnv) != "":
		tok, source = os.Getenv(TokenEnv), "$"+TokenEnv
	case os.Getenv("CREDENTIALS_DIRECTORY") != "":
		p := filepath.Join(os.Getenv("CREDENTIALS_DIRECTORY"), "token")
		b, err := os.ReadFile(p)
		if err != nil {
			return "", "", fmt.Errorf("no token: cannot read systemd credential %s: %w", p, err)
		}
		tok, source = string(b), "systemd credential"
	default:
		return "", "", errors.New("no token: use --token, --token-file or $" + TokenEnv)
	}
	tok = strings.TrimSpace(tok)
	if !tokenRe.MatchString(tok) {
		return "", "", fmt.Errorf("the token from %s does not look like an agent token", source)
	}
	return tok, source, nil
}

// haveTokenSource reports whether a token was given (flag, file, env or the installer's systemd credential).
func haveTokenSource(flagToken, flagFile string) bool {
	if flagToken != "" || flagFile != "" || os.Getenv(TokenEnv) != "" {
		return true
	}
	if d := os.Getenv("CREDENTIALS_DIRECTORY"); d != "" {
		if _, err := os.Stat(filepath.Join(d, "token")); err == nil {
			return true
		}
	}
	return false
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// labelRe matches an exit label (the cloud's EXIT_LABEL).
// agentClock replaces the agent's clock in tests (nil functions = real time).
var agentClock struct {
	Now   func() time.Time
	Sleep func(ctx context.Context, d time.Duration) error
}

var serviceIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)

var labelRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,40}$`)

// rulesFile is --rules, else the systemd credential "rules" (install.sh --rules), else none.
func rulesFile(flagPath string) string {
	if flagPath != "" {
		return flagPath
	}
	if dir := os.Getenv("CREDENTIALS_DIRECTORY"); dir != "" {
		p := filepath.Join(dir, "rules")
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

// newLogger writes key=value lines to w. Under systemd (JOURNAL_STREAM set)
// the journal adds its own timestamps, so ours are left out.
func newLogger(w io.Writer) *slog.Logger {
	opts := &slog.HandlerOptions{}
	if os.Getenv("JOURNAL_STREAM") != "" {
		opts.ReplaceAttr = func(groups []string, a slog.Attr) slog.Attr {
			if len(groups) == 0 && a.Key == slog.TimeKey {
				return slog.Attr{}
			}
			return a
		}
	}
	return slog.New(slog.NewTextHandler(w, opts))
}

// logWriter turns identify's "note: ..." lines into log records.
type logWriter struct{ log *slog.Logger }

func (l logWriter) Write(p []byte) (int, error) {
	sc := bufio.NewScanner(strings.NewReader(string(p)))
	for sc.Scan() {
		if line := strings.TrimSpace(strings.TrimPrefix(sc.Text(), "note: ")); line != "" {
			l.log.Info(line)
		}
	}
	return len(p), nil
}

func runAgent(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("agent", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		token       = fs.String("token", "", "agent token from the dashboard (prefer --token-file or $"+TokenEnv+": a flag is visible in ps)")
		tokenFile   = fs.String("token-file", "", "read the agent token from this file")
		every       = fs.Duration("every", time.Hour, "time between runs (5m..24h; the cloud enforces your plan's minimum)")
		once        = fs.Bool("once", false, "run once (with retries), post, and exit")
		only        = fs.String("only", "", "comma separated service ids (default: all)")
		packs       = fs.String("pack", "", "also run these opt-in packs of built-in checks, comma separated, e.g. ai-api")
		timeout     = fs.Duration("timeout", 10*time.Second, "timeout per check")
		v4          = fs.Bool("4", false, "force IPv4")
		v6          = fs.Bool("6", false, "force IPv6")
		noLook      = fs.Bool("no-lookup", false, "if whoami fails, do not ask RIPEstat for ASN and organisation")
		noStats     = fs.Bool("no-stats", false, "leave this agent's runs out of "+brand.Name+".com's daily statistics (also "+brand.NoStatsEnv+"=1 or DO_NOT_TRACK=1)")
		dryRun      = fs.Bool("dry-run", false, "check the flags and the token, then exit (used by install.sh)")
		label       = fs.String("label", "", "this exit's name for routing recommendations, e.g. the outbound tag or proxy name in your config (default $"+brand.LabelEnv+")")
		rules       = fs.String("rules", "", "custom checks file (JSON or YAML), re-read every run; default: the systemd credential \"rules\" if present")
		enrollKey   = fs.String("enroll", "", "enrollment key (edk_...) from the cabinet's Add servers: register this machine if no credential is stored yet (default $"+EnrollEnv+")")
		enrollOnly  = fs.Bool("enroll-only", false, "enrol (or find the stored credential) and exit (used by install.sh)")
		credFile    = fs.String("credential-file", "", "where an enrolled agent keeps its credential (default: "+credentialFile+" in the state directory)")
		remoteMode  = fs.String("remote-config", "on", "on: take settings, pause, remove and test requests from the cabinet (local flags still win); off: none of it")
		devUnsigned = fs.Bool("dev-unsigned-config", false, "accept an unsigned remote config (development servers only)")
		allowPriv   = fs.Bool("allow-private-targets", false, "let custom checks reach private, loopback and link-local addresses")
		proxyF      = fs.String("proxy", "", "measure an exit through its proxy (socks5://, socks5h://, http://, https://, user:pass@host:port): checks, address lookup and uploads leave through it; one agent per exit, each with its own --label and state directory")
		noUpdate    = fs.Bool("no-auto-update", false, "never update this binary by itself, even when the cabinet allows it")
		// reachability per country (reach.go)
		reachOn      = fs.Bool("reach", false, "also measure, every --reach-every, which countries this server can reach (outbound)")
		reachEvery   = fs.Duration("reach-every", 6*time.Hour, "time between reachability runs (1h..24h; the cloud enforces your plan's minimum)")
		reachInbound = fs.Bool("reach-inbound", false, "with --reach: also measure into this server from other countries through Globalping, for exits switched on under Reachability in the cabinet (sends this server's address to Globalping, whose results are public)")
		reachPort    = fs.Int("reach-port", 0, "with --reach-inbound: TCP port of this server to measure (default: ICMP ping)")
		reachCC      = fs.String("reach-countries", "", "with --reach: comma separated ISO country codes (default: all)")
		reachV2      = fs.Bool("reach-v2", false, "with --reach: preview features, off by default: the signed weekly target list from the service, an IPv6 run, per-network detail")
		// customer endpoints (reach_endpoints.go)
		reachEP   = fs.Bool("reach-endpoints", false, "measure, every 30 minutes, the endpoints the service assigns to this exit (through Globalping; sends their addresses to Globalping, whose results are public)")
		reachResp = fs.String("reach-responder", "", "with --reach-endpoints: serve the cut and UDP checks on this exit, tcp:PORT, udp:PORT or both (ports must be free and open in the firewall)")
	)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *noStats {
		os.Setenv(brand.NoStatsEnv, "1")
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	var local localSet
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "every":
			local.every = true
		case "only":
			local.only = true
		case "4", "6":
			local.family = true
		case "timeout":
			local.timeout = true
		}
	})
	if *remoteMode != "on" && *remoteMode != "off" {
		fmt.Fprintln(stderr, "--remote-config: use on or off")
		return 2
	}
	if *enrollKey == "" {
		*enrollKey = strings.TrimSpace(os.Getenv(EnrollEnv))
	}
	if *enrollKey != "" && !enrollKeyRe.MatchString(*enrollKey) {
		fmt.Fprintln(stderr, "--enroll: this is not an enrollment key (edk_...); copy the command again from Add servers")
		return 2
	}
	if *v4 && *v6 {
		fmt.Fprintln(stderr, "-4 and -6 are mutually exclusive")
		return 2
	}
	if *reachOn && (*reachEvery < MinReachEvery || *reachEvery > 24*time.Hour) {
		fmt.Fprintln(stderr, "--reach-every must be between 1h and 24h")
		return 2
	}
	if *reachV2 && !*reachOn {
		fmt.Fprintln(stderr, "--reach-v2 needs --reach")
		return 2
	}
	if *reachInbound && !*reachOn {
		fmt.Fprintln(stderr, "--reach-inbound needs --reach")
		return 2
	}
	if *reachResp != "" && !*reachEP {
		fmt.Fprintln(stderr, "--reach-responder needs --reach-endpoints")
		return 2
	}
	if *proxyF == "" {
		*proxyF = os.Getenv(brand.ProxyEnv)
	}
	if *proxyF != "" {
		u, err := check.ParseExitProxy(*proxyF)
		if err != nil {
			fmt.Fprintln(stderr, "--proxy:", err)
			return 2
		}
		if *reachOn || *reachEP {
			fmt.Fprintln(stderr, "--proxy cannot be used with --reach or --reach-endpoints: they measure this machine, not the exit")
			return 2
		}
		check.SetExitProxy(u)
		defer check.SetExitProxy(nil)
	}
	respTCP, respUDP, err := parseResponderSpec(*reachResp)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if err := agent.Validate(*every); err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if *label == "" {
		*label = os.Getenv(brand.LabelEnv)
	}
	if *label != "" && !labelRe.MatchString(*label) {
		fmt.Fprintf(stderr, "--label: use 1-40 of A-Z, a-z, 0-9, '.', '_' and '-' (got %q)\n", term.Safe(*label))
		return 2
	}
	services := "all services"
	if *only != "" {
		for _, id := range strings.Split(*only, ",") {
			if !serviceIDRe.MatchString(strings.TrimSpace(id)) {
				fmt.Fprintf(stderr, "--only: %q is not a service id (see `%s list`)\n", term.Safe(id), brand.Name)
				return 2
			}
		}
		services = "services " + *only
	}
	if *packs != "" {
		for _, k := range strings.Split(*packs, ",") {
			if !serviceIDRe.MatchString(strings.TrimSpace(k)) {
				fmt.Fprintf(stderr, "--pack: %q is not a pack name (see `%s list`)\n", term.Safe(k), brand.Name)
				return 2
			}
		}
		services += " + pack " + *packs
	}
	dir := stateDir()
	credPath := *credFile
	if credPath == "" && dir != "" {
		credPath = filepath.Join(dir, credentialFile)
	}
	tok, source, err := "", "", error(nil)
	if haveTokenSource(*token, *tokenFile) {
		if tok, source, err = readToken(*token, *tokenFile); err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
	} else if t, ok := readCredential(credPath); ok && credPath != "" {
		tok, source = t, "stored credential"
	}
	switch {
	case tok == "" && *enrollKey == "":
		fmt.Fprintln(stderr, "no token: use --enroll KEY (from the cabinet's Add servers), --token-file, or $"+TokenEnv)
		return 2
	case tok == "" && credPath == "":
		fmt.Fprintln(stderr, "--enroll needs a place for the credential: set --credential-file or $"+brand.StateDirEnv)
		return 2
	}
	rulesPath := rulesFile(*rules)
	var custom []engine.Def
	if rulesPath != "" {
		if custom, err = engine.Load(rulesPath); err != nil {
			fmt.Fprintln(stderr, term.SafeLines(err.Error()))
			return 2
		}
	}
	if *dryRun {
		if tok == "" {
			source = "enrolment with the key (on first start)"
		}
		fmt.Fprintf(stdout, "agent configuration ok: every %s, %s, %d custom checks, token from %s, remote config %s\n", *every, services, len(custom), source, *remoteMode)
		return 0
	}
	fam := check.Auto
	if *v4 {
		fam = check.IPv4
	}
	if *v6 {
		fam = check.IPv6
	}

	base, err := apiBase()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if msg := proxyConflict(fam); msg != "" {
		fmt.Fprintln(stderr, msg)
		return 2
	}
	log := newLogger(stdout)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	sleepFn := agentClock.Sleep
	if sleepFn == nil {
		sleepFn = sleepCtx
	}
	if tok == "" {
		if wasRemoved(dir, "") {
			fmt.Fprintf(stderr, "this exit was removed in the cabinet, so it does not enrol again; to add it back, delete %s and start again\n", filepath.Join(dir, removedFile))
			if inContainer() {
				return removed(ctx, "", "", log, sleepFn)
			}
			return exitRemoved
		}
		a := api.New(base, version, fam)
		t, err := enroll(ctx, a, *enrollKey, credPath, !*enrollOnly && !*once, log, sleepFn)
		if err != nil {
			fmt.Fprintln(stderr, err)
			if errors.Is(err, errEnrollFatal) {
				return exitBadToken
			}
			return 1
		}
		tok, source = t, "enrolment"
	} else if *enrollKey != "" {
		log.Info("a credential is already stored; the enrollment key is not used", "token", source)
	}
	if *enrollOnly {
		fmt.Fprintf(stdout, "enrolled: credential in %s\n", credPath)
		if source != "enrolment" {
			fmt.Fprintf(stdout, "(already enrolled: the stored credential from %s is kept)\n", source)
		}
		return 0
	}
	if api.IsAgentCredential(tok) && *label != "" {
		log.Warn("--label renames this exit on every run, over the name set in the cabinet")
	}
	clients := map[check.Family]*api.Client{}
	apiFor := func(f check.Family) *api.Client {
		if c, ok := clients[f]; ok {
			return c
		}
		c := api.New(base, version, f)
		c.Mode, c.Token = api.ModeAgent, tok
		clients[f] = c
		return c
	}
	apiClient := apiFor(fam)
	lookup := lookupAllowed(*noLook)
	audit := plan.OpenAudit(dir)
	plans := planClient(base, apiClient)
	log.Info(brand.Name+" agent", "version", version, "api", apiClient.Base, "token", source, "services", services, "custom", len(custom), "label", *label, "state", dir, "remote", *remoteMode, "proxy", check.ProxyDisplay(check.ExitProxy()))

	col := &collector{api: apiClient, plans: plans, dir: dir, fam: fam, lookup: lookup, only: *only, packs: *packs,
		timeout: *timeout, label: *label, rulesPath: rulesPath, custom: custom, audit: audit.Record, log: log,
		allowPrivate: *allowPriv, apiFor: apiFor, lastFam: fam}
	var ra *remoteAgent
	if *remoteMode == "on" {
		local.everyV, local.onlyV, local.famV, local.timeoutV = *every, *only, fam, *timeout
		ra = &remoteAgent{local: local}
		ra.ctl = &remote.Controller{
			Fetch: fetcher{apiFor: func() *api.Client { return apiFor(ra.settings().fam) }, cred: tok},
			Store: remote.Store{Dir: dir},
			Opts:  remote.Options{Credential: tok, AllowUnsigned: *devUnsigned || api.IsLoopbackBase(base)},
			RunTest: func(ctx context.Context, d engine.Def) check.Result {
				return runTest(ctx, d, ra.settings().fam, log)
			},
			Log: log,
			Now: agentClock.Now,
		}
		ra.ctl.Start()
		if !*once {
			ra.upd = newUpdater(dir, version, !*noUpdate, log, agentClock.Now)
		}
		col.settings = ra.settings
	}

	cfg := agent.Config{
		Every: *every,
		Once:  *once,
		Log:   log,
		Now:   agentClock.Now,
		Sleep: agentClock.Sleep,
		Collect: func(ctx context.Context) (report.Document, error) {
			doc, err := col.collect(ctx)
			if err != nil {
				return doc, err
			}
			// IP literals leave custom details here already, and the run fits the ingest limit
			// (custom results give way, never the built-in ones)
			doc, dropped, err := report.ForIngest(doc, report.IngestMaxBody-1024)
			if err != nil {
				return doc, err
			}
			if dropped > 0 {
				log.Error("custom results over the upload size limit were left out", "dropped", dropped)
			}
			return doc, nil
		},
		Post: func(ctx context.Context, doc report.Document) (api.IngestResponse, error) {
			pctx, cancel := context.WithTimeout(ctx, 20*time.Second)
			defer cancel()
			return apiFor(col.lastFam).Ingest(pctx, tok, doc)
		},
	}
	if ra != nil {
		cfg.Remote = ra
	}
	if *reachOn {
		rc := reachConfig{Every: *reachEvery, Inbound: *reachInbound, Port: *reachPort, Countries: *reachCC, Token: tok, API: apiClient, Log: log, Once: *once, Sleep: agentClock.Sleep}
		if *reachV2 {
			rc.V2, rc.Dir = true, dir
			rc.API, rc.API6 = reachClient(base, tok, check.IPv4), reachClient(base, tok, check.IPv6)
		}
		if *once {
			defer reachLoop(ctx, rc) // after the ordinary run has registered this exit
		} else {
			go reachLoop(ctx, rc)
		}
	}
	if *reachEP {
		rc := reachEndpointsConfig{Token: tok, API: apiClient, Log: log, Once: *once, Sleep: agentClock.Sleep}
		if respTCP > 0 || respUDP > 0 {
			resp, err := reach.NewResponder()
			if err != nil {
				log.Error("reach responder not made", "err", err.Error())
			} else {
				resp.Log = log
				if err := resp.Start(ctx, respTCP, respUDP); err != nil {
					log.Error("reach responder not started; the cut and udp checks are skipped", "err", err.Error())
				} else {
					rc.Responder = resp
					log.Info("reach responder listening", "tcp", respTCP, "udp", respUDP)
				}
			}
		}
		if *once {
			defer reachEndpointsLoop(ctx, rc)
		} else {
			go reachEndpointsLoop(ctx, rc)
		}
	}
	err = agent.Run(ctx, cfg)
	switch {
	case errors.Is(err, agent.ErrBadToken):
		return exitBadToken
	case errors.Is(err, agent.ErrRemoved):
		return removed(ctx, dir, tok, log, sleepFn)
	case errors.Is(err, agent.ErrUpdate):
		return exitUpdate
	case err != nil && *once:
		log.Error("run failed", "err", err.Error())
		return 1
	}
	return 0
}
