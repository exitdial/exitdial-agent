// Command exitdial checks which popular services work from this IP.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strings"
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
	"exitdial.com/checker/internal/update"
)

// version is set at build time: -ldflags "-X main.version=1.2.3". A build without it (go build, go run, a session's
// local build) says 0.0.0-dev, so the service counts it apart from real releases (dev, not a user's version).
var version = devVersion

const devVersion = "0.0.0-dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, topHelp)
		return 2
	}
	update.UserAgent = (&api.Client{Version: version}).UserAgent()
	switch args[0] {
	case "check":
		notice := startUpdateNotice(stderr)
		code := runCheck(args[1:], stdout, stderr)
		if code != 2 && !notice() && code != 1 {
			firstRunHint(stderr, args[1:])
		}
		return code
	case "update":
		return runUpdate(args[1:], stdout, stderr)
	case "doctor":
		return runDoctor(args[1:], stdout, stderr)
	case "agent":
		return runAgent(args[1:], stdout, stderr)
	case "rules":
		return runRules(args[1:], stdout, stderr)
	case "reach":
		return runReach(args[1:], stdout, stderr)
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "%s %s\n", brand.Name, version)
		noticeFromCache(stderr)
		return 0
	case "list":
		return runList(args[1:], stdout, stderr)
	case "plan":
		return runPlan(args[1:], stdout, stderr)
	case "exporter":
		return runExporter(args[1:], stdout, stderr)
	case "agent-hook": // the installer unit's root stop step (not for interactive use)
		return runAgentHook(args[1:], stdout, stderr)
	case "help", "--help", "-h":
		return runHelp(args[1:], stdout, stderr)
	}
	unknownCommand(stderr, args[0])
	return 2
}

func runCheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	var (
		asJSON  = fs.Bool("json", false, "print the result as JSON (schema 2)")
		share   = fs.Bool("share", false, "upload the result and print a public link")
		only    = fs.String("only", "", "comma separated service ids (see "+brand.Name+" list)")
		timeout = fs.Duration("timeout", 10*time.Second, "timeout per check")
		v4      = fs.Bool("4", false, "force IPv4")
		v6      = fs.Bool("6", false, "force IPv6")
		noColor = fs.Bool("no-color", false, "disable colours")
		showIP  = fs.Bool("show-ip", false, "show the full IP instead of the masked one (table and --json)")
		noLook  = fs.Bool("no-lookup", false, "if whoami fails, do not ask RIPEstat for ASN and organisation")
		noStats = fs.Bool("no-stats", false, "leave this run out of "+brand.Name+".com's daily statistics (also "+brand.NoStatsEnv+"=1 or DO_NOT_TRACK=1)")
		rules   = fs.String("rules", "", "also run the custom checks in this file, JSON or YAML (never shared; see /docs/custom-checks)")
		packs   = fs.String("pack", "", "also run these opt-in packs of built-in checks, comma separated, e.g. ai-api (see "+brand.Name+" list)")
		proxyF  = fs.String("proxy", "", "check an exit from here through its proxy: socks5://, socks5h://, http:// or https:// (user:pass@host:port)")
		expectF = fs.String("expect", "", "judge the run against a profile: a built-in name[@version] (see "+brand.Name+" list --profiles) or a JSON/YAML file; exit 0 pass, 3 fail, 4 inconclusive")
	)
	if code, ok := parseFlags(fs, args, checkHelp, stdout, stderr); !ok {
		return code
	}
	if fs.NArg() > 0 {
		fail(stderr, fmt.Sprintf("check: unexpected argument %q", fs.Arg(0)), brand.Name+" check takes only flags; "+brand.Name+" check --help lists them")
		return 2
	}
	if *v4 && *v6 {
		fail(stderr, "-4 and -6 cannot be used together", "pick one, or neither to use what the system prefers")
		return 2
	}
	if *noStats {
		os.Setenv(brand.NoStatsEnv, "1")
	}
	if *proxyF == "" {
		*proxyF = os.Getenv(brand.ProxyEnv)
	}
	if *proxyF != "" {
		u, err := check.ParseExitProxy(*proxyF)
		if err != nil {
			fail(stderr, "--proxy: "+err.Error(), "")
			return 2
		}
		check.SetExitProxy(u)
		defer check.SetExitProxy(nil)
	}
	fam := check.Auto
	if *v4 {
		fam = check.IPv4
	}
	if *v6 {
		fam = check.IPv6
	}
	var fileProfile *expect.Profile
	if *expectF != "" && expect.IsFile(*expectF) {
		var err error
		if fileProfile, err = expect.Load(*expectF); err != nil {
			fail(stderr, "--expect: "+term.SafeLines(err.Error()), "")
			return 2
		}
	}
	var custom []engine.Def
	if *rules != "" {
		var err error
		if custom, err = engine.Load(*rules); err != nil {
			fail(stderr, "--rules: "+term.SafeLines(err.Error()), brand.Name+" rules check "+*rules+" explains each check")
			return 2
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	start := time.Now()
	base, err := apiBase()
	if err != nil {
		fail(stderr, err.Error(), "use https://, or http:// for a server on this machine")
		return 2
	}
	if msg := proxyConflict(fam); msg != "" {
		what, fix, _ := strings.Cut(msg, "; ")
		fail(stderr, what, fix)
		return 2
	}
	apiClient := api.New(base, version, fam)
	dir := stateDir()
	loadInstallKey(apiClient, dir)
	pc := planClient(base, apiClient)
	p, err := loadPlan(ctx, pc, dir, ids(*only)...)
	if err != nil {
		fail(stderr, term.Safe(err.Error()), "check that this machine can reach "+base+", then try again")
		return 1
	}
	if apiClient.InstallKey == "" {
		apiClient.InstallKey = pc.InstallKey // whoami's key, fetched for the plan: classify sends the same one
	}
	if n := builtin.SampleNote(p); n != "" && *only == "" {
		fmt.Fprintln(stderr, term.Safe(n))
	}
	prof := fileProfile
	if *expectF != "" && prof == nil {
		if prof, err = expect.Find(p.Profiles, *expectF); err != nil {
			fail(stderr, "--expect: "+term.Safe(err.Error()), brand.Name+" list --profiles shows the built-in profiles")
			return 2
		}
	}
	if prof != nil {
		prof.ResolveAliases(p.Canonical)
	}
	sel := *only
	if prof != nil && sel == "" {
		// a profile runs just the services it names (all of them if it names only custom checks)
		sel = strings.Join(prof.Services(), ",")
	}
	if bad := builtin.CheckPacks(p, *packs); len(bad) > 0 {
		fail(stderr, "unknown pack: "+term.Safe(strings.Join(bad, ", ")), "the packs are: "+strings.Join(builtin.Packs(p), ", "))
		return 2
	}
	p, missing := builtin.Select(p, sel, *packs)
	if len(missing) > 0 {
		if *only == "" {
			// a file profile may name services this plan does not have: they are reported as not checked
			fmt.Fprintf(stderr, "note: not in the current check plan: %s\n", term.Safe(strings.Join(missing, ", ")))
		} else {
			fail(stderr, "unknown service id: "+term.Safe(strings.Join(missing, ", ")), brand.Name+" list shows the ids")
			return 2
		}
	}

	// Connectivity for a forced family: without it every check is "unknown".
	noConn := ""
	if fam != check.Auto && !hasFamily(ctx, fam) {
		noConn = map[check.Family]string{check.IPv4: "No IPv4 connectivity on this host", check.IPv6: "No IPv6 connectivity on this host"}[fam]
	}

	var ip report.IP
	if noConn == "" {
		ip = identify(ctx, apiClient, fam, lookupAllowed(*noLook), stderr)
	} else {
		fmt.Fprintln(stderr, "note: "+noConn)
	}

	saveInstallKey(apiClient, dir)
	exit := 0
	var results []check.Result
	if noConn != "" {
		results = builtin.Unknown(p, noConn)
	} else {
		progress := term.IsTTY(os.Stderr) && !*asJSON
		done := 0
		obs := plan.Run(ctx, p, plan.Options{
			Concurrency: 8,
			Timeout:     *timeout,
			NewClient: func() *check.Client {
				return newCheckClient(fam, ip.Country)
			},
			OnDone: func(plan.ServiceObs) {
				done++
				if progress {
					fmt.Fprintf(stderr, "\rchecking %d/%d ", done, len(p.Services))
				}
			},
		})
		if progress {
			fmt.Fprint(stderr, "\r\x1b[K")
		}
		if results, err = builtin.Classify(ctx, apiClient, ip, obs); err != nil {
			fmt.Fprintf(stderr, "note: results could not be classified (%s)\n", term.Safe(firstLine(err.Error())))
			results = builtin.Unknown(p, "Not classified: the "+brand.Name+" service is unreachable")
			exit = 1
		}
	}
	var customResults []report.CustomResult
	if len(custom) > 0 {
		if noConn != "" {
			for _, d := range custom {
				customResults = append(customResults, report.CustomResult{Result: check.Result{ID: d.ID, Status: check.Unknown, Detail: noConn, Confidence: check.Signal}, Title: d.Title})
			}
		} else {
			customResults = engine.Run(ctx, custom, engine.Options{Family: fam, IPCountry: ip.Country})
		}
	}
	doc := report.New(version, start, time.Since(start), ip, results)
	doc.Custom = customResults

	if *asJSON {
		writeJSON(stdout, doc, *showIP)
	} else {
		render.Table(stdout, doc, render.Options{Color: term.UseColor(os.Stdout, *noColor), ShowIP: *showIP, ASCII: !term.UTF8(), Catalog: builtin.Catalog(p)})
	}

	if prof != nil {
		o := expect.Evaluate(prof, doc.Results, doc.Custom)
		out := stdout
		if *asJSON {
			out = stderr // keep stdout valid JSON
		}
		writeExpect(out, o, !*asJSON && term.UseColor(os.Stdout, *noColor))
		exit = o.Code
	}

	if *share {
		if doc.IP.Address == "" {
			fail(stderr, "cannot share: this machine's address is unknown (our lookup and the fallback both failed)", "check the connection and run it again")
			return 1
		}
		sctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		// custom checks are private to their owner: a share never carries them
		if len(doc.Custom) > 0 {
			fmt.Fprintln(stderr, "note: custom checks are not shared")
		}
		resp, err := apiClient.Share(sctx, doc.WithoutCustom())
		if err == nil {
			err = apiClient.CheckLinks(resp)
		}
		if err != nil {
			fail(stderr, "share failed: "+term.Safe(err.Error()), "the result above is still valid; try --share again later")
			return 1
		}
		out := stdout
		if *asJSON {
			out = stderr // keep stdout valid JSON
		}
		fmt.Fprintf(out, "\nShared:  %s\nDelete:  %s\n", resp.URL, resp.DeleteURL)
	}
	return exit
}

// writeJSON prints the document with the address masked (as in the table) unless showIP is set. doc is not
// modified: --share still uploads the full address, which the API needs to check the result's origin.
func writeJSON(w io.Writer, doc report.Document, showIP bool) {
	if !showIP {
		doc = doc.Masked()
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(doc)
}

// apiBase is EXITDIAL_API or the default, accepted only as https (plain http only for loopback).
func apiBase() (string, error) {
	base := os.Getenv(brand.APIEnv)
	if base == "" {
		base = brand.DefaultAPI
	}
	return base, api.CheckBase(base)
}

// proxyConflict: through an HTTP(S) proxy the proxy resolves and connects to the service, so -4/-6 would
// only apply to the hop to the proxy, and the results would describe whatever family the proxy picked.
func proxyConflict(fam check.Family) string {
	if fam == check.Auto {
		return ""
	}
	if check.ExitProxy() != nil {
		return "-4/-6 cannot be applied through --proxy (the proxy picks the address family); drop -4/-6"
	}
	if strings.TrimSpace(os.Getenv("NO_PROXY")+os.Getenv("no_proxy")) == "*" {
		return ""
	}
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"} {
		if os.Getenv(k) != "" {
			return "-4/-6 cannot be applied through " + k + " (the proxy picks the address family); unset the proxy or drop -4/-6"
		}
	}
	return ""
}

func hasFamily(ctx context.Context, fam check.Family) bool {
	target := map[check.Family][2]string{
		check.IPv4: {"tcp4", "1.1.1.1:443"},
		check.IPv6: {"tcp6", "[2606:4700:4700::1111]:443"},
	}[fam]
	d := net.Dialer{Timeout: 5 * time.Second}
	conn, err := d.DialContext(ctx, target[0], target[1])
	if err != nil {
		return false
	}
	conn.Close()
	return true
}
