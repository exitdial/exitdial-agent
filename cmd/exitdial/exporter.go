package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"exitdial.com/checker/internal/api"
	"exitdial.com/checker/internal/brand"
	"exitdial.com/checker/internal/check"
	"exitdial.com/checker/internal/engine"
	"exitdial.com/checker/internal/exporter"
	"exitdial.com/checker/internal/term"
)

// DefaultListen is where the exporter listens unless told otherwise: loopback only.
const DefaultListen = "127.0.0.1:9877"

// Seams for tests: the exporter's lifetime and the address it bound.
var (
	exporterContext = func() (context.Context, context.CancelFunc) {
		return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	}
	exporterListening = func(addr string) {}
)

func runExporter(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("exporter", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		listen  = fs.String("listen", DefaultListen, "address for /metrics; loopback by default (put a reverse proxy with authentication in front if it must be reached from elsewhere)")
		every   = fs.Duration("every", 15*time.Minute, "time between runs (5m..24h)")
		only    = fs.String("only", "", "comma separated service ids (default: all)")
		packs   = fs.String("pack", "", "also run these opt-in `packs` of built-in checks, comma separated, e.g. ai-api")
		timeout = fs.Duration("timeout", 10*time.Second, "timeout per check")
		v4      = fs.Bool("4", false, "force IPv4")
		v6      = fs.Bool("6", false, "force IPv6")
		noLook  = fs.Bool("no-lookup", false, "if whoami fails, do not ask RIPEstat for ASN and organisation")
		label   = fs.String("label", "", "the exit label on every metric (default $"+brand.LabelEnv+", else \"default\")")
		rules   = fs.String("rules", "", "also run the custom checks in this file (JSON or YAML), re-read every run")
	)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	if *v4 && *v6 {
		fmt.Fprintln(stderr, "-4 and -6 are mutually exclusive")
		return 2
	}
	if *every < 5*time.Minute || *every > 24*time.Hour {
		fmt.Fprintln(stderr, "--every must be between 5m and 24h")
		return 2
	}
	if *label == "" {
		*label = os.Getenv(brand.LabelEnv)
	}
	if *label == "" {
		*label = "default"
	}
	if !labelRe.MatchString(*label) {
		fmt.Fprintf(stderr, "--label: use 1-40 of A-Z, a-z, 0-9, '.', '_' and '-' (got %q)\n", term.Safe(*label))
		return 2
	}
	for _, id := range strings.Split(*only+","+*packs, ",") {
		if id = strings.TrimSpace(id); id != "" && !serviceIDRe.MatchString(id) {
			fmt.Fprintf(stderr, "--only: %q is not a service id (see `%s list`)\n", term.Safe(id), brand.Name)
			return 2
		}
	}
	host, _, err := net.SplitHostPort(*listen)
	if err != nil {
		fmt.Fprintf(stderr, "--listen: %v\n", err)
		return 2
	}
	var custom []engine.Def
	if *rules != "" {
		if custom, err = engine.Load(*rules); err != nil {
			fmt.Fprintln(stderr, term.SafeLines(err.Error()))
			return 2
		}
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
	if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		log.Warn("listening beyond loopback: anyone who reaches this port sees which services work from this exit; put authentication in front", "listen", *listen)
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		fmt.Fprintf(stderr, "cannot listen on %s: %v\n", *listen, err)
		return 1
	}
	apiClient := api.New(base, version, fam)
	apiClient.Mode = api.ModeExporter
	dir := stateDir()
	loadInstallKey(apiClient, dir)
	col := &collector{api: apiClient, plans: planClient(base, apiClient), dir: dir, fam: fam, lookup: lookupAllowed(*noLook),
		only: *only, packs: *packs, timeout: *timeout, label: *label, rulesPath: *rules, custom: custom, audit: func(string, string) {}, log: log}
	st := &exporter.State{Exit: *label, Version: version}

	ctx, stop := exporterContext()
	defer stop()
	srv := &http.Server{Handler: st.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	log.Info(brand.Name+" exporter", "version", version, "listen", ln.Addr().String(), "every", every.String(), "exit", *label, "api", apiClient.Base)
	exporterListening(ln.Addr().String())

	for {
		start := time.Now()
		doc, err := col.collect(ctx)
		if ctx.Err() != nil {
			break
		}
		st.Update(doc, err, time.Since(start), time.Now())
		if err != nil {
			log.Error("run failed; serving the last good results", "err", err.Error())
		} else {
			log.Info("run done", "took", time.Since(start).Round(time.Millisecond).String(), "services", len(doc.Results), "custom", len(doc.Custom))
		}
		select {
		case <-ctx.Done():
		case <-time.After(*every):
			continue
		}
		break
	}
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(sctx)
	log.Info("exporter stopped")
	return 0
}
