package main

// Customer endpoints: the agent measures the endpoints the service assigns to this exit,
// through Globalping, every 30 minutes, and serves the responder's cut and UDP answers when --reach-responder is given.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"exitdial.com/checker/internal/api"
	"exitdial.com/checker/internal/reach"
)

// reachEndpointsEvery is the time between endpoint runs (plus up to 10% jitter).
const reachEndpointsEvery = 30 * time.Minute

// reachEndpointsConfig is the agent's --reach-endpoints setup.
type reachEndpointsConfig struct {
	Token     string
	API       *api.Client      // whoami, endpoints and upload
	Responder *reach.Responder // nil = no --reach-responder: the cut and udp checks are not run here
	Log       *slog.Logger
	Once      bool
	Sleep     func(ctx context.Context, d time.Duration) error
}

var responderSpecRe = regexp.MustCompile(`^(tcp|udp):([0-9]{1,5})$`)

// parseResponderSpec reads --reach-responder: tcp:PORT, udp:PORT, or both comma separated. Each part is optional;
// a port is 1 to 65535. An empty spec gives 0, 0 (no responder).
func parseResponderSpec(s string) (tcpPort, udpPort int, err error) {
	if s == "" {
		return 0, 0, nil
	}
	bad := errors.New("--reach-responder: use tcp:PORT, udp:PORT, or both separated by a comma; ports 1-65535")
	for _, part := range strings.Split(s, ",") {
		m := responderSpecRe.FindStringSubmatch(strings.TrimSpace(part))
		if m == nil {
			return 0, 0, bad
		}
		n, err := strconv.Atoi(m[2])
		if err != nil || n < 1 || n > 65535 {
			return 0, 0, bad
		}
		switch {
		case m[1] == "tcp" && tcpPort == 0:
			tcpPort = n
		case m[1] == "udp" && udpPort == 0:
			udpPort = n
		default:
			return 0, 0, fmt.Errorf("--reach-responder: %s given twice", m[1])
		}
	}
	return tcpPort, udpPort, nil
}

// reachEndpointsLoop runs the endpoints every reachEndpointsEvery until ctx ends. The first run waits a few minutes
// like reachLoop, or runs at once with --once. Errors are logged; the loop never stops the agent.
func reachEndpointsLoop(ctx context.Context, rc reachEndpointsConfig) {
	if rc.Sleep == nil {
		rc.Sleep = func(ctx context.Context, d time.Duration) error {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-t.C:
				return nil
			}
		}
	}
	if !rc.Once && rc.Sleep(ctx, 3*time.Minute+time.Duration(rand.Float64()*float64(2*time.Minute))) != nil {
		return
	}
	off := false
	for {
		err := reachEndpointsOnce(ctx, rc)
		var apiErr *api.Error
		switch {
		case err == nil:
			off = false
		case errors.As(err, &apiErr) && apiErr.Status == http.StatusNotFound:
			// the service has the feature off: say so once, and keep waiting
			if !off {
				rc.Log.Info("reach endpoints: not available on the service; waiting")
			}
			off = true
		case ctx.Err() != nil:
			return
		default:
			rc.Log.Warn("reach endpoints: run failed", "err", err.Error())
		}
		if rc.Once || rc.Sleep(ctx, reachEndpointsEvery+time.Duration(rand.Float64()*float64(reachEndpointsEvery/10))) != nil {
			return
		}
	}
}

// reachEndpointsOnce is one run: the endpoints the service assigns to this exit, measured and uploaded.
func reachEndpointsOnce(ctx context.Context, rc reachEndpointsConfig) error {
	self, err := ownIPv4(ctx, rc.API)
	if err != nil {
		return err
	}
	gctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	eps, err := rc.API.GetReachEndpoints(gctx, rc.Token)
	cancel()
	if err != nil {
		return err
	}
	list := eps.Endpoints
	if rc.Responder != nil {
		if err := rc.Responder.SetNonce(eps.Nonce); err != nil {
			return err
		}
	} else {
		list = withoutResponderChecks(list, rc.Log)
	}
	if len(list) == 0 {
		rc.Log.Info("reach endpoints: nothing due")
		return nil
	}
	sum, err := reach.RunEndpoints(ctx, reach.EndpointRun{
		Self:       self,
		Budget:     eps.Budget,
		Globalping: globalping(),
		Log:        rc.Log,
		Upload: func(ctx context.Context, u api.ReachEndpointsUpload) (api.ReachEndpointsResponse, error) {
			pctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()
			return rc.API.PostReachEndpoints(pctx, rc.Token, u)
		},
	}, list)
	if err != nil {
		return err
	}
	rc.Log.Info("reach endpoints: run done", "endpoints", len(list), "measured", sum.Measured, "skipped", sum.Skipped,
		"uploaded", sum.Uploaded, "probes", sum.Probes)
	return nil
}

// withoutResponderChecks drops the cut and udp checks when this agent serves no responder: they would measure a port
// nothing answers on. Endpoints left with no checks are dropped too.
func withoutResponderChecks(eps []api.ReachEndpoint, log *slog.Logger) []api.ReachEndpoint {
	var out []api.ReachEndpoint
	for _, ep := range eps {
		var keep []api.ReachEndpointCheck
		for _, c := range ep.Checks {
			if c.Check == "cut" || c.Check == "udp" {
				log.Info("reach endpoints: check skipped, no --reach-responder on this exit", "endpoint", ep.ID, "check", c.Check)
				continue
			}
			keep = append(keep, c)
		}
		if len(keep) > 0 {
			ep.Checks = keep
			out = append(out, ep)
		}
	}
	return out
}
