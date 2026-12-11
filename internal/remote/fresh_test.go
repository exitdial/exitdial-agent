package remote

// Freshness and exit binding of the remote config.

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// server is the server's clock in these tests; the agent's clock is skewed against it.
const server = 1_765_000_000

const monitorCred = "ed_" + "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"

// fbody is a body for credential at version, issued at issued (0: no issued_at), for exit (JSON or null), with
// test requests (JSON array).
func fbody(credential string, version, issued int64, exit, tests string) []byte {
	ia := ""
	if issued != 0 {
		ia = fmt.Sprintf(`"issued_at":%d,`, issued)
	}
	return []byte(fmt.Sprintf(`{"schema":1,"version":%d,%s"for":"%s","poll_sec":60,"remove":false,"paused":false,"exit":%s,"interval_sec":900,"services":["netflix"],"family":"4","timeout_sec":12,"update":{"auto":false,"latest":null},"custom":%s,"test_requests":%s}`,
		version, ia, Fingerprint(credential), exit, customOK, tests))
}

func at(b []byte, date int64) Response {
	r := signed(b)
	r.Date = date
	return r
}

// poll moves both clocks by d and polls with answer r (status 200, or 304 when r.Body is nil).
func poll(c *Controller, f *fakeFetch, now *time.Time, d time.Duration, r Response) {
	*now = now.Add(d)
	f.status, f.resp, f.err = 200, r, nil
	if r.Body == nil {
		f.status = 304
	}
	c.Poll(context.Background(), true)
}

func TestFreshnessUsesServerDate(t *testing.T) {
	const window = 900 + FreshSkewSec // poll_sec 60: max(180, 900) + 600
	if FreshWindow(60) != window || FreshWindow(300) != 1500 || FreshWindow(600) != 2400 {
		t.Fatal("window")
	}
	for _, skew := range []time.Duration{-2 * time.Hour, 0, 2 * time.Hour} {
		t.Run(skew.String(), func(t *testing.T) {
			now := time.Unix(server, 0).Add(skew) // this machine's clock
			f := &fakeFetch{}
			c, _ := newCtl(t, f, &now)
			S := int64(server)
			step := func(version, issued, date int64, want int64) {
				t.Helper()
				poll(c, f, &now, time.Minute, at(fbody(cred, version, issued, `{"id":7,"label":"a"}`, `[]`), date))
				if c.Applied() == nil || c.Applied().Version != want {
					t.Fatalf("v%d issued %+d date %+d: applied %+v", version, issued-date, date-S, c.Applied())
				}
			}
			step(1, S-window+10, S, 1)              // nearly at the edge of the window: fresh
			step(2, S-window-10, S+60, 1)           // older than the window by the server's Date: refused
			step(3, S+120+FreshSkewSec+1, S+120, 1) // issued further ahead of Date than the tolerance: refused
			step(4, S+180+FreshSkewSec-5, S+180, 4) // ahead, within the tolerance
			step(5, S+180, S+240, 4)                // fresh, but issued before the applied one: a replay
			step(6, S+900, S+900, 6)
		})
	}
	// without a Date the agent has only its own clock: two hours off, a fresh body looks stale
	now := time.Unix(server, 0).Add(2 * time.Hour)
	f := &fakeFetch{}
	c, _ := newCtl(t, f, &now)
	poll(c, f, &now, 0, at(fbody(cred, 1, server, `null`, `[]`), 0))
	if c.Applied() != nil {
		t.Fatal("no Date: judged by the local clock")
	}
}

// Bodies without issued_at are accepted until one with it has been applied; after that never.
func TestIssuedAtNoDowngrade(t *testing.T) {
	now := time.Unix(server, 0)
	f := &fakeFetch{}
	c, _ := newCtl(t, f, &now)
	poll(c, f, &now, 0, at(fbody(cred, 1, 0, `null`, `[]`), server))
	poll(c, f, &now, time.Minute, at(fbody(cred, 2, 0, `null`, `[]`), server+60))
	if c.Applied() == nil || c.Applied().Version != 2 || c.Stale() {
		t.Fatalf("old server's bodies: %+v", c.Applied())
	}
	poll(c, f, &now, time.Minute, at(fbody(cred, 3, server+120, `null`, `[]`), server+120))
	poll(c, f, &now, time.Minute, at(fbody(cred, 4, 0, `null`, `[]`), server+180))
	if c.Applied().Version != 3 {
		t.Fatalf("downgrade accepted: v%d", c.Applied().Version)
	}
	// a restart keeps the rule: the stored body has issued_at
	c2, _ := newCtl(t, f, &now)
	c2.Store = c.Store
	c2.Start()
	poll(c2, f, &now, time.Minute, at(fbody(cred, 5, 0, `null`, `[]`), server+240))
	if c2.Applied() == nil || c2.Applied().Version != 3 {
		t.Fatalf("after restart: %+v", c2.Applied())
	}
}

// 304s don't refresh issued_at: after 24 h by the server's clock, remote checks and tests stop; the rest stays.
func TestStaleBodyStopsRemoteChecks(t *testing.T) {
	for _, skew := range []time.Duration{-2 * time.Hour, 2 * time.Hour} {
		t.Run(skew.String(), func(t *testing.T) {
			now := time.Unix(server, 0).Add(skew)
			tests := fmt.Sprintf(`[{"id":"Zk3aaaaaaa","expires_at":%d,"check":{"id":"t","title":"T","request":{"url":"https://a.example.com/"},"match":[],"default":"auto"}}]`, server+48*3600)
			f := &fakeFetch{}
			c, runs := newCtl(t, f, &now)
			var buf bytes.Buffer
			c.Log = slog.New(slog.NewTextHandler(&buf, nil))
			poll(c, f, &now, 0, at(fbody(cred, 1, server, `null`, tests), server))
			if len(c.RemoteChecks()) != 1 || *runs != 1 {
				t.Fatalf("fresh: %d checks, %d runs", len(c.RemoteChecks()), *runs)
			}
			// 23 h of 304s: still fine
			poll(c, f, &now, 23*time.Hour, Response{Date: server + 23*3600})
			if c.Stale() || len(c.RemoteChecks()) != 1 {
				t.Fatal("stale too early")
			}
			// 25 h: stale by the server's Date, whatever this machine's clock says
			c.done = nil // the test request may run again, if it were allowed to
			poll(c, f, &now, 2*time.Hour, Response{Date: server + 25*3600})
			if !c.Stale() || c.RemoteChecks() != nil || c.TestsOpen() || *runs != 1 {
				t.Fatalf("stale: %v %d %v runs %d", c.Stale(), len(c.RemoteChecks()), c.TestsOpen(), *runs)
			}
			if c.Applied() == nil || c.Applied().IntervalSec == nil || *c.Applied().IntervalSec != 900 {
				t.Fatal("the rest of the config must stay")
			}
			if strings.Count(buf.String(), "over 24 h old") != 1 {
				t.Fatalf("log: %s", buf.String())
			}
			// a fresh body resumes them
			poll(c, f, &now, time.Minute, at(fbody(cred, 2, server+25*3600, `null`, tests), server+25*3600+60))
			if c.Stale() || len(c.RemoteChecks()) != 1 {
				t.Fatal("not resumed")
			}
		})
	}
}

func TestClockWarningOncePerDay(t *testing.T) {
	now := time.Unix(server, 0).Add(2 * time.Hour)
	f := &fakeFetch{}
	c, _ := newCtl(t, f, &now)
	var buf bytes.Buffer
	c.Log = slog.New(slog.NewTextHandler(&buf, nil))
	date := int64(server)
	for i := 0; i < 3; i++ {
		date += 60
		poll(c, f, &now, time.Minute, Response{Date: date})
	}
	if n := strings.Count(buf.String(), "clock differs"); n != 1 || !strings.Contains(buf.String(), "server_minus_local=-2h0m0s") {
		t.Fatalf("%d warnings: %s", n, buf.String())
	}
	date += 25 * 3600
	poll(c, f, &now, 25*time.Hour, Response{Date: date})
	if n := strings.Count(buf.String(), "clock differs"); n != 2 {
		t.Fatalf("%d warnings after a day", n)
	}
	// within 5 minutes: no warning
	now2 := time.Unix(server, 0).Add(4 * time.Minute)
	c2, _ := newCtl(t, f, &now2)
	var buf2 bytes.Buffer
	c2.Log = slog.New(slog.NewTextHandler(&buf2, nil))
	poll(c2, f, &now2, 0, Response{Date: server})
	if strings.Contains(buf2.String(), "clock differs") {
		t.Fatal("warned within 5 minutes")
	}
}

// An enrolled agent (eda_) binds to its first exit; a monitor token (ed_) does not.
func TestExitBinding(t *testing.T) {
	now := time.Unix(server, 0)
	f := &fakeFetch{}
	c, _ := newCtl(t, f, &now)
	poll(c, f, &now, 0, at(fbody(cred, 1, server, `null`, `[]`), server)) // before the first run: no exit yet
	poll(c, f, &now, time.Minute, at(fbody(cred, 2, server+60, `{"id":7,"label":"a"}`, `[]`), server+60))
	poll(c, f, &now, time.Minute, at(fbody(cred, 3, server+120, `{"id":8,"label":"b"}`, `[]`), server+120))
	if c.Applied().Version != 2 || c.Store.LoadBinding(Fingerprint(cred)) != 7 {
		t.Fatalf("bound: v%d %d", c.Applied().Version, c.Store.LoadBinding(Fingerprint(cred)))
	}
	poll(c, f, &now, time.Minute, at(fbody(cred, 4, server+180, `{"id":7,"label":"a2"}`, `[]`), server+180))
	if c.Applied().Version != 4 {
		t.Fatal("own exit refused")
	}
	// after a restart the binding holds
	c2, _ := newCtl(t, f, &now)
	c2.Store = c.Store
	c2.Start()
	poll(c2, f, &now, time.Minute, at(fbody(cred, 5, server+240, `{"id":8,"label":"b"}`, `[]`), server+240))
	if c2.Applied() == nil || c2.Applied().Version != 4 {
		t.Fatalf("binding lost at restart: %+v", c2.Applied())
	}
	// enrolling again (a new credential) starts a new binding
	other := "eda_" + strings.Repeat("C", 43)
	c3, _ := newCtl(t, f, &now)
	c3.Store, c3.Opts.Credential = c.Store, other
	poll(c3, f, &now, time.Minute, at(fbody(other, 1, server+300, `{"id":8,"label":"b"}`, `[]`), server+300))
	if c3.Applied() == nil || c3.Store.LoadBinding(Fingerprint(other)) != 8 {
		t.Fatal("new credential not bound to its own exit")
	}
	// a monitor token follows the exit the server picks
	c4, _ := newCtl(t, f, &now)
	c4.Opts.Credential = monitorCred
	poll(c4, f, &now, time.Minute, at(fbody(monitorCred, 1, server+360, `{"id":7,"label":"a"}`, `[]`), server+360))
	poll(c4, f, &now, time.Minute, at(fbody(monitorCred, 2, server+420, `{"id":8,"label":"b"}`, `[]`), server+420))
	if c4.Applied() == nil || c4.Applied().Version != 2 || c4.Store.LoadBinding(Fingerprint(monitorCred)) != 0 {
		t.Fatalf("monitor token: %+v", c4.Applied())
	}
}
