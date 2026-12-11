package check

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestClientRedirectCookiesAndCaps(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/a":
			http.SetCookie(w, &http.Cookie{Name: "c", Value: "1", Path: "/"})
			http.Redirect(w, r, "/b", 302)
		case "/b":
			if ck, _ := r.Cookie("c"); ck == nil {
				http.Error(w, "no cookie", 400)
				return
			}
			if !strings.Contains(r.Header.Get("User-Agent"), "Chrome") || r.Header.Get("Accept-Language") == "" {
				http.Error(w, "no browser headers", 400)
				return
			}
			w.Write([]byte(strings.Repeat("a", 5000) + "MARK" + strings.Repeat("b", 5000)))
		}
	})
	c := NewTestClient(h, "")
	r, err := c.Get(context.Background(), "https://x.test/a")
	if err != nil || r.Status != 200 || len(r.Hops) != 1 || r.URL.Path != "/b" {
		t.Fatalf("follow: %+v %v", r, err)
	}
	if c.Cookie("https://x.test/", "c") != "1" {
		t.Error("jar did not keep cookie")
	}
	if NewTestClient(h, "").Cookie("https://x.test/", "c") != "" {
		t.Error("jar shared between clients")
	}
	r, _ = c.Do(context.Background(), Req{URL: "https://x.test/a", NoRedirect: true})
	if r.Status != 302 || r.Header.Get("Location") != "/b" {
		t.Errorf("NoRedirect: %d", r.Status)
	}
	r, _ = c.Do(context.Background(), Req{URL: "https://x.test/b", MaxBody: 100})
	if len(r.Body) < 100 || len(r.Body) > 40000 || !r.Truncated {
		t.Errorf("cap: %d truncated=%v", len(r.Body), r.Truncated)
	}
	r, _ = c.Do(context.Background(), Req{URL: "https://x.test/b", StopAfter: "MARK", StopPad: 2})
	if !r.Contains("MARKbb") || !r.Truncated {
		t.Errorf("StopAfter: truncated=%v", r.Truncated)
	}
}

func TestRedirectLoop(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/", 302) })
	if _, err := NewTestClient(h, "").Get(context.Background(), "https://x.test/"); err == nil {
		t.Fatal("expected redirect loop error")
	}
}

func TestNetErr(t *testing.T) {
	if r := NetErr(context.DeadlineExceeded); r.Status != Failed || r.Detail != "Timed out" {
		t.Errorf("%+v", r)
	}
	if r := NetErr(errString("dial tcp6: lookup x: no suitable address found")); r.Status != Unknown {
		t.Errorf("%+v", r)
	}
}

type errString string

func (e errString) Error() string { return string(e) }

func TestRunnerConcurrencyTimeoutPanic(t *testing.T) {
	var cur, peak int32
	mk := func(id string, fn func(ctx context.Context, c *Client) Result) Check {
		return Func(Service{ID: id, Title: id, Category: Other, Homepage: "https://x"}, fn)
	}
	var checks []Check
	for i := 0; i < 20; i++ {
		checks = append(checks, mk("c"+string(rune('a'+i)), func(ctx context.Context, c *Client) Result {
			n := atomic.AddInt32(&cur, 1)
			for {
				p := atomic.LoadInt32(&peak)
				if n <= p || atomic.CompareAndSwapInt32(&peak, p, n) {
					break
				}
			}
			time.Sleep(20 * time.Millisecond)
			atomic.AddInt32(&cur, -1)
			return OKRes("", strings.Repeat("long ", 40))
		}))
	}
	checks = append(checks,
		mk("slow", func(ctx context.Context, c *Client) Result { <-ctx.Done(); return NetErr(ctx.Err()) }),
		mk("boom", func(ctx context.Context, c *Client) Result { panic("kaboom") }),
		mk("empty", func(ctx context.Context, c *Client) Result { return Result{} }),
	)
	res := Run(context.Background(), checks, RunOptions{Timeout: 100 * time.Millisecond})
	if peak > 8 {
		t.Errorf("concurrency peaked at %d, limit is 8", peak)
	}
	if len(res) != len(checks) || res[0].ID != "ca" || res[20].ID != "slow" {
		t.Fatalf("order/ids wrong: %+v", res[:2])
	}
	if res[0].Status != OK || len([]rune(res[0].Detail)) > MaxDetail {
		t.Errorf("detail not clipped: %d", len([]rune(res[0].Detail)))
	}
	if res[20].Status != Failed || res[20].Detail != "Timed out" {
		t.Errorf("slow: %+v", res[20])
	}
	if res[21].Status != Failed || !strings.Contains(res[21].Detail, "kaboom") {
		t.Errorf("panic: %+v", res[21])
	}
	if res[22].Status != Failed {
		t.Errorf("empty status: %+v", res[22])
	}
}
