package check

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// RunOptions configures Run.
type RunOptions struct {
	// Concurrency limits parallel checks (default 8).
	Concurrency int
	// Timeout is the per-check deadline (default 10s).
	Timeout time.Duration
	// NewClient makes a fresh client (fresh cookie jar) per check.
	NewClient func() *Client
	// OnResult is called (serialised) when a check finishes; optional.
	OnResult func(Result)
}

// MaxDetail is the longest allowed detail text.
const MaxDetail = 80

// Run executes the checks and returns results in the order of checks.
func Run(ctx context.Context, checks []Check, o RunOptions) []Result {
	if o.Concurrency <= 0 {
		o.Concurrency = 8
	}
	if o.Timeout <= 0 {
		o.Timeout = 10 * time.Second
	}
	if o.NewClient == nil {
		o.NewClient = func() *Client { return NewClient(ClientOptions{}) }
	}
	results := make([]Result, len(checks))
	sem := make(chan struct{}, o.Concurrency)
	var wg sync.WaitGroup
	var mu sync.Mutex
	for i, ck := range checks {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, ck Check) {
			defer wg.Done()
			defer func() { <-sem }()
			res := RunOne(ctx, ck, o.NewClient(), o.Timeout)
			results[i] = res
			if o.OnResult != nil {
				mu.Lock()
				o.OnResult(res)
				mu.Unlock()
			}
		}(i, ck)
	}
	wg.Wait()
	return results
}

// RunOne runs a single check with a deadline, recovering from panics and
// normalising the result (id, latency, detail length).
func RunOne(ctx context.Context, ck Check, c *Client, timeout time.Duration) (res Result) {
	svc := ck.Service()
	start := time.Now()
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	func() {
		defer func() {
			if p := recover(); p != nil {
				res = FailedRes(fmt.Sprintf("Internal error: %v", p))
			}
		}()
		res = ck.Run(cctx, c)
	}()
	if res.Status == "" {
		res.Status = Failed
	}
	res.ID = svc.ID
	switch {
	case res.Status == Failed || res.Status == Unknown:
		res.Confidence = Signal
	case res.Confidence == "":
		res.Confidence = Confirmed
	}
	if res.LatencyMs == 0 {
		res.LatencyMs = time.Since(start).Milliseconds()
	}
	res.Detail = clip(res.Detail, MaxDetail)
	return res
}
