package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// ReachResponse is the reply of POST /api/v1/reach.
type ReachResponse struct {
	Accepted struct {
		Outbound bool `json:"outbound"`
		Inbound  bool `json:"inbound"`
	} `json:"accepted"`
	Changes int      `json:"changes"`
	Notes   []string `json:"notes"`
}

// ReachUpload is one reachability run for this server's own exit.
type ReachUpload struct {
	Schema   int            `json:"schema"`
	IP       ReachIP        `json:"ip"`
	Outbound *ReachOutbound `json:"outbound,omitempty"`
	Inbound  *ReachInbound  `json:"inbound,omitempty"`
}

type ReachIP struct {
	Address string `json:"address"`
}

// ReachOutbound carries per-country verdicts (reach.Country, without per-target detail).
type ReachOutbound struct {
	Countries any `json:"countries"`
}

// ReachInbound names a finished Globalping measurement of this server; the cloud reads it itself.
type ReachInbound struct {
	Provider string `json:"provider"`
	ID       string `json:"id"`
}

// PostReach uploads a reachability run with the agent token. A non-2xx answer is returned as *Error.
func (c *Client) PostReach(ctx context.Context, token string, u ReachUpload) (ReachResponse, error) {
	b, err := json.Marshal(u)
	if err != nil {
		return ReachResponse{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Base+"/api/v1/reach", bytes.NewReader(b))
	if err != nil {
		return ReachResponse{}, err
	}
	ua := *c
	ua.Mode = ModeAgent
	req.Header.Set("User-Agent", ua.UserAgent())
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return ReachResponse{}, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode/100 != 2 {
		e := &Error{Status: resp.StatusCode}
		var j struct {
			Error   string `json:"error"`
			Message string `json:"message"`
		}
		if json.Unmarshal(body, &j) == nil {
			e.Code, e.Message = j.Error, truncate(j.Message, 200)
		} else {
			e.Message = truncate(strings.TrimSpace(string(body)), 160)
		}
		e.RetryAfter = retryAfter(resp.Header.Get("Retry-After"))
		return ReachResponse{}, e
	}
	var r ReachResponse
	if err := json.Unmarshal(body, &r); err != nil {
		return ReachResponse{}, fmt.Errorf("reach answer not understood: %w", err)
	}
	return r, nil
}

// ReachTargets calls GET /api/v1/reach/targets (agent --reach-v2) and returns the signed list as received
// (reach.OpenTargetList verifies it).
func (c *Client) ReachTargets(ctx context.Context) ([]byte, error) {
	var raw json.RawMessage
	if err := c.doAuth(ctx, http.MethodGet, "/api/v1/reach/targets", nil, &raw, true); err != nil {
		return nil, err
	}
	return raw, nil
}

// ReachSwitch says whether one direction may run for the calling exit, and if not, why.
type ReachSwitch struct {
	Enabled  bool   `json:"enabled"`
	Reason   string `json:"reason,omitempty"`
	EverySec int    `json:"everySec,omitempty"`
}

// ReachStatus is the reply of GET /api/v1/reach/status: what the agent may measure for the exit it calls from.
type ReachStatus struct {
	Outbound ReachSwitch `json:"outbound"`
	Inbound  ReachSwitch `json:"inbound"`
}

// ReachStatus asks, with the agent token and from the exit's own address, what may be measured. The agent measures
// nothing that is not enabled: no anchor is probed and no address goes to Globalping.
func (c *Client) ReachStatus(ctx context.Context, token string) (ReachStatus, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.Base+"/api/v1/reach/status", nil)
	if err != nil {
		return ReachStatus{}, err
	}
	ua := *c
	ua.Mode = ModeAgent
	req.Header.Set("User-Agent", ua.UserAgent())
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return ReachStatus{}, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if resp.StatusCode/100 != 2 {
		return ReachStatus{}, fmt.Errorf("HTTP %d: %s", resp.StatusCode, truncate(strings.TrimSpace(string(body)), 160))
	}
	var s ReachStatus
	if err := json.Unmarshal(body, &s); err != nil {
		return ReachStatus{}, fmt.Errorf("reach status not understood: %w", err)
	}
	return s, nil
}
