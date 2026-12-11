package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
)

// ReachEndpoints is the reply of GET /api/v1/reach/endpoints: what this exit should
// measure now. Request is kept as sent by the service: the agent checks it and then passes it to Globalping as is.
type ReachEndpoints struct {
	Nonce     string          `json:"nonce"`
	Budget    int             `json:"budget"`
	Endpoints []ReachEndpoint `json:"endpoints"`
}

// ReachEndpoint is one customer endpoint assigned to this exit.
type ReachEndpoint struct {
	ID     int64                `json:"id"`
	Kind   string               `json:"kind"`
	Target string               `json:"target"`
	Checks []ReachEndpointCheck `json:"checks"`
}

// ReachEndpointCheck is one check of an endpoint with the Globalping request the service wants.
type ReachEndpointCheck struct {
	Check   string          `json:"check"`
	Request json.RawMessage `json:"request"`
}

// ReachEndpointsUpload names the Globalping measurements made for one endpoint (POST /api/v1/reach/endpoints).
type ReachEndpointsUpload struct {
	Schema   int                `json:"schema"`
	IP       ReachIP            `json:"ip"`
	Endpoint int64              `json:"endpoint"`
	Runs     []ReachEndpointRun `json:"runs"`
}

// ReachEndpointRun is one finished measurement: the check it answers and Globalping's measurement id.
type ReachEndpointRun struct {
	Check    string `json:"check"`
	Provider string `json:"provider"`
	ID       string `json:"id"`
}

// ReachEndpointsResponse is the 200 answer of POST /api/v1/reach/endpoints.
type ReachEndpointsResponse struct {
	Accepted []string `json:"accepted"`
	Changes  int      `json:"changes"`
	Notes    []string `json:"notes"`
}

// GetReachEndpoints asks what this exit should measure (GET /api/v1/reach/endpoints) with the agent token. While the
// feature is off on the service the answer is 404, returned as *Error with Status 404.
func (c *Client) GetReachEndpoints(ctx context.Context, token string) (ReachEndpoints, error) {
	resp, body, err := c.send(ctx, http.MethodGet, "/api/v1/reach/endpoints", token, nil, nil, 1<<20)
	if err != nil {
		return ReachEndpoints{}, err
	}
	if resp.StatusCode/100 != 2 {
		return ReachEndpoints{}, apiError(resp, body)
	}
	var r ReachEndpoints
	if err := json.Unmarshal(body, &r); err != nil {
		return ReachEndpoints{}, fmt.Errorf("reach endpoints not understood: %w", err)
	}
	return r, nil
}

// PostReachEndpoints uploads the measurements of one endpoint with the agent token (POST /api/v1/reach/endpoints).
// A non-2xx answer is returned as *Error.
func (c *Client) PostReachEndpoints(ctx context.Context, token string, u ReachEndpointsUpload) (ReachEndpointsResponse, error) {
	b, err := json.Marshal(u)
	if err != nil {
		return ReachEndpointsResponse{}, err
	}
	resp, body, err := c.send(ctx, http.MethodPost, "/api/v1/reach/endpoints", token, b, nil, 64<<10)
	if err != nil {
		return ReachEndpointsResponse{}, err
	}
	if resp.StatusCode/100 != 2 {
		return ReachEndpointsResponse{}, apiError(resp, body)
	}
	var r ReachEndpointsResponse
	if err := json.Unmarshal(body, &r); err != nil {
		return ReachEndpointsResponse{}, fmt.Errorf("reach endpoints answer not understood: %w", err)
	}
	return r, nil
}
