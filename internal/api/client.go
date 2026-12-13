package api

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/godovdm/vpn-monitor/internal/events"
	"github.com/godovdm/vpn-monitor/internal/trace"
)

const (
	defaultClientTimeout = 5 * time.Second
	defaultCheckTimeout  = 45 * time.Second
	sseMaxTokenSize      = 1024 * 1024
)

// ErrDaemonUnreachable indicates the local vpn-monitor daemon could not be contacted.
var ErrDaemonUnreachable = errors.New("vpn-monitor daemon is unreachable")

// Client communicates with the local vpn-monitor daemon HTTP API.
type Client struct {
	baseURL    string
	httpClient *http.Client
}

// NewClient creates a daemon API client for baseURL (e.g. http://127.0.0.1:18765).
func NewClient(
	baseURL string,
	httpClient *http.Client,
) *Client {
	if httpClient == nil {
		//nolint:exhaustruct
		httpClient = &http.Client{
			Timeout: defaultClientTimeout,
		}
	}

	return &Client{
		baseURL: strings.TrimRight(
			baseURL,
			"/",
		),
		httpClient: httpClient,
	}
}

// BaseURL returns the configured daemon base URL.
func (c *Client) BaseURL() string {
	return c.baseURL
}

// Status calls GET /api/v1/status.
func (c *Client) Status(ctx context.Context) (StatusResponse, error) {
	var resp StatusResponse
	if err := c.getJSON(
		ctx,
		"/api/v1/status",
		&resp,
	); err != nil {
		return StatusResponse{}, err
	}

	return resp, nil
}

// Check calls POST /api/v1/check to run an on-demand Domain Trace for domain.
func (c *Client) Check(
	ctx context.Context,
	domain string,
) (trace.Result, error) {
	body, err := json.Marshal(
		CheckRequest{
			Domain: domain,
		},
	)
	if err != nil {
		return trace.Result{}, fmt.Errorf(
			"encode check request: %w",
			err,
		)
	}

	path := "/api/v1/check"
	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		c.baseURL+path,
		bytes.NewReader(body),
	)
	if err != nil {
		return trace.Result{}, fmt.Errorf(
			"build request %s: %w",
			path,
			err,
		)
	}
	req.Header.Set(
		"Content-Type",
		"application/json",
	)

	checkClient := *c.httpClient
	if checkClient.Timeout == defaultClientTimeout {
		checkClient.Timeout = defaultCheckTimeout
	}

	resp, err := checkClient.Do(req)
	if err != nil {
		return trace.Result{}, classifyRequestError(
			ctx,
			path,
			err,
		)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		var errResp ErrorResponse
		if decErr := json.NewDecoder(resp.Body).Decode(&errResp); decErr == nil && errResp.Error != "" {
			return trace.Result{}, fmt.Errorf(
				"daemon returned HTTP %d for %s: %s",
				resp.StatusCode,
				path,
				errResp.Error,
			)
		}
		return trace.Result{}, fmt.Errorf(
			"daemon returned HTTP %d for %s",
			resp.StatusCode,
			path,
		)
	}

	var result trace.Result
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return trace.Result{}, fmt.Errorf(
			"decode %s response: %w",
			path,
			err,
		)
	}

	return result, nil
}

// Health calls GET /api/v1/health.
func (c *Client) Health(ctx context.Context) (HealthResponse, error) {
	var resp HealthResponse
	if err := c.getJSON(
		ctx,
		"/api/v1/health",
		&resp,
	); err != nil {
		return HealthResponse{}, err
	}

	return resp, nil
}

// Events calls GET /api/v1/events with an optional limit.
func (c *Client) Events(
	ctx context.Context,
	limit int,
) ([]events.Event, error) {
	path := "/api/v1/events"
	if limit > 0 {
		path += "?limit=" + strconv.Itoa(limit)
	}

	var resp EventsResponse
	if err := c.getJSON(
		ctx,
		path,
		&resp,
	); err != nil {
		return nil, err
	}
	if resp.Events == nil {
		return []events.Event{}, nil
	}

	return resp.Events, nil
}

// StreamEvents subscribes to GET /api/v1/events/stream over SSE and invokes onEvent
// for each received Event until ctx is canceled, the stream ends, or onEvent returns an error.
func (c *Client) StreamEvents(
	ctx context.Context,
	onEvent func(events.Event) error,
) error {
	path := "/api/v1/events/stream"
	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodGet,
		c.baseURL+path,
		nil,
	)
	if err != nil {
		return fmt.Errorf(
			"build request %s: %w",
			path,
			err,
		)
	}
	req.Header.Set(
		"Accept",
		"text/event-stream",
	)

	// Copy the underlying http.Client with Timeout disabled so long-lived SSE
	// connections are bounded only by ctx cancellation.
	streamClient := *c.httpClient
	streamClient.Timeout = 0

	resp, err := streamClient.Do(req)
	if err != nil {
		return classifyRequestError(
			ctx,
			path,
			err,
		)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf(
			"daemon returned HTTP %d for %s",
			resp.StatusCode,
			path,
		)
	}

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(
		make(
			[]byte,
			0,
			64*1024,
		),
		sseMaxTokenSize,
	)

	var dataLines []string
	dispatch := func() error {
		if len(dataLines) == 0 {
			return nil
		}
		payload := strings.Join(
			dataLines,
			"\n",
		)
		dataLines = dataLines[:0]

		var ev events.Event
		if err := json.Unmarshal(
			[]byte(payload),
			&ev,
		); err != nil {
			return fmt.Errorf(
				"decode SSE event: %w",
				err,
			)
		}

		if onEvent != nil {
			return onEvent(ev)
		}

		return nil
	}

	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			if err := dispatch(); err != nil {
				return err
			}
			continue
		}
		if strings.HasPrefix(
			line,
			":",
		) {
			continue
		}
		if after, found := strings.CutPrefix(
			line,
			"data:",
		); found {
			dataLines = append(
				dataLines,
				strings.TrimPrefix(
					after,
					" ",
				),
			)
		}
	}

	if err := scanner.Err(); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		return fmt.Errorf(
			"read SSE stream: %w",
			err,
		)
	}

	if ctx.Err() != nil {
		return ctx.Err()
	}

	return dispatch()
}

func (c *Client) getJSON(
	ctx context.Context,
	path string,
	dst any,
) error {
	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodGet,
		c.baseURL+path,
		nil,
	)
	if err != nil {
		return fmt.Errorf(
			"build request %s: %w",
			path,
			err,
		)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return classifyRequestError(
			ctx,
			path,
			err,
		)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf(
			"daemon returned HTTP %d for %s",
			resp.StatusCode,
			path,
		)
	}

	if err := json.NewDecoder(resp.Body).Decode(dst); err != nil {
		return fmt.Errorf(
			"decode %s response: %w",
			path,
			err,
		)
	}

	return nil
}

func classifyRequestError(
	ctx context.Context,
	path string,
	err error,
) error {
	if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}

	if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return fmt.Errorf(
			"request to %s timed out: %w",
			path,
			err,
		)
	}

	if netErr, ok := errors.AsType[net.Error](err); ok && netErr.Timeout() {
		return fmt.Errorf(
			"request to %s timed out: %w",
			path,
			err,
		)
	}

	return fmt.Errorf(
		"%w: %w",
		ErrDaemonUnreachable,
		err,
	)
}
