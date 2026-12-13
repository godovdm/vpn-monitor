package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

const defaultClientTimeout = 5 * time.Second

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
		return fmt.Errorf(
			"%w: %w",
			ErrDaemonUnreachable,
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
