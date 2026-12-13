package router

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	defaultClientTimeout = 10 * time.Second
	defaultDelayTestURL  = "http://www.gstatic.com/generate_204"
	defaultDelayTimeout  = 5 * time.Second
)

// Client communicates with the OpenWrt podkop (sing-box) Clash HTTP API.
type Client struct {
	baseURL    string
	secret     string
	httpClient *http.Client
}

// NewClient constructs a Clash API client for baseURL with optional Bearer secret.
func NewClient(
	baseURL string,
	secret string,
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
		secret:     secret,
		httpClient: httpClient,
	}
}

// BaseURL returns the configured Clash API base URL.
func (c *Client) BaseURL() string {
	return c.baseURL
}

type proxiesResponse struct {
	Proxies map[string]Proxy `json:"proxies"`
}

type delayResponse struct {
	Delay   int    `json:"delay"`
	Message string `json:"message"`
}

// Proxies calls GET /proxies and returns the map of Outbounds keyed by name.
func (c *Client) Proxies(ctx context.Context) (map[string]Proxy, error) {
	var resp proxiesResponse
	if err := c.getJSON(
		ctx,
		"/proxies",
		&resp,
	); err != nil {
		return nil, err
	}

	if resp.Proxies == nil {
		return map[string]Proxy{}, nil
	}

	for name, proxy := range resp.Proxies {
		if proxy.Name == "" {
			proxy.Name = name
			resp.Proxies[name] = proxy
		}
	}

	return resp.Proxies, nil
}

// ProxyDelay calls GET /proxies/{name}/delay and returns the measured latency in milliseconds.
func (c *Client) ProxyDelay(
	ctx context.Context,
	name string,
	testURL string,
	timeout time.Duration,
) (int, error) {
	if testURL == "" {
		testURL = defaultDelayTestURL
	}
	if timeout <= 0 {
		timeout = defaultDelayTimeout
	}

	reqCtx, cancel := context.WithTimeout(
		ctx,
		timeout,
	)
	defer cancel()

	query := url.Values{}
	query.Set(
		"timeout",
		strconv.FormatInt(
			timeout.Milliseconds(),
			10,
		),
	)
	query.Set(
		"url",
		testURL,
	)

	path := fmt.Sprintf(
		"/proxies/%s/delay?%s",
		url.PathEscape(name),
		query.Encode(),
	)

	var resp delayResponse
	if err := c.getJSON(
		reqCtx,
		path,
		&resp,
	); err != nil {
		return 0, err
	}

	if resp.Delay <= 0 {
		return 0, fmt.Errorf(
			"clash delay check for %q returned non-positive delay: %d",
			name,
			resp.Delay,
		)
	}

	return resp.Delay, nil
}

// Connections calls GET /connections and returns active router connections.
func (c *Client) Connections(ctx context.Context) (ConnectionsResponse, error) {
	var resp ConnectionsResponse
	if err := c.getJSON(
		ctx,
		"/connections",
		&resp,
	); err != nil {
		return ConnectionsResponse{}, err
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
			"build clash request %s: %w",
			path,
			err,
		)
	}

	if c.secret != "" {
		req.Header.Set(
			"Authorization",
			"Bearer "+c.secret,
		)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf(
			"clash request %s: %w",
			path,
			err,
		)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf(
			"clash api %s returned HTTP %d",
			path,
			resp.StatusCode,
		)
	}

	if err := json.NewDecoder(resp.Body).Decode(dst); err != nil {
		return fmt.Errorf(
			"decode clash response %s: %w",
			path,
			err,
		)
	}

	return nil
}
