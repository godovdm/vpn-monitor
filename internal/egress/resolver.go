package egress

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/godovdm/vpn-monitor/internal/clock"
	"github.com/godovdm/vpn-monitor/internal/events"
	"github.com/godovdm/vpn-monitor/internal/netprobe"
)

const (
	defaultIPInfoBaseURL      = "https://ipinfo.io"
	defaultCloudflareTraceURL = "https://cloudflare.com/cdn-cgi/trace"
	defaultCacheTTL           = 30 * time.Minute
	defaultRequestTimeout     = 5 * time.Second
	sourceIPInfo              = "ipinfo.io"
	sourceCloudflare          = "cloudflare"
	maxResponseBodyBytes      = 64 * 1024
)

// ResolverOption customizes a Resolver instance.
type ResolverOption func(*Resolver)

// WithIPInfoBaseURL overrides the ipinfo.io base URL (useful for httptest.Server).
func WithIPInfoBaseURL(baseURL string) ResolverOption {
	return func(r *Resolver) {
		if baseURL != "" {
			r.ipinfoBaseURL = strings.TrimRight(
				baseURL,
				"/",
			)
		}
	}
}

// WithCloudflareTraceURL overrides the Cloudflare trace fallback URL (useful for httptest.Server).
func WithCloudflareTraceURL(traceURL string) ResolverOption {
	return func(r *Resolver) {
		if traceURL != "" {
			r.cloudflareTraceURL = traceURL
		}
	}
}

// WithCacheTTL overrides the in-memory Egress cache TTL (default 30 minutes).
func WithCacheTTL(ttl time.Duration) ResolverOption {
	return func(r *Resolver) {
		if ttl > 0 {
			r.cacheTTL = ttl
		}
	}
}

// WithTimeout overrides the per-lookup HTTP timeout.
func WithTimeout(timeout time.Duration) ResolverOption {
	return func(r *Resolver) {
		if timeout > 0 {
			r.timeout = timeout
		}
	}
}

// WithSocksProxy stores an optional SOCKS/HTTP proxy URL hook for future router egress probing.
func WithSocksProxy(proxyURL string) ResolverOption {
	return func(r *Resolver) {
		r.socksProxy = proxyURL
	}
}

type cacheEntry struct {
	info      Info
	fetchedAt time.Time
}

// Resolver queries ipinfo.io (with cloudflare.com/cdn-cgi/trace fallback) and caches Egress Info.
type Resolver struct {
	probe              netprobe.NetProbe
	clock              clock.Clock
	ipinfoBaseURL      string
	cloudflareTraceURL string
	cacheTTL           time.Duration
	timeout            time.Duration
	socksProxy         string

	mu    sync.RWMutex
	cache map[string]cacheEntry
	gen   uint64
}

// NewResolver constructs an Egress Resolver backed by probe and clk.
func NewResolver(
	probe netprobe.NetProbe,
	clk clock.Clock,
	opts ...ResolverOption,
) *Resolver {
	if probe == nil {
		probe = netprobe.NewReal()
	}
	if clk == nil {
		clk = clock.NewReal()
	}

	r := &Resolver{
		probe:              probe,
		clock:              clk,
		ipinfoBaseURL:      defaultIPInfoBaseURL,
		cloudflareTraceURL: defaultCloudflareTraceURL,
		cacheTTL:           defaultCacheTTL,
		timeout:            defaultRequestTimeout,
		socksProxy:         "",
		mu:                 sync.RWMutex{},
		cache:              map[string]cacheEntry{},
		gen:                0,
	}

	for _, opt := range opts {
		if opt != nil {
			opt(r)
		}
	}

	return r
}

// IPInfoHost returns the hostname portion of the configured ipinfo base URL.
func (r *Resolver) IPInfoHost() string {
	parsed, err := url.Parse(r.ipinfoBaseURL)
	if err != nil {
		return "ipinfo.io"
	}
	if host := parsed.Hostname(); host != "" {
		return host
	}

	return "ipinfo.io"
}

// SocksProxy returns the configured optional socks_proxy URL, if any.
func (r *Resolver) SocksProxy() string {
	return r.socksProxy
}

// ResolveDefault resolves Egress over the system default route (unbound socket).
func (r *Resolver) ResolveDefault(ctx context.Context) (Info, error) {
	return r.ResolveForInterface(
		ctx,
		"",
	)
}

// ResolveForInterface resolves Egress by binding the HTTP lookup to iface (e.g. "utun3" or "").
func (r *Resolver) ResolveForInterface(
	ctx context.Context,
	iface string,
) (Info, error) {
	key := "default"
	if iface != "" {
		key = "iface:" + iface
	}

	if cached, ok := r.getCached(key); ok {
		return cached, nil
	}

	info, ipinfoErr := r.fetchIPInfo(
		ctx,
		iface,
		r.ipinfoBaseURL+"/json",
	)
	if ipinfoErr == nil {
		r.putCached(
			key,
			info,
		)
		return info, nil
	}

	fallbackInfo, cfErr := r.fetchCloudflareTrace(
		ctx,
		iface,
	)
	if cfErr == nil {
		r.putCached(
			key,
			fallbackInfo,
		)
		return fallbackInfo, nil
	}

	return Info{}, fmt.Errorf(
		"egress lookup failed (ipinfo: %v; cloudflare: %w)",
		ipinfoErr,
		cfErr,
	)
}

// ResolveIP resolves GeoIP metadata for a known IP address via ipinfo.io/{ip}/json.
func (r *Resolver) ResolveIP(
	ctx context.Context,
	ip string,
) (Info, error) {
	trimmed := strings.TrimSpace(ip)
	if trimmed == "" {
		return Info{}, errors.New("egress: empty IP address")
	}

	key := "ip:" + trimmed
	if cached, ok := r.getCached(key); ok {
		return cached, nil
	}

	endpoint := fmt.Sprintf(
		"%s/%s/json",
		r.ipinfoBaseURL,
		url.PathEscape(trimmed),
	)
	info, err := r.fetchIPInfo(
		ctx,
		"",
		endpoint,
	)
	if err != nil {
		return Info{}, err
	}
	if info.IP == "" {
		info.IP = trimmed
	}

	r.putCached(
		key,
		info,
	)
	return info, nil
}

// Generation returns a monotonic counter incremented each time the cache is invalidated.
func (r *Resolver) Generation() uint64 {
	r.mu.RLock()
	defer r.mu.RUnlock()

	return r.gen
}

// CachedForInterface returns a valid (non-expired) cached Egress Info for iface without performing network I/O.
func (r *Resolver) CachedForInterface(iface string) (Info, bool) {
	key := "default"
	if iface != "" {
		key = "iface:" + iface
	}

	return r.getCached(key)
}

// Invalidate clears all cached Egress entries.
func (r *Resolver) Invalidate() {
	r.mu.Lock()
	clear(r.cache)
	r.gen++
	r.mu.Unlock()
}

// HandleEvent invalidates the cache when ev indicates a Local VPN or default route change.
// Returns true if the cache was invalidated.
func (r *Resolver) HandleEvent(ev events.Event) bool {
	switch ev.Type {
	case events.TypeVPNUp, events.TypeVPNDown, events.TypeRouteChanged:
		r.Invalidate()
		return true
	default:
		return false
	}
}

// WatchEvents subscribes to store and invalidates the cache on network/Local VPN events until ctx is done.
func (r *Resolver) WatchEvents(
	ctx context.Context,
	store events.Store,
) {
	if store == nil {
		return
	}

	sub := store.Subscribe(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case ev, open := <-sub:
			if !open {
				return
			}
			r.HandleEvent(ev)
		}
	}
}

func (r *Resolver) getCached(key string) (Info, bool) {
	now := r.clock.Now()

	r.mu.RLock()
	entry, ok := r.cache[key]
	r.mu.RUnlock()

	if !ok {
		return Info{}, false
	}
	if now.Sub(entry.fetchedAt) >= r.cacheTTL {
		return Info{}, false
	}

	return entry.info, true
}

func (r *Resolver) putCached(
	key string,
	info Info,
) {
	r.mu.Lock()
	r.cache[key] = cacheEntry{
		info:      info,
		fetchedAt: r.clock.Now(),
	}
	r.mu.Unlock()
}

type ipinfoPayload struct {
	IP      string `json:"ip"`
	Country string `json:"country"`
	City    string `json:"city"`
	Org     string `json:"org"`
}

func (r *Resolver) fetchIPInfo(
	ctx context.Context,
	iface string,
	targetURL string,
) (Info, error) {
	reqCtx, cancel := context.WithTimeout(
		ctx,
		r.timeout,
	)
	defer cancel()

	req, err := http.NewRequestWithContext(
		reqCtx,
		http.MethodGet,
		targetURL,
		nil,
	)
	if err != nil {
		return Info{}, fmt.Errorf(
			"build ipinfo request: %w",
			err,
		)
	}
	req.Header.Set(
		"Accept",
		"application/json",
	)

	resp, err := r.probe.DoBoundHTTP(
		reqCtx,
		iface,
		req,
	)
	if err != nil {
		return Info{}, fmt.Errorf(
			"request %s: %w",
			targetURL,
			err,
		)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return Info{}, fmt.Errorf(
			"ipinfo returned HTTP %d",
			resp.StatusCode,
		)
	}

	var payload ipinfoPayload
	limited := io.LimitReader(
		resp.Body,
		maxResponseBodyBytes,
	)
	if err := json.NewDecoder(limited).Decode(&payload); err != nil {
		return Info{}, fmt.Errorf(
			"decode ipinfo response: %w",
			err,
		)
	}

	if strings.TrimSpace(payload.IP) == "" {
		return Info{}, errors.New("ipinfo response missing ip field")
	}

	asn, org := splitASNAndOrg(payload.Org)
	return Info{
		IP:        strings.TrimSpace(payload.IP),
		Country:   strings.TrimSpace(payload.Country),
		City:      strings.TrimSpace(payload.City),
		ASN:       asn,
		Org:       org,
		Source:    sourceIPInfo,
		FetchedAt: r.clock.Now(),
	}, nil
}

func (r *Resolver) fetchCloudflareTrace(
	ctx context.Context,
	iface string,
) (Info, error) {
	reqCtx, cancel := context.WithTimeout(
		ctx,
		r.timeout,
	)
	defer cancel()

	req, err := http.NewRequestWithContext(
		reqCtx,
		http.MethodGet,
		r.cloudflareTraceURL,
		nil,
	)
	if err != nil {
		return Info{}, fmt.Errorf(
			"build cloudflare trace request: %w",
			err,
		)
	}

	resp, err := r.probe.DoBoundHTTP(
		reqCtx,
		iface,
		req,
	)
	if err != nil {
		return Info{}, fmt.Errorf(
			"request %s: %w",
			r.cloudflareTraceURL,
			err,
		)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return Info{}, fmt.Errorf(
			"cloudflare trace returned HTTP %d",
			resp.StatusCode,
		)
	}

	limited := io.LimitReader(
		resp.Body,
		maxResponseBodyBytes,
	)
	var ip string
	var loc string
	scanner := bufio.NewScanner(limited)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		key, val, found := strings.Cut(
			line,
			"=",
		)
		if !found {
			continue
		}
		switch key {
		case "ip":
			ip = strings.TrimSpace(val)
		case "loc":
			loc = strings.TrimSpace(val)
		}
	}
	if err := scanner.Err(); err != nil {
		return Info{}, fmt.Errorf(
			"read cloudflare trace: %w",
			err,
		)
	}
	if ip == "" {
		return Info{}, errors.New("cloudflare trace missing ip field")
	}

	return Info{
		IP:        ip,
		Country:   loc,
		City:      "",
		ASN:       "",
		Org:       "",
		Source:    sourceCloudflare,
		FetchedAt: r.clock.Now(),
	}, nil
}

func splitASNAndOrg(raw string) (string, string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", ""
	}

	first, rest, hasSpace := strings.Cut(
		trimmed,
		" ",
	)
	if isASNumber(first) {
		if hasSpace {
			return first, strings.TrimSpace(rest)
		}
		return first, ""
	}

	return "", trimmed
}

func isASNumber(token string) bool {
	if len(token) < 3 || !strings.HasPrefix(
		token,
		"AS",
	) {
		return false
	}
	for i := 2; i < len(token); i++ {
		if token[i] < '0' || token[i] > '9' {
			return false
		}
	}

	return true
}
