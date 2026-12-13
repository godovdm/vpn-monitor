package canary

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/godovdm/vpn-monitor/internal/clock"
	"github.com/godovdm/vpn-monitor/internal/config"
	"github.com/godovdm/vpn-monitor/internal/events"
	"github.com/godovdm/vpn-monitor/internal/host"
)

const (
	defaultRequestTimeout = 10 * time.Second
	defaultSlowThreshold  = 1 * time.Second
)

// Option customizes a Canary Monitor instance.
type Option func(*Monitor)

// WithHTTPClient overrides the HTTP client used to probe Canary targets.
func WithHTTPClient(client *http.Client) Option {
	return func(m *Monitor) {
		if client != nil {
			m.httpClient = client
		}
	}
}

// WithSlowThreshold overrides the default latency threshold for SLOW classification.
func WithSlowThreshold(threshold time.Duration) Option {
	return func(m *Monitor) {
		if threshold > 0 {
			m.slowThreshold = threshold
		}
	}
}

// WithRouterOnline configures a callback reporting whether the OpenWrt router is currently ONLINE.
// When set, expected_via="router" only matches physical-interface traffic while the router is ONLINE.
func WithRouterOnline(fn func() bool) Option {
	return func(m *Monitor) {
		if fn != nil {
			m.routerOnline = fn
		}
	}
}

type targetState struct {
	initialized   bool
	status        Status
	degradedSince time.Time
}

// Monitor periodically probes configured Canary targets and records transition events.
type Monitor struct {
	targets       []config.CanaryConfig
	hostProbe     host.HostProbe
	localVPNs     func() []host.LocalVPN
	routerOnline  func() bool
	store         events.Store
	clock         clock.Clock
	httpClient    *http.Client
	slowThreshold time.Duration

	mu      sync.RWMutex
	results []Result
	states  map[string]targetState
}

// NewMonitor constructs a Canary Monitor.
func NewMonitor(
	targets []config.CanaryConfig,
	hostProbe host.HostProbe,
	localVPNs func() []host.LocalVPN,
	store events.Store,
	clk clock.Clock,
	opts ...Option,
) *Monitor {
	//nolint:exhaustruct
	defaultClient := &http.Client{
		Timeout: defaultRequestTimeout,
	}

	m := &Monitor{
		targets:       slices.Clone(targets),
		hostProbe:     hostProbe,
		localVPNs:     localVPNs,
		routerOnline:  nil,
		store:         store,
		clock:         clk,
		httpClient:    defaultClient,
		slowThreshold: defaultSlowThreshold,
		mu:            sync.RWMutex{},
		results:       nil,
		states:        map[string]targetState{},
	}

	for _, opt := range opts {
		opt(m)
	}

	return m
}

// Snapshot returns a copy of the latest Canary check results.
func (m *Monitor) Snapshot() []Result {
	m.mu.RLock()
	defer m.mu.RUnlock()

	return slices.Clone(m.results)
}

// Poll checks all configured Canary targets once, updates the snapshot, and returns the results.
func (m *Monitor) Poll(ctx context.Context) []Result {
	if len(m.targets) == 0 {
		return nil
	}

	var vpns []host.LocalVPN
	if m.localVPNs != nil {
		vpns = m.localVPNs()
	}

	results := make(
		[]Result,
		len(m.targets),
	)
	var wg sync.WaitGroup
	for i, target := range m.targets {
		wg.Go(func() {
			results[i] = m.checkTarget(
				ctx,
				target,
				vpns,
			)
		})
	}
	wg.Wait()

	var pending []events.Event

	m.mu.Lock()
	m.results = slices.Clone(results)
	for _, res := range results {
		if ev, ok := m.recordStateLocked(res); ok {
			pending = append(
				pending,
				ev,
			)
		}
	}
	m.mu.Unlock()

	if m.store != nil {
		for _, ev := range pending {
			m.store.Append(ev)
		}
	}

	return results
}

func (m *Monitor) recordStateLocked(res Result) (events.Event, bool) {
	prev := m.states[res.Name]
	next := targetState{
		initialized:   true,
		status:        res.Status,
		degradedSince: prev.degradedSince,
	}

	if !prev.initialized {
		if isDegradedStatus(res.Status) {
			next.degradedSince = res.CheckedAt
		}
		m.states[res.Name] = next
		return events.Event{
			ID:        0,
			Timestamp: time.Time{},
			Type:      "",
			Target:    "",
			Message:   "",
			Duration:  0,
		}, false
	}

	switch {
	case res.Status == StatusFail && prev.status != StatusFail:
		next.degradedSince = res.CheckedAt
		m.states[res.Name] = next
		return events.Event{
			ID:        0,
			Timestamp: res.CheckedAt,
			Type:      events.TypeCanaryDown,
			Target:    res.Name,
			Message: fmt.Sprintf(
				"canary %s failed (%s: %s)",
				res.Name,
				res.FailureStage,
				res.Error,
			),
			Duration: 0,
		}, true

	case res.Status == StatusWrongRoute && prev.status != StatusWrongRoute:
		next.degradedSince = res.CheckedAt
		m.states[res.Name] = next
		return events.Event{
			ID:        0,
			Timestamp: res.CheckedAt,
			Type:      events.TypeCanaryWrongRoute,
			Target:    res.Name,
			Message: fmt.Sprintf(
				"canary %s routed via %s (%s), expected %s",
				res.Name,
				res.Via,
				res.Interface,
				res.ExpectedVia,
			),
			Duration: 0,
		}, true

	case !isDegradedStatus(res.Status) && isDegradedStatus(prev.status):
		var outage time.Duration
		if !prev.degradedSince.IsZero() {
			outage = res.CheckedAt.Sub(prev.degradedSince)
		}
		next.degradedSince = time.Time{}
		m.states[res.Name] = next
		return events.Event{
			ID:        0,
			Timestamp: res.CheckedAt,
			Type:      events.TypeCanaryRecovered,
			Target:    res.Name,
			Message: fmt.Sprintf(
				"canary %s recovered (%s via %s)",
				res.Name,
				res.Status,
				res.Via,
			),
			Duration: outage,
		}, true

	default:
		m.states[res.Name] = next
		return events.Event{
			ID:        0,
			Timestamp: time.Time{},
			Type:      "",
			Target:    "",
			Message:   "",
			Duration:  0,
		}, false
	}
}

func isDegradedStatus(s Status) bool {
	return s == StatusFail || s == StatusWrongRoute
}

func (m *Monitor) checkTarget(
	ctx context.Context,
	target config.CanaryConfig,
	vpns []host.LocalVPN,
) Result {
	name := target.Name
	if name == "" {
		name = target.URL
	}

	now := m.clock.Now()
	parsedURL, parseErr := url.Parse(target.URL)
	if parseErr != nil || parsedURL.Host == "" {
		errMsg := "invalid canary URL"
		if parseErr != nil {
			errMsg = parseErr.Error()
		}
		return Result{
			Name:         name,
			URL:          target.URL,
			Status:       StatusFail,
			HTTPStatus:   0,
			Latency:      0,
			Interface:    "",
			Via:          "",
			ExpectedVia:  target.ExpectedVia,
			FailureStage: StageHTTP,
			Error:        errMsg,
			CheckedAt:    now,
		}
	}

	hostname := parsedURL.Hostname()
	iface, via := m.resolveRoute(
		ctx,
		hostname,
		vpns,
	)

	start := time.Now()
	statusCode, stage, reqErr := m.doProbeRequest(
		ctx,
		target.URL,
	)
	latency := time.Since(start)

	res := Result{
		Name:         name,
		URL:          target.URL,
		Status:       StatusOK,
		HTTPStatus:   statusCode,
		Latency:      latency,
		Interface:    iface,
		Via:          via,
		ExpectedVia:  target.ExpectedVia,
		FailureStage: "",
		Error:        "",
		CheckedAt:    now,
	}

	if reqErr != nil {
		res.Status = StatusFail
		res.FailureStage = stage
		res.Error = reqErr.Error()
		return res
	}

	if statusCode >= http.StatusBadRequest {
		res.Status = StatusFail
		res.FailureStage = StageHTTP
		res.Error = fmt.Sprintf(
			"HTTP %d",
			statusCode,
		)
		return res
	}

	if target.ExpectedVia != "" && !matchesExpectedVia(
		target.ExpectedVia,
		via,
		iface,
		m.routerOnline,
	) {
		res.Status = StatusWrongRoute
		return res
	}

	threshold := target.SlowThreshold
	if threshold <= 0 {
		threshold = m.slowThreshold
	}
	if latency > threshold {
		res.Status = StatusSlow
	}

	return res
}

func matchesExpectedVia(
	expectedVia string,
	actualVia string,
	iface string,
	routerOnline func() bool,
) bool {
	expected := strings.ToLower(strings.TrimSpace(expectedVia))
	if expected == "" {
		return true
	}

	switch expected {
	case "direct":
		return actualVia == "direct" || actualVia == "router"
	case "router":
		if routerOnline != nil {
			return actualVia == "router"
		}
		return actualVia == "direct" || actualVia == "router"
	case "netbird":
		return actualVia == "netbird"
	case "amnezia":
		return actualVia == "amnezia"
	case "vpn", "local_vpn":
		return actualVia == "netbird" || actualVia == "amnezia" || actualVia == "unknown_vpn"
	default:
		return strings.EqualFold(
			iface,
			expected,
		) || strings.EqualFold(
			actualVia,
			expected,
		)
	}
}

func (m *Monitor) resolveRoute(
	ctx context.Context,
	hostname string,
	vpns []host.LocalVPN,
) (string, string) {
	if m.hostProbe == nil || hostname == "" {
		return "", ""
	}

	route, err := m.hostProbe.RouteForHost(ctx, hostname)
	if err != nil || route.Interface == "" {
		return "", ""
	}

	return route.Interface, classifyVia(
		route.Interface,
		vpns,
		m.routerOnline,
	)
}

func classifyVia(
	iface string,
	vpns []host.LocalVPN,
	routerOnline func() bool,
) string {
	for _, vpn := range vpns {
		if vpn.Interface == iface {
			switch vpn.Kind {
			case host.VPNKindNetBird:
				return "netbird"
			case host.VPNKindAmnezia:
				return "amnezia"
			default:
				return "unknown_vpn"
			}
		}
	}

	if strings.HasPrefix(
		iface,
		"utun",
	) {
		return "unknown_vpn"
	}

	if routerOnline != nil && routerOnline() {
		return "router"
	}

	return "direct"
}

func (m *Monitor) doProbeRequest(
	ctx context.Context,
	rawURL string,
) (int, FailureStage, error) {
	statusCode, stage, err := m.doSingleRequest(
		ctx,
		http.MethodHead,
		rawURL,
	)
	if err != nil {
		return 0, stage, err
	}

	if statusCode == http.StatusMethodNotAllowed || statusCode == http.StatusNotImplemented {
		return m.doSingleRequest(
			ctx,
			http.MethodGet,
			rawURL,
		)
	}

	return statusCode, "", nil
}

func (m *Monitor) doSingleRequest(
	ctx context.Context,
	method string,
	rawURL string,
) (int, FailureStage, error) {
	var stageMu sync.Mutex
	stage := StageHTTP
	setStage := func(s FailureStage) {
		stageMu.Lock()
		stage = s
		stageMu.Unlock()
	}

	//nolint:exhaustruct
	trace := &httptrace.ClientTrace{
		DNSStart: func(_ httptrace.DNSStartInfo) {
			setStage(StageDNS)
		},
		ConnectStart: func(_, _ string) {
			setStage(StageTCP)
		},
		TLSHandshakeStart: func() {
			setStage(StageTLS)
		},
		WroteRequest: func(_ httptrace.WroteRequestInfo) {
			setStage(StageHTTP)
		},
	}

	tracedCtx := httptrace.WithClientTrace(ctx, trace)
	req, err := http.NewRequestWithContext(
		tracedCtx,
		method,
		rawURL,
		nil,
	)
	if err != nil {
		return 0, StageHTTP, err
	}

	resp, err := m.httpClient.Do(req)
	if err != nil {
		stageMu.Lock()
		currentStage := stage
		stageMu.Unlock()

		return 0, classifyErrorStage(
			err,
			currentStage,
		), err
	}
	defer func() {
		_, _ = io.Copy(
			io.Discard,
			io.LimitReader(
				resp.Body,
				4096,
			),
		)
		_ = resp.Body.Close()
	}()

	return resp.StatusCode, "", nil
}

func classifyErrorStage(
	err error,
	traceStage FailureStage,
) FailureStage {
	if _, ok := errors.AsType[*net.DNSError](err); ok {
		return StageDNS
	}

	_, isTLSRecord := errors.AsType[tls.RecordHeaderError](err)
	_, isUnknownAuth := errors.AsType[x509.UnknownAuthorityError](err)
	_, isCertInvalid := errors.AsType[x509.CertificateInvalidError](err)
	_, isHostErr := errors.AsType[x509.HostnameError](err)
	if isTLSRecord || isUnknownAuth || isCertInvalid || isHostErr {
		return StageTLS
	}

	if opErr, ok := errors.AsType[*net.OpError](err); ok {
		if opErr.Op == "dial" || opErr.Op == "connect" {
			return StageTCP
		}
	}

	lower := strings.ToLower(err.Error())
	if strings.Contains(
		lower,
		"tls:",
	) || strings.Contains(
		lower,
		"x509:",
	) {
		return StageTLS
	}

	if traceStage != "" {
		return traceStage
	}

	return StageHTTP
}
