package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/godovdm/vpn-monitor/internal/api"
	"github.com/godovdm/vpn-monitor/internal/canary"
	"github.com/godovdm/vpn-monitor/internal/clock"
	"github.com/godovdm/vpn-monitor/internal/config"
	"github.com/godovdm/vpn-monitor/internal/egress"
	"github.com/godovdm/vpn-monitor/internal/events"
	"github.com/godovdm/vpn-monitor/internal/host"
	"github.com/godovdm/vpn-monitor/internal/netprobe"
	"github.com/godovdm/vpn-monitor/internal/router"
	"github.com/godovdm/vpn-monitor/internal/trace"
)

const (
	readHeaderTimeout           = 5 * time.Second
	shutdownTimeout             = 5 * time.Second
	defaultCanaryPollInterval   = 60 * time.Second
	defaultEndpointPollInterval = 60 * time.Second
)

// StatusEnricher allows additional subsystems (router, canaries, egress) to populate StatusResponse.
type StatusEnricher func(resp *api.StatusResponse)

// Option customizes a Daemon instance.
type Option func(*Daemon)

// WithVersion overrides the reported API version string.
func WithVersion(version string) Option {
	return func(d *Daemon) {
		d.version = version
	}
}

// WithStatusEnricher registers a hook called when building GET /api/v1/status.
func WithStatusEnricher(fn StatusEnricher) Option {
	return func(d *Daemon) {
		if fn != nil {
			d.enrichers = append(
				d.enrichers,
				fn,
			)
		}
	}
}

// WithRoute registers an additional HTTP handler on the daemon's ServeMux.
func WithRoute(
	pattern string,
	handler http.Handler,
) Option {
	return func(d *Daemon) {
		d.mux.Handle(
			pattern,
			handler,
		)
	}
}

// WithCanaryHTTPClient overrides the HTTP client used by the Canary monitor.
func WithCanaryHTTPClient(client *http.Client) Option {
	return func(d *Daemon) {
		if client != nil {
			d.canaryOpts = append(
				d.canaryOpts,
				canary.WithHTTPClient(client),
			)
		}
	}
}

// WithRouterHTTPClient injects a custom http.Client for the router Clash API client.
func WithRouterHTTPClient(hc *http.Client) Option {
	return func(d *Daemon) {
		d.routerHTTPClient = hc
	}
}

// WithNetProbe injects a custom NetProbe seam for interface-bound dialing and HTTP requests.
func WithNetProbe(probe netprobe.NetProbe) Option {
	return func(d *Daemon) {
		if probe != nil {
			d.netProbe = probe
			d.egressPollInPollOnce = true
		}
	}
}

// WithEgressResolverOptions appends options for the daemon's Egress Resolver.
func WithEgressResolverOptions(opts ...egress.ResolverOption) Option {
	return func(d *Daemon) {
		if len(opts) > 0 {
			d.egressResolverOpts = append(
				d.egressResolverOpts,
				opts...,
			)
			d.egressPollInPollOnce = true
		}
	}
}

// WithEgressMonitorOptions appends options for the daemon's Egress and Endpoint Monitor.
func WithEgressMonitorOptions(opts ...egress.MonitorOption) Option {
	return func(d *Daemon) {
		if len(opts) > 0 {
			d.egressMonitorOpts = append(
				d.egressMonitorOpts,
				opts...,
			)
			d.egressPollInPollOnce = true
		}
	}
}

// WithTraceProbe injects a custom TraceProbe seam for on-demand Domain Trace diagnostics.
func WithTraceProbe(probe netprobe.TraceProbe) Option {
	return func(d *Daemon) {
		if probe != nil {
			d.traceProbe = probe
		}
	}
}

// WithTraceOptions appends options for the daemon's Domain Trace Engine.
func WithTraceOptions(opts ...trace.Option) Option {
	return func(d *Daemon) {
		if len(opts) > 0 {
			d.traceOpts = append(
				d.traceOpts,
				opts...,
			)
		}
	}
}

// Daemon runs background network monitors and serves the local HTTP/SSE API.
type Daemon struct {
	cfg                  config.Config
	clock                clock.Clock
	events               events.Store
	netProbe             netprobe.NetProbe
	traceProbe           netprobe.TraceProbe
	traceOpts            []trace.Option
	traceEngine          *trace.Engine
	hostCollector        *host.Collector
	routerMonitor        *router.Monitor
	routerHTTPClient     *http.Client
	canaryMonitor        *canary.Monitor
	canaryOpts           []canary.Option
	egressResolver       *egress.Resolver
	egressMonitor        *egress.Monitor
	egressResolverOpts   []egress.ResolverOption
	egressMonitorOpts    []egress.MonitorOption
	egressPollInPollOnce bool
	mux                  *http.ServeMux
	version              string
	enrichers            []StatusEnricher
}

// New constructs a Daemon with its host collector, router monitor, canary monitor, egress monitor, event store, and HTTP routes.
func New(
	cfg config.Config,
	hostProbe host.HostProbe,
	store events.Store,
	clk clock.Clock,
	opts ...Option,
) *Daemon {
	collector := host.NewCollector(
		hostProbe,
		store,
		clk,
	)

	d := &Daemon{
		cfg:                  cfg,
		clock:                clk,
		events:               store,
		netProbe:             nil,
		traceProbe:           nil,
		traceOpts:            nil,
		traceEngine:          nil,
		hostCollector:        collector,
		routerMonitor:        nil,
		routerHTTPClient:     nil,
		canaryMonitor:        nil,
		canaryOpts:           nil,
		egressResolver:       nil,
		egressMonitor:        nil,
		egressResolverOpts:   nil,
		egressMonitorOpts:    nil,
		egressPollInPollOnce: len(cfg.Router.Endpoints) > 0,
		mux:                  http.NewServeMux(),
		version:              api.Version,
		enrichers:            nil,
	}

	d.mux.HandleFunc(
		"GET /api/v1/status",
		d.handleStatus,
	)
	d.mux.HandleFunc(
		"GET /api/v1/health",
		d.handleHealth,
	)
	d.mux.HandleFunc(
		"GET /api/v1/events",
		d.handleEvents,
	)
	d.mux.HandleFunc(
		"GET /api/v1/events/stream",
		d.handleEventsStream,
	)
	d.mux.HandleFunc(
		"POST /api/v1/check",
		d.handleCheck,
	)

	for _, opt := range opts {
		opt(d)
	}

	if d.netProbe == nil {
		d.netProbe = netprobe.NewReal(
			netprobe.WithProxyURL(cfg.Router.SocksProxy),
		)
	}

	d.canaryMonitor = canary.NewMonitor(
		cfg.Canaries,
		hostProbe,
		func() []host.LocalVPN {
			return collector.Snapshot().LocalVPNs
		},
		store,
		clk,
		d.canaryOpts...,
	)

	if cfg.Router.ClashURL != "" && d.routerMonitor == nil {
		clashClient := router.NewClient(
			cfg.Router.ClashURL,
			cfg.Router.Secret,
			d.routerHTTPClient,
		)
		d.routerMonitor = router.NewMonitor(
			clashClient,
			router.MonitorConfig{
				DelayTestURL:  cfg.Router.DelayTestURL,
				DelayTimeout:  cfg.Router.DelayTimeout,
				SlowThreshold: cfg.Router.SlowThreshold,
			},
			store,
			clk,
		)
	}

	resolverOpts := []egress.ResolverOption{
		egress.WithCacheTTL(cfg.Egress.CacheTTL),
		egress.WithSocksProxy(cfg.Router.SocksProxy),
	}
	resolverOpts = append(
		resolverOpts,
		d.egressResolverOpts...,
	)
	d.egressResolver = egress.NewResolver(
		d.netProbe,
		clk,
		resolverOpts...,
	)

	monitorOpts := []egress.MonitorOption{
		egress.WithPhysicalInterface(cfg.Egress.PhysicalInterface),
	}
	monitorOpts = append(
		monitorOpts,
		d.egressMonitorOpts...,
	)

	var routerSnapFn func() *router.Snapshot
	if d.routerMonitor != nil {
		routerSnapFn = func() *router.Snapshot {
			snap := d.routerMonitor.Snapshot()
			return &snap
		}
	}

	d.egressMonitor = egress.NewMonitor(
		d.egressResolver,
		d.netProbe,
		cfg.Router.Endpoints,
		func() []host.LocalVPN {
			return collector.Snapshot().LocalVPNs
		},
		d.RouterClient(),
		routerSnapFn,
		store,
		clk,
		monitorOpts...,
	)

	if d.traceProbe == nil {
		if tp, ok := d.netProbe.(netprobe.TraceProbe); ok {
			d.traceProbe = tp
		} else {
			d.traceProbe = netprobe.NewReal(
				netprobe.WithProxyURL(cfg.Router.SocksProxy),
			)
		}
	}

	traceOpts := []trace.Option{
		trace.WithStubIPs(cfg.DNS.StubIPs),
	}
	traceOpts = append(
		traceOpts,
		d.traceOpts...,
	)

	d.traceEngine = trace.NewEngine(
		trace.Dependencies{
			HostProbe:      hostProbe,
			HostSnapshot:   collector.Snapshot,
			RouterClient:   d.RouterClient(),
			RouterSnapshot: routerSnapFn,
			EgressResolver: d.egressResolver,
			EgressSnapshot: func() *egress.Snapshot {
				if d.egressMonitor == nil || !d.egressMonitor.HasData() {
					return nil
				}
				snap := d.egressMonitor.Snapshot()
				return &snap
			},
			TraceProbe: d.traceProbe,
			Clock:      clk,
		},
		traceOpts...,
	)

	return d
}

// Handler returns the daemon's HTTP handler for serving or httptest.NewServer.
func (d *Daemon) Handler() http.Handler {
	return d.mux
}

// Events returns the daemon's Event store.
func (d *Daemon) Events() events.Store {
	return d.events
}

// HostCollector returns the host network collector.
func (d *Daemon) HostCollector() *host.Collector {
	return d.hostCollector
}

// CanaryMonitor returns the Canary website monitor.
func (d *Daemon) CanaryMonitor() *canary.Monitor {
	return d.canaryMonitor
}

// RouterMonitor returns the router Outbound monitor (nil if ClashURL is empty).
func (d *Daemon) RouterMonitor() *router.Monitor {
	return d.routerMonitor
}

// RouterClient returns the router Clash API client (nil if ClashURL is empty).
func (d *Daemon) RouterClient() *router.Client {
	if d.routerMonitor == nil {
		return nil
	}
	return d.routerMonitor.Client()
}

// NetProbe returns the network-edge probe seam used by the daemon.
func (d *Daemon) NetProbe() netprobe.NetProbe {
	return d.netProbe
}

// EgressResolver returns the daemon's cached Egress GeoIP resolver.
func (d *Daemon) EgressResolver() *egress.Resolver {
	return d.egressResolver
}

// EgressMonitor returns the daemon's Egress and Outbound Endpoint monitor.
func (d *Daemon) EgressMonitor() *egress.Monitor {
	return d.egressMonitor
}

// TraceEngine returns the daemon's on-demand Domain Trace engine.
func (d *Daemon) TraceEngine() *trace.Engine {
	return d.traceEngine
}

// PollOnce executes one synchronous polling cycle across host, router, Canary, and Egress monitors.
func (d *Daemon) PollOnce(ctx context.Context) error {
	var lastEventID uint64
	if d.events != nil {
		if recent := d.events.List(1); len(recent) > 0 {
			lastEventID = recent[0].ID
		}
	}

	_, err := d.hostCollector.Poll(ctx)
	if err != nil {
		return err
	}

	if d.events != nil && d.egressResolver != nil {
		for _, ev := range d.events.List(0) {
			if ev.ID > lastEventID {
				d.egressResolver.HandleEvent(ev)
			}
		}
	}

	if d.routerMonitor != nil {
		_ = d.routerMonitor.Poll(ctx)
	}

	if d.canaryMonitor != nil {
		d.canaryMonitor.Poll(ctx)
	}

	if d.egressMonitor != nil && d.egressPollInPollOnce {
		d.egressMonitor.Poll(ctx)
	}

	return nil
}

// Run performs an initial poll, starts background polling, and serves HTTP until ctx is canceled.
func (d *Daemon) Run(ctx context.Context) error {
	// Best-effort initial host snapshot so the first /api/v1/status call has data immediately.
	_, _ = d.hostCollector.Poll(ctx)

	pollInterval := d.cfg.Daemon.HostPollInterval
	if pollInterval <= 0 {
		pollInterval = 5 * time.Second
	}

	hostTicker := d.clock.NewTicker(pollInterval)
	defer hostTicker.Stop()

	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-hostTicker.C():
				_, _ = d.hostCollector.Poll(ctx)
			}
		}
	}()

	if d.routerMonitor != nil {
		routerInterval := d.cfg.Router.PollInterval
		if routerInterval <= 0 {
			routerInterval = 30 * time.Second
		}

		routerTicker := d.clock.NewTicker(routerInterval)
		defer routerTicker.Stop()

		go func() {
			_ = d.routerMonitor.Poll(ctx)
			for {
				select {
				case <-ctx.Done():
					return
				case <-routerTicker.C():
					_ = d.routerMonitor.Poll(ctx)
				}
			}
		}()
	}

	if d.canaryMonitor != nil && len(d.cfg.Canaries) > 0 {
		canaryInterval := d.cfg.CanaryPollInterval
		if canaryInterval <= 0 {
			canaryInterval = defaultCanaryPollInterval
		}

		canaryTicker := d.clock.NewTicker(canaryInterval)
		defer canaryTicker.Stop()

		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case <-canaryTicker.C():
					d.canaryMonitor.Poll(ctx)
				}
			}
		}()
	}

	if d.egressResolver != nil && d.events != nil {
		go d.egressResolver.WatchEvents(
			ctx,
			d.events,
		)
	}

	if d.egressMonitor != nil {
		endpointInterval := d.cfg.Router.EndpointPollInterval
		if endpointInterval <= 0 {
			endpointInterval = defaultEndpointPollInterval
		}

		egressTicker := d.clock.NewTicker(endpointInterval)
		defer egressTicker.Stop()

		go func() {
			d.egressMonitor.Poll(ctx)
			for {
				select {
				case <-ctx.Done():
					return
				case <-egressTicker.C():
					d.egressMonitor.Poll(ctx)
				}
			}
		}()
	}

	//nolint:exhaustruct
	srv := &http.Server{
		Addr:              d.cfg.Daemon.Addr(),
		Handler:           d.mux,
		ReadHeaderTimeout: readHeaderTimeout,
		BaseContext: func(_ net.Listener) context.Context {
			return ctx
		},
	}

	errCh := make(
		chan error,
		1,
	)
	go func() {
		err := srv.ListenAndServe()
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(
			context.Background(),
			shutdownTimeout,
		)
		defer cancel()

		if err := srv.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf(
				"shutdown http server: %w",
				err,
			)
		}

		return <-errCh
	}
}

func (d *Daemon) handleStatus(
	w http.ResponseWriter,
	_ *http.Request,
) {
	var routerSnap *router.Snapshot
	if d.routerMonitor != nil {
		snap := d.routerMonitor.Snapshot()
		routerSnap = &snap
	}

	var canaries []canary.Result
	if d.canaryMonitor != nil {
		canaries = d.canaryMonitor.Snapshot()
	}

	var egressSnap *egress.Snapshot
	if d.egressMonitor != nil && d.egressMonitor.HasData() {
		snap := d.egressMonitor.Snapshot()
		egressSnap = &snap
	}

	resp := api.StatusResponse{
		Version:   d.version,
		Timestamp: d.clock.Now(),
		Host:      d.hostCollector.Snapshot(),
		Router:    routerSnap,
		Canaries:  canaries,
		Egress:    egressSnap,
	}
	for _, enrich := range d.enrichers {
		enrich(&resp)
	}

	writeJSON(
		w,
		http.StatusOK,
		resp,
	)
}

func (d *Daemon) handleCheck(
	w http.ResponseWriter,
	r *http.Request,
) {
	var req api.CheckRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(
			w,
			http.StatusBadRequest,
			api.ErrorResponse{
				Error: "invalid JSON request body",
			},
		)
		return
	}

	if d.traceEngine == nil {
		writeJSON(
			w,
			http.StatusServiceUnavailable,
			api.ErrorResponse{
				Error: "domain trace engine unavailable",
			},
		)
		return
	}

	res, err := d.traceEngine.Trace(
		r.Context(),
		req.Domain,
	)
	if err != nil {
		writeJSON(
			w,
			http.StatusBadRequest,
			api.ErrorResponse{
				Error: err.Error(),
			},
		)
		return
	}

	writeJSON(
		w,
		http.StatusOK,
		res,
	)
}

func (d *Daemon) handleHealth(
	w http.ResponseWriter,
	_ *http.Request,
) {
	resp := api.HealthResponse{
		Status:    "ok",
		Version:   d.version,
		Timestamp: d.clock.Now(),
	}
	writeJSON(
		w,
		http.StatusOK,
		resp,
	)
}

func (d *Daemon) handleEvents(
	w http.ResponseWriter,
	r *http.Request,
) {
	limit := 0
	if rawLimit := r.URL.Query().Get("limit"); rawLimit != "" {
		parsed, err := strconv.Atoi(rawLimit)
		if err != nil || parsed < 0 {
			writeJSON(
				w,
				http.StatusBadRequest,
				api.ErrorResponse{
					Error: "invalid limit parameter: must be a non-negative integer",
				},
			)
			return
		}
		limit = parsed
	}

	var evs []events.Event
	if d.events != nil {
		evs = d.events.List(limit)
	}
	if evs == nil {
		evs = []events.Event{}
	}

	writeJSON(
		w,
		http.StatusOK,
		api.EventsResponse{
			Events: evs,
		},
	)
}

func (d *Daemon) handleEventsStream(
	w http.ResponseWriter,
	r *http.Request,
) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeJSON(
			w,
			http.StatusInternalServerError,
			api.ErrorResponse{
				Error: "streaming unsupported",
			},
		)
		return
	}

	if d.events == nil {
		writeJSON(
			w,
			http.StatusServiceUnavailable,
			api.ErrorResponse{
				Error: "event store unavailable",
			},
		)
		return
	}

	sub := d.events.Subscribe(r.Context())

	headers := w.Header()
	headers.Set(
		"Content-Type",
		"text/event-stream",
	)
	headers.Set(
		"Cache-Control",
		"no-cache",
	)
	headers.Set(
		"Connection",
		"keep-alive",
	)
	headers.Set(
		"X-Accel-Buffering",
		"no",
	)

	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprint(
		w,
		": connected\n\n",
	)
	flusher.Flush()

	for {
		select {
		case <-r.Context().Done():
			return
		case ev, open := <-sub:
			if !open {
				return
			}

			payload, err := json.Marshal(ev)
			if err != nil {
				continue
			}

			if _, err := fmt.Fprintf(
				w,
				"id: %d\nevent: %s\ndata: %s\n\n",
				ev.ID,
				ev.Type,
				payload,
			); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

func writeJSON(
	w http.ResponseWriter,
	statusCode int,
	payload any,
) {
	w.Header().Set(
		"Content-Type",
		"application/json",
	)
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(payload)
}
