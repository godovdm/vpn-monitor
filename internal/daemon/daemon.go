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
	"github.com/godovdm/vpn-monitor/internal/events"
	"github.com/godovdm/vpn-monitor/internal/host"
)

const (
	readHeaderTimeout         = 5 * time.Second
	shutdownTimeout           = 5 * time.Second
	defaultCanaryPollInterval = 60 * time.Second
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

// Daemon runs background network monitors and serves the local HTTP/SSE API.
type Daemon struct {
	cfg           config.Config
	clock         clock.Clock
	events        events.Store
	hostCollector *host.Collector
	canaryMonitor *canary.Monitor
	canaryOpts    []canary.Option
	mux           *http.ServeMux
	version       string
	enrichers     []StatusEnricher
}

// New constructs a Daemon with its host collector, canary monitor, event store, and HTTP routes.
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
		cfg:           cfg,
		clock:         clk,
		events:        store,
		hostCollector: collector,
		canaryMonitor: nil,
		canaryOpts:    nil,
		mux:           http.NewServeMux(),
		version:       api.Version,
		enrichers:     nil,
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

	for _, opt := range opts {
		opt(d)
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

// PollOnce executes one synchronous polling cycle across host and Canary monitors.
func (d *Daemon) PollOnce(ctx context.Context) error {
	_, err := d.hostCollector.Poll(ctx)
	if err != nil {
		return err
	}

	if d.canaryMonitor != nil {
		d.canaryMonitor.Poll(ctx)
	}

	return nil
}

// Run performs an initial poll, starts background polling, and serves HTTP until ctx is canceled.
func (d *Daemon) Run(ctx context.Context) error {
	// Best-effort initial snapshot so the first /api/v1/status call has data immediately.
	_ = d.PollOnce(ctx)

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
	var canaries []canary.Result
	if d.canaryMonitor != nil {
		canaries = d.canaryMonitor.Snapshot()
	}

	resp := api.StatusResponse{
		Version:   d.version,
		Timestamp: d.clock.Now(),
		Host:      d.hostCollector.Snapshot(),
		Router:    nil,
		Canaries:  canaries,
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
