package api_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/godovdm/vpn-monitor/internal/api"
	"github.com/godovdm/vpn-monitor/internal/events"
	"github.com/godovdm/vpn-monitor/internal/host"
	"github.com/godovdm/vpn-monitor/internal/trace"
)

func TestClientStatusAndHealth(t *testing.T) {
	t.Parallel()

	now := time.Date(
		2026,
		time.March,
		15,
		12,
		0,
		0,
		0,
		time.UTC,
	)

	srv := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter,
		r *http.Request,
	) {
		w.Header().Set(
			"Content-Type",
			"application/json",
		)
		switch r.URL.Path {
		case "/api/v1/status":
			_ = json.NewEncoder(w).Encode(api.StatusResponse{
				Version:   api.Version,
				Timestamp: now,
				Host: host.Snapshot{
					Interfaces: nil,
					LocalVPNs:  nil,
					DefaultRoute: host.Route{
						Interface: "en0",
						Gateway:   "192.168.2.1",
					},
					DNSServers: []string{"192.168.2.1"},
					UpdatedAt:  now,
				},
				Router:   nil,
				Canaries: nil,
				Egress:   nil,
			})
		case "/api/v1/health":
			_ = json.NewEncoder(w).Encode(api.HealthResponse{
				Status:    "ok",
				Version:   api.Version,
				Timestamp: now,
			})
		default:
			http.NotFound(
				w,
				r,
			)
		}
	}))
	defer srv.Close()

	client := api.NewClient(
		srv.URL+"/",
		srv.Client(),
	)
	if client.BaseURL() != srv.URL {
		t.Errorf(
			"BaseURL() = %q, want %q",
			client.BaseURL(),
			srv.URL,
		)
	}

	status, err := client.Status(context.Background())
	if err != nil {
		t.Fatalf(
			"Status() error: %v",
			err,
		)
	}
	if status.Version != api.Version || status.Host.DefaultRoute.Interface != "en0" {
		t.Errorf(
			"Status() = %+v, want version %s and route en0",
			status,
			api.Version,
		)
	}

	health, err := client.Health(context.Background())
	if err != nil {
		t.Fatalf(
			"Health() error: %v",
			err,
		)
	}
	if health.Status != "ok" || health.Version != api.Version {
		t.Errorf(
			"Health() = %+v, want ok/%s",
			health,
			api.Version,
		)
	}
}

func TestClientEvents(t *testing.T) {
	t.Parallel()

	now := time.Date(
		2026,
		time.March,
		15,
		12,
		5,
		0,
		0,
		time.UTC,
	)

	var lastQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter,
		r *http.Request,
	) {
		lastQuery = r.URL.RawQuery
		w.Header().Set(
			"Content-Type",
			"application/json",
		)
		if r.URL.Query().Get("limit") == "1" {
			_ = json.NewEncoder(w).Encode(api.EventsResponse{
				Events: nil,
			})
			return
		}
		_ = json.NewEncoder(w).Encode(api.EventsResponse{
			Events: []events.Event{
				{
					ID:        1,
					Timestamp: now,
					Type:      events.TypeVPNUp,
					Target:    "NetBird",
					Message:   "connected",
					Duration:  0,
				},
			},
		})
	}))
	defer srv.Close()

	client := api.NewClient(
		srv.URL,
		srv.Client(),
	)

	evs, err := client.Events(
		context.Background(),
		5,
	)
	if err != nil {
		t.Fatalf(
			"Events(5) error: %v",
			err,
		)
	}
	if lastQuery != "limit=5" {
		t.Errorf(
			"query = %q, want limit=5",
			lastQuery,
		)
	}
	if len(evs) != 1 || evs[0].Type != events.TypeVPNUp {
		t.Errorf(
			"Events(5) = %+v, want 1 vpn.up event",
			evs,
		)
	}

	empty, err := client.Events(
		context.Background(),
		1,
	)
	if err != nil {
		t.Fatalf(
			"Events(1) error: %v",
			err,
		)
	}
	if empty == nil || len(empty) != 0 {
		t.Errorf(
			"Events(1) = %#v, want non-nil empty slice",
			empty,
		)
	}
}

func TestClientStreamEventsSSEParsing(t *testing.T) {
	t.Parallel()

	now := time.Date(
		2026,
		time.March,
		15,
		12,
		10,
		0,
		0,
		time.UTC,
	)

	ev1 := events.Event{
		ID:        10,
		Timestamp: now,
		Type:      events.TypeOutboundDown,
		Target:    "MAIN-out",
		Message:   "timeout",
		Duration:  0,
	}
	ev2 := events.Event{
		ID:        11,
		Timestamp: now.Add(2 * time.Minute),
		Type:      events.TypeOutboundRecovered,
		Target:    "MAIN-out",
		Message:   "recovered",
		Duration:  2 * time.Minute,
	}
	raw1, err := json.Marshal(ev1)
	if err != nil {
		t.Fatalf(
			"marshal ev1: %v",
			err,
		)
	}
	raw2, err := json.Marshal(ev2)
	if err != nil {
		t.Fatalf(
			"marshal ev2: %v",
			err,
		)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter,
		r *http.Request,
	) {
		if r.Header.Get("Accept") != "text/event-stream" {
			t.Errorf(
				"Accept header = %q, want text/event-stream",
				r.Header.Get("Accept"),
			)
		}
		w.Header().Set(
			"Content-Type",
			"text/event-stream",
		)
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(
			w,
			": connected\n\nid: 10\nevent: outbound.down\ndata: %s\n\nid: 11\nevent: outbound.recovered\ndata: %s\n\n",
			raw1,
			raw2,
		)
	}))
	defer srv.Close()

	client := api.NewClient(
		srv.URL,
		srv.Client(),
	)

	var got []events.Event
	if err := client.StreamEvents(
		context.Background(),
		func(ev events.Event) error {
			got = append(
				got,
				ev,
			)
			return nil
		},
	); err != nil {
		t.Fatalf(
			"StreamEvents() error: %v",
			err,
		)
	}

	if len(got) != 2 {
		t.Fatalf(
			"len(got) = %d, want 2: %+v",
			len(got),
			got,
		)
	}
	if got[0].ID != 10 || got[0].Type != events.TypeOutboundDown {
		t.Errorf(
			"got[0] = %+v, want ID 10 outbound.down",
			got[0],
		)
	}
	if got[1].ID != 11 || got[1].Duration != 2*time.Minute {
		t.Errorf(
			"got[1] = %+v, want ID 11 duration 2m",
			got[1],
		)
	}
}

func TestClientCheckSuccessAndErrors(t *testing.T) {
	t.Parallel()

	now := time.Date(
		2026,
		time.March,
		15,
		12,
		15,
		0,
		0,
		time.UTC,
	)

	srv := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter,
		r *http.Request,
	) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/check" {
			http.NotFound(
				w,
				r,
			)
			return
		}
		var req api.CheckRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set(
			"Content-Type",
			"application/json",
		)
		if req.Domain == "bad" {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(api.ErrorResponse{
				Error: "invalid domain",
			})
			return
		}
		_ = json.NewEncoder(w).Encode(trace.Result{
			Domain:    req.Domain,
			Timestamp: now,
			DNS: trace.DNSResult{
				Status:    trace.DNSStatusOK,
				IPs:       []string{"93.184.216.34"},
				Server:    "192.168.2.1",
				LatencyMs: 8,
				Note:      "",
				Error:     "",
			},
			Mac: trace.MacRouteResult{
				Interface:        "en0",
				Gateway:          "192.168.2.1",
				LocalVPN:         "",
				LocalVPNBypassed: true,
				Error:            "",
			},
			Router: trace.RouterResult{
				Status:       trace.RouterStatusMatched,
				Outbound:     "MAIN-out",
				Chains:       []string{"MAIN-out"},
				Rule:         "RuleSet",
				RawRule:      "RuleSet",
				BypassedBy:   "",
				ConnectionID: "c1",
				Error:        "",
			},
			Egress: nil,
			Reachability: trace.ReachabilityResult{
				Status:       trace.ReachabilityOK,
				FailureStage: "",
				TCP:          nil,
				TLS:          nil,
				HTTP:         nil,
				TotalMs:      42,
				Error:        "",
			},
		})
	}))
	defer srv.Close()

	client := api.NewClient(
		srv.URL,
		srv.Client(),
	)

	res, err := client.Check(
		context.Background(),
		"example.com",
	)
	if err != nil {
		t.Fatalf(
			"Check(example.com) error: %v",
			err,
		)
	}
	if res.Domain != "example.com" || res.Router.Outbound != "MAIN-out" {
		t.Errorf(
			"Check() = %+v, want example.com via MAIN-out",
			res,
		)
	}

	_, err = client.Check(
		context.Background(),
		"bad",
	)
	if err == nil || !strings.Contains(
		err.Error(),
		"invalid domain",
	) {
		t.Errorf(
			"Check(bad) err = %v, want error containing 'invalid domain'",
			err,
		)
	}
}

func TestClientDistinguishesTimeoutFromDaemonUnreachable(t *testing.T) {
	t.Parallel()

	// Case 1: slow server triggers client timeout -> must NOT be ErrDaemonUnreachable.
	release := make(chan struct{})
	slowSrv := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter,
		r *http.Request,
	) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer func() {
		close(release)
		slowSrv.Close()
	}()

	//nolint:exhaustruct
	shortTimeoutHTTP := &http.Client{
		Timeout: 60 * time.Millisecond,
	}
	slowClient := api.NewClient(
		slowSrv.URL,
		shortTimeoutHTTP,
	)

	_, err := slowClient.Check(
		context.Background(),
		"slow.example",
	)
	if err == nil {
		t.Fatal("expected timeout error from slow Check, got nil")
	}
	if errors.Is(err, api.ErrDaemonUnreachable) {
		t.Errorf(
			"timed-out Check was misclassified as ErrDaemonUnreachable: %v",
			err,
		)
	}
	if !strings.Contains(
		strings.ToLower(err.Error()),
		"timed out",
	) {
		t.Errorf(
			"expected 'timed out' in error message, got: %v",
			err,
		)
	}

	// Case 2: context deadline exceeded -> must NOT be ErrDaemonUnreachable.
	ctx, cancel := context.WithTimeout(
		context.Background(),
		50*time.Millisecond,
	)
	defer cancel()
	ctxClient := api.NewClient(
		slowSrv.URL,
		slowSrv.Client(),
	)
	_, err = ctxClient.Status(ctx)
	if err == nil {
		t.Fatal("expected deadline error from Status, got nil")
	}
	if errors.Is(err, api.ErrDaemonUnreachable) {
		t.Errorf(
			"context deadline exceeded was misclassified as ErrDaemonUnreachable: %v",
			err,
		)
	}

	// Case 3: closed server (connection refused) -> MUST be ErrDaemonUnreachable.
	deadSrv := httptest.NewServer(http.HandlerFunc(func(
		w http.ResponseWriter,
		_ *http.Request,
	) {
		w.WriteHeader(http.StatusOK)
	}))
	deadURL := deadSrv.URL
	deadSrv.Close()

	deadClient := api.NewClient(
		deadURL,
		nil,
	)
	_, err = deadClient.Check(
		context.Background(),
		"example.com",
	)
	if !errors.Is(err, api.ErrDaemonUnreachable) {
		t.Errorf(
			"connection refused Check err = %v, want ErrDaemonUnreachable",
			err,
		)
	}
}
