package cli_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/godovdm/vpn-monitor/internal/cli"
	"github.com/godovdm/vpn-monitor/internal/clock"
	"github.com/godovdm/vpn-monitor/internal/config"
	"github.com/godovdm/vpn-monitor/internal/daemon"
	"github.com/godovdm/vpn-monitor/internal/events"
	"github.com/godovdm/vpn-monitor/internal/host"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buf.String()
}

func newTestDaemonWithEvents(
	t *testing.T,
) (*httptest.Server, *events.RingStore, *clock.FakeClock) {
	t.Helper()

	now := time.Date(
		2026,
		time.March,
		15,
		18,
		0,
		0,
		0,
		time.UTC,
	)
	clk := clock.NewFake(now)
	store := events.NewRingStore(
		50,
		events.WithClock(clk),
	)
	probe := &fakeHostProbe{
		interfaces: []host.Interface{
			{
				Name:       "en0",
				IPv4:       []string{"192.168.1.42"},
				IPv6:       nil,
				IsUp:       true,
				IsLoopback: false,
			},
		},
		defaultRoute: host.Route{
			Interface: "en0",
			Gateway:   "192.168.1.1",
		},
		dnsServers: []string{"192.168.2.1"},
		processes:  nil,
	}

	d := daemon.New(
		config.Default(),
		probe,
		store,
		clk,
	)

	srv := httptest.NewServer(d.Handler())
	t.Cleanup(srv.Close)

	return srv, store, clk
}

func TestCLIEventsHumanOutputAndLimit(t *testing.T) {
	t.Parallel()

	srv, store, clk := newTestDaemonWithEvents(t)

	store.Append(events.Event{
		ID:        0,
		Timestamp: time.Time{},
		Type:      events.TypeOutboundDown,
		Target:    "MAIN-out",
		Message:   "MAIN-out is DEAD",
		Duration:  0,
	})
	clk.Advance(2*time.Minute + 30*time.Second)
	store.Append(events.Event{
		ID:        0,
		Timestamp: time.Time{},
		Type:      events.TypeOutboundRecovered,
		Target:    "MAIN-out",
		Message:   "MAIN-out recovered",
		Duration:  0,
	})
	clk.Advance(5 * time.Second)
	store.Append(events.Event{
		ID:        0,
		Timestamp: time.Time{},
		Type:      events.TypeDNSChanged,
		Target:    "dns",
		Message:   "DNS changed",
		Duration:  0,
	})

	var stdout bytes.Buffer
	var stderr bytes.Buffer

	code := cli.Run(
		context.Background(),
		[]string{"events", "--server", srv.URL},
		&stdout,
		&stderr,
	)
	if code != 0 {
		t.Fatalf(
			"Run(events) exit code = %d, stderr = %q",
			code,
			stderr.String(),
		)
	}

	out := stdout.String()
	for _, want := range []string{
		"outbound.down",
		"outbound.recovered",
		"MAIN-out",
		"2m30s",
		"dns.changed",
	} {
		if !strings.Contains(
			out,
			want,
		) {
			t.Errorf(
				"events output missing %q:\n%s",
				want,
				out,
			)
		}
	}

	// Verify --limit restricts output to most recent N events.
	stdout.Reset()
	stderr.Reset()
	code = cli.Run(
		context.Background(),
		[]string{"events", "--limit", "1", "--server", srv.URL},
		&stdout,
		&stderr,
	)
	if code != 0 {
		t.Fatalf(
			"Run(events --limit 1) exit code = %d, stderr = %q",
			code,
			stderr.String(),
		)
	}
	limitedOut := stdout.String()
	if !strings.Contains(
		limitedOut,
		"dns.changed",
	) {
		t.Errorf(
			"limited output missing dns.changed:\n%s",
			limitedOut,
		)
	}
	if strings.Contains(
		limitedOut,
		"outbound.down",
	) {
		t.Errorf(
			"limited output should not contain outbound.down:\n%s",
			limitedOut,
		)
	}
}

func TestCLIEventsJSONOutput(t *testing.T) {
	t.Parallel()

	srv, store, clk := newTestDaemonWithEvents(t)

	store.Append(events.Event{
		ID:        0,
		Timestamp: time.Time{},
		Type:      events.TypeEndpointDown,
		Target:    "185.1.2.3:443",
		Message:   "endpoint unreachable",
		Duration:  0,
	})
	clk.Advance(1 * time.Minute)
	store.Append(events.Event{
		ID:        0,
		Timestamp: time.Time{},
		Type:      events.TypeEndpointRecovered,
		Target:    "185.1.2.3:443",
		Message:   "endpoint reachable",
		Duration:  0,
	})

	var stdout bytes.Buffer
	var stderr bytes.Buffer

	code := cli.Run(
		context.Background(),
		[]string{"events", "--json", "--server", srv.URL},
		&stdout,
		&stderr,
	)
	if code != 0 {
		t.Fatalf(
			"Run(events --json) exit code = %d, stderr = %q",
			code,
			stderr.String(),
		)
	}

	var parsed []events.Event
	if err := json.Unmarshal(
		stdout.Bytes(),
		&parsed,
	); err != nil {
		t.Fatalf(
			"invalid JSON output: %v\nraw:\n%s",
			err,
			stdout.String(),
		)
	}
	if len(parsed) != 2 {
		t.Fatalf(
			"len(parsed) = %d, want 2",
			len(parsed),
		)
	}
	if parsed[1].Duration != time.Minute {
		t.Errorf(
			"parsed[1].Duration = %v, want 1m",
			parsed[1].Duration,
		)
	}
}

func TestCLIEventsFollowHumanCleanCancel(t *testing.T) {
	t.Parallel()

	srv, store, clk := newTestDaemonWithEvents(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var stdout syncBuffer
	var stderr syncBuffer
	exitCh := make(
		chan int,
		1,
	)

	go func() {
		exitCh <- cli.Run(
			ctx,
			[]string{"events", "--follow", "--server", srv.URL},
			&stdout,
			&stderr,
		)
	}()

	// Wait briefly for SSE subscription to establish.
	time.Sleep(50 * time.Millisecond)

	store.Append(events.Event{
		ID:        0,
		Timestamp: time.Time{},
		Type:      events.TypeCanaryDown,
		Target:    "google.com",
		Message:   "google.com failed",
		Duration:  0,
	})
	clk.Advance(20 * time.Second)
	store.Append(events.Event{
		ID:        0,
		Timestamp: time.Time{},
		Type:      events.TypeCanaryRecovered,
		Target:    "google.com",
		Message:   "google.com ok",
		Duration:  0,
	})

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		out := stdout.String()
		if strings.Contains(
			out,
			"canary.recovered",
		) && strings.Contains(
			out,
			"20s",
		) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	out := stdout.String()
	if !strings.Contains(
		out,
		"canary.recovered",
	) || !strings.Contains(
		out,
		"20s",
	) {
		t.Fatalf(
			"follow output missing live recovery event with duration:\n%s",
			out,
		)
	}

	cancel()
	select {
	case code := <-exitCh:
		if code != 0 {
			t.Fatalf(
				"Run(events --follow) exit code = %d, want 0 (stderr=%q)",
				code,
				stderr.String(),
			)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for follow command to exit on cancel")
	}
}

func TestCLIEventsFollowJSONOutputsNDJSON(t *testing.T) {
	t.Parallel()

	srv, store, _ := newTestDaemonWithEvents(t)

	// Pre-populate one historical event.
	store.Append(events.Event{
		ID:        0,
		Timestamp: time.Time{},
		Type:      events.TypeDNSChanged,
		Target:    "dns",
		Message:   "initial dns change",
		Duration:  0,
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	pr, pw := io.Pipe()
	var stderr syncBuffer
	exitCh := make(
		chan int,
		1,
	)

	go func() {
		defer pw.Close()
		exitCh <- cli.Run(
			ctx,
			[]string{"events", "--follow", "--json", "--server", srv.URL},
			pw,
			&stderr,
		)
	}()

	scanner := bufio.NewScanner(pr)
	if !scanner.Scan() {
		t.Fatalf(
			"failed reading historical NDJSON line: %v",
			scanner.Err(),
		)
	}
	var first events.Event
	if err := json.Unmarshal(
		scanner.Bytes(),
		&first,
	); err != nil {
		t.Fatalf(
			"unmarshal historical NDJSON line: %v",
			err,
		)
	}
	if first.Type != events.TypeDNSChanged {
		t.Fatalf(
			"first.Type = %q, want dns.changed",
			first.Type,
		)
	}

	// Give SSE subscription a brief moment, then emit a live event.
	time.Sleep(50 * time.Millisecond)
	store.Append(events.Event{
		ID:        0,
		Timestamp: time.Time{},
		Type:      events.TypeRouteChanged,
		Target:    "default",
		Message:   "live route change",
		Duration:  0,
	})

	if !scanner.Scan() {
		t.Fatalf(
			"failed reading live NDJSON line: %v",
			scanner.Err(),
		)
	}
	var second events.Event
	if err := json.Unmarshal(
		scanner.Bytes(),
		&second,
	); err != nil {
		t.Fatalf(
			"unmarshal live NDJSON line: %v",
			err,
		)
	}
	if second.Type != events.TypeRouteChanged {
		t.Fatalf(
			"second.Type = %q, want route.changed",
			second.Type,
		)
	}

	cancel()
	select {
	case code := <-exitCh:
		if code != 0 {
			t.Fatalf(
				"Run(events --follow --json) exit code = %d, want 0 (stderr=%q)",
				code,
				stderr.String(),
			)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for follow --json to exit on cancel")
	}
}

func TestCLIEventsWhenDaemonStoppedReturnsHelpfulHint(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(nil)
	closedURL := srv.URL
	srv.Close()

	var stdout bytes.Buffer
	var stderr bytes.Buffer

	code := cli.Run(
		context.Background(),
		[]string{"events", "--server", closedURL},
		&stdout,
		&stderr,
	)
	if code == 0 {
		t.Fatal("expected non-zero exit code when daemon is stopped")
	}

	if !strings.Contains(
		stderr.String(),
		"vpn-monitor serve",
	) {
		t.Errorf(
			"stderr should instruct how to start daemon ('vpn-monitor serve'), got: %q",
			stderr.String(),
		)
	}
}
