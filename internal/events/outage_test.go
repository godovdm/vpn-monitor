package events_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/godovdm/vpn-monitor/internal/clock"
	"github.com/godovdm/vpn-monitor/internal/events"
)

func TestOutageTrackerComputesDurationWithFakeClock(t *testing.T) {
	t.Parallel()

	start := time.Date(
		2026,
		time.March,
		15,
		10,
		0,
		0,
		0,
		time.UTC,
	)
	clk := clock.NewFake(start)
	tracker := events.NewOutageTracker(clk)

	recordedAt := tracker.RecordFailure("outbound:MAIN-out")
	if !recordedAt.Equal(start) {
		t.Fatalf(
			"RecordFailure() = %v, want %v",
			recordedAt,
			start,
		)
	}

	// Duplicate failure must preserve the original failure timestamp.
	clk.Advance(30 * time.Second)
	secondAt := tracker.RecordFailure("outbound:MAIN-out")
	if !secondAt.Equal(start) {
		t.Fatalf(
			"second RecordFailure() = %v, want original %v",
			secondAt,
			start,
		)
	}

	activeDur, active := tracker.ActiveDuration("outbound:MAIN-out")
	if !active || activeDur != 30*time.Second {
		t.Fatalf(
			"ActiveDuration() = (%v, %v), want (30s, true)",
			activeDur,
			active,
		)
	}

	clk.Advance(2 * time.Minute)
	dur, ok := tracker.Resolve("outbound:MAIN-out")
	if !ok {
		t.Fatal("Resolve() ok = false, want true")
	}
	wantDur := 2*time.Minute + 30*time.Second
	if dur != wantDur {
		t.Fatalf(
			"Resolve() duration = %v, want %v",
			dur,
			wantDur,
		)
	}

	// Resolving again after recovery must report no active outage.
	if dur2, ok2 := tracker.Resolve("outbound:MAIN-out"); ok2 || dur2 != 0 {
		t.Fatalf(
			"second Resolve() = (%v, %v), want (0, false)",
			dur2,
			ok2,
		)
	}
}

func TestRingStoreAttachesOutageDurationOnRecovery(t *testing.T) {
	t.Parallel()

	start := time.Date(
		2026,
		time.March,
		15,
		12,
		0,
		0,
		0,
		time.UTC,
	)
	clk := clock.NewFake(start)
	store := events.NewRingStore(
		50,
		events.WithClock(clk),
	)

	cases := []struct {
		name      string
		downType  string
		upType    string
		target    string
		outageDur time.Duration
	}{
		{
			name:      "outbound",
			downType:  events.TypeOutboundDown,
			upType:    events.TypeOutboundRecovered,
			target:    "MAIN-out",
			outageDur: 45 * time.Second,
		},
		{
			name:      "endpoint",
			downType:  events.TypeEndpointDown,
			upType:    events.TypeEndpointRecovered,
			target:    "185.1.2.3:443",
			outageDur: 3 * time.Minute,
		},
		{
			name:      "canary",
			downType:  events.TypeCanaryDown,
			upType:    events.TypeCanaryRecovered,
			target:    "google.com",
			outageDur: 90 * time.Second,
		},
		{
			name:      "router",
			downType:  events.TypeRouterOffline,
			upType:    events.TypeRouterOnline,
			target:    "router",
			outageDur: 5 * time.Minute,
		},
		{
			name:      "vpn",
			downType:  events.TypeVPNDown,
			upType:    events.TypeVPNUp,
			target:    "utun3",
			outageDur: 15 * time.Second,
		},
	}

	// Initial vpn.up without prior vpn.down must have zero duration.
	initialUp := store.Append(events.Event{
		ID:        0,
		Timestamp: time.Time{},
		Type:      events.TypeVPNUp,
		Target:    "utun3",
		Message:   "NetBird connected",
		Duration:  0,
	})
	if initialUp.Duration != 0 {
		t.Fatalf(
			"initial vpn.up Duration = %v, want 0",
			initialUp.Duration,
		)
	}
	if !initialUp.Timestamp.Equal(start) {
		t.Fatalf(
			"initial vpn.up Timestamp = %v, want %v",
			initialUp.Timestamp,
			start,
		)
	}

	for _, tc := range cases {
		store.Append(events.Event{
			ID:        0,
			Timestamp: time.Time{},
			Type:      tc.downType,
			Target:    tc.target,
			Message:   fmt.Sprintf("%s down", tc.name),
			Duration:  0,
		})

		clk.Advance(tc.outageDur)

		recovered := store.Append(events.Event{
			ID:        0,
			Timestamp: time.Time{},
			Type:      tc.upType,
			Target:    tc.target,
			Message:   fmt.Sprintf("%s recovered", tc.name),
			Duration:  0,
		})

		if recovered.Duration != tc.outageDur {
			t.Errorf(
				"%s recovery Duration = %v, want %v",
				tc.name,
				recovered.Duration,
				tc.outageDur,
			)
		}
	}
}

func TestRingStoreEvictionEdgeCasesAndConcurrentSubscribers(t *testing.T) {
	t.Parallel()

	store := events.NewRingStore(2)

	if got := store.List(10); len(got) != 0 {
		t.Fatalf(
			"empty store List(10) len = %d, want 0",
			len(got),
		)
	}

	ctx1, cancel1 := context.WithCancel(context.Background())
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()

	sub1 := store.Subscribe(ctx1)
	sub2 := store.Subscribe(ctx2)

	for i := 1; i <= 5; i++ {
		store.Append(events.Event{
			ID:        0,
			Timestamp: time.Now().UTC(),
			Type:      events.TypeDNSChanged,
			Target:    "dns",
			Message:   fmt.Sprintf("ev-%d", i),
			Duration:  0,
		})
	}

	// Both subscribers must receive all 5 events.
	for i := 1; i <= 5; i++ {
		wantMsg := fmt.Sprintf(
			"ev-%d",
			i,
		)
		ev1 := <-sub1
		ev2 := <-sub2
		if ev1.Message != wantMsg || ev2.Message != wantMsg {
			t.Fatalf(
				"event #%d mismatch: sub1=%q sub2=%q want=%q",
				i,
				ev1.Message,
				ev2.Message,
				wantMsg,
			)
		}
	}

	// Cancel sub1 and verify sub2 still receives new events.
	cancel1()
	select {
	case _, ok := <-sub1:
		if ok {
			t.Fatal("expected sub1 to close after cancel")
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for sub1 close")
	}

	store.Append(events.Event{
		ID:        0,
		Timestamp: time.Now().UTC(),
		Type:      events.TypeRouteChanged,
		Target:    "default",
		Message:   "ev-6",
		Duration:  0,
	})

	select {
	case got := <-sub2:
		if got.Message != "ev-6" {
			t.Fatalf(
				"sub2 got %q, want ev-6",
				got.Message,
			)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for sub2 event after sub1 unsubscribed")
	}

	// Ring buffer capacity is 2: only ev-5 and ev-6 should remain.
	remaining := store.List(0)
	if len(remaining) != 2 || remaining[0].Message != "ev-5" || remaining[1].Message != "ev-6" {
		t.Fatalf(
			"List(0) = %+v, want [ev-5, ev-6]",
			remaining,
		)
	}
	if neg := store.List(-5); len(neg) != 2 {
		t.Fatalf(
			"List(-5) len = %d, want 2",
			len(neg),
		)
	}
	if over := store.List(99); len(over) != 2 {
		t.Fatalf(
			"List(99) len = %d, want 2",
			len(over),
		)
	}
}
