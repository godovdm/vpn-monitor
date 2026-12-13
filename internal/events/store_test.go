package events_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/godovdm/vpn-monitor/internal/events"
)

func TestRingStoreAppendListAndEviction(t *testing.T) {
	t.Parallel()

	var store events.Store = events.NewRingStore(3)
	base := time.Date(
		2026,
		time.March,
		15,
		10,
		0,
		0,
		0,
		time.UTC,
	)

	for i := 1; i <= 5; i++ {
		recorded := store.Append(events.Event{
			ID:        0,
			Timestamp: base.Add(time.Duration(i) * time.Second),
			Type:      events.TypeVPNUp,
			Target:    fmt.Sprintf("utun%d", i),
			Message:   fmt.Sprintf("event-%d", i),
			Duration:  0,
		})
		if recorded.ID != uint64(i) {
			t.Fatalf(
				"Append #%d returned ID=%d, want %d",
				i,
				recorded.ID,
				i,
			)
		}
	}

	all := store.List(0)
	if len(all) != 3 {
		t.Fatalf(
			"List(0) len = %d, want 3",
			len(all),
		)
	}
	wantMessages := []string{"event-3", "event-4", "event-5"}
	for idx, want := range wantMessages {
		if all[idx].Message != want {
			t.Errorf(
				"all[%d].Message = %q, want %q",
				idx,
				all[idx].Message,
				want,
			)
		}
	}

	lastTwo := store.List(2)
	if len(lastTwo) != 2 {
		t.Fatalf(
			"List(2) len = %d, want 2",
			len(lastTwo),
		)
	}
	if lastTwo[0].Message != "event-4" || lastTwo[1].Message != "event-5" {
		t.Errorf(
			"List(2) messages = [%q, %q], want [event-4, event-5]",
			lastTwo[0].Message,
			lastTwo[1].Message,
		)
	}
}

func TestRingStoreSubscribeAndUnsubscribe(t *testing.T) {
	t.Parallel()

	store := events.NewRingStore(10)
	ctx, cancel := context.WithCancel(context.Background())

	sub := store.Subscribe(ctx)

	ev := events.Event{
		ID:        0,
		Timestamp: time.Now().UTC(),
		Type:      events.TypeDNSChanged,
		Target:    "dns",
		Message:   "DNS changed",
		Duration:  0,
	}
	recorded := store.Append(ev)

	select {
	case got := <-sub:
		if got.ID != recorded.ID || got.Type != events.TypeDNSChanged {
			t.Fatalf(
				"subscriber got %+v, want %+v",
				got,
				recorded,
			)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for subscribed event")
	}

	cancel()

	// Channel must close promptly after context cancellation.
	select {
	case _, ok := <-sub:
		if ok {
			t.Fatal("expected subscriber channel to be closed after cancel")
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for subscriber channel close")
	}
}
