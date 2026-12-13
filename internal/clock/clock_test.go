package clock_test

import (
	"testing"
	"time"

	"github.com/godovdm/vpn-monitor/internal/clock"
)

func TestFakeClockNowAndAdvance(t *testing.T) {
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
	if !clk.Now().Equal(start) {
		t.Fatalf(
			"expected Now()=%v, got %v",
			start,
			clk.Now(),
		)
	}

	clk.Advance(30 * time.Second)
	want := start.Add(30 * time.Second)
	if !clk.Now().Equal(want) {
		t.Fatalf(
			"expected Now()=%v after Advance, got %v",
			want,
			clk.Now(),
		)
	}
}

func TestFakeClockTickerTriggersOnAdvance(t *testing.T) {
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
	ticker := clk.NewTicker(10 * time.Second)
	defer ticker.Stop()

	clk.Advance(5 * time.Second)
	select {
	case got := <-ticker.C():
		t.Fatalf(
			"unexpected tick before interval elapsed: %v",
			got,
		)
	default:
	}

	clk.Advance(5 * time.Second)
	select {
	case got := <-ticker.C():
		want := start.Add(10 * time.Second)
		if !got.Equal(want) {
			t.Fatalf(
				"expected tick at %v, got %v",
				want,
				got,
			)
		}
	default:
		t.Fatal("expected tick after advancing to interval")
	}
}

func TestRealClockReturnsCurrentTime(t *testing.T) {
	t.Parallel()

	clk := clock.NewReal()
	before := time.Now()
	got := clk.Now()
	after := time.Now()

	if got.Before(before) || got.After(after) {
		t.Fatalf(
			"RealClock.Now()=%v outside [%v, %v]",
			got,
			before,
			after,
		)
	}
}
