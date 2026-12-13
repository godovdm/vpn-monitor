package host

import (
	"slices"
	"testing"
)

func TestRouteGetArgs(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		target string
		want   []string
	}{
		{
			name:   "default route",
			target: "default",
			want:   []string{"-n", "get", "default"},
		},
		{
			name:   "ipv4 address",
			target: "93.184.216.34",
			want:   []string{"-n", "get", "93.184.216.34"},
		},
		{
			name:   "hostname",
			target: "example.com",
			want:   []string{"-n", "get", "example.com"},
		},
		{
			name:   "ipv6 address",
			target: "2606:2800:220:1:248:1893:25c8:1946",
			want:   []string{"-n", "get", "-inet6", "2606:2800:220:1:248:1893:25c8:1946"},
		},
		{
			name:   "ipv6 loopback",
			target: "::1",
			want:   []string{"-n", "get", "-inet6", "::1"},
		},
		{
			name:   "bracketed ipv6 address",
			target: "[2001:db8::1]",
			want:   []string{"-n", "get", "-inet6", "2001:db8::1"},
		},
	}

	for _, tc := range cases {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				got := routeGetArgs(tc.target)
				if !slices.Equal(
					got,
					tc.want,
				) {
					t.Errorf(
						"routeGetArgs(%q) = %v, want %v",
						tc.target,
						got,
						tc.want,
					)
				}
			},
		)
	}
}
