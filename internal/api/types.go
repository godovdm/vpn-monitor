package api

import (
	"time"

	"github.com/godovdm/vpn-monitor/internal/canary"
	"github.com/godovdm/vpn-monitor/internal/egress"
	"github.com/godovdm/vpn-monitor/internal/events"
	"github.com/godovdm/vpn-monitor/internal/host"
	"github.com/godovdm/vpn-monitor/internal/router"
	"github.com/godovdm/vpn-monitor/internal/trace"
)

// Version is the default daemon/API version string.
const Version = "0.1.0-dev"

// StatusResponse is the JSON payload returned by GET /api/v1/status.
type StatusResponse struct {
	Version   string           `json:"version"`
	Timestamp time.Time        `json:"timestamp"`
	Host      host.Snapshot    `json:"host"`
	Router    *router.Snapshot `json:"router,omitempty"`
	Canaries  []canary.Result  `json:"canaries,omitempty"`
	Egress    *egress.Snapshot `json:"egress,omitempty"`
}

// HealthResponse is the JSON payload returned by GET /api/v1/health.
type HealthResponse struct {
	Status    string    `json:"status"`
	Version   string    `json:"version"`
	Timestamp time.Time `json:"timestamp"`
}

// EventsResponse is the JSON payload returned by GET /api/v1/events.
type EventsResponse struct {
	Events []events.Event `json:"events"`
}

// CheckRequest is the JSON payload sent to POST /api/v1/check.
type CheckRequest struct {
	Domain string `json:"domain"`
}

// CheckResponse is the JSON payload returned by POST /api/v1/check.
type CheckResponse = trace.Result

// ErrorResponse is the JSON payload returned on API error responses.
type ErrorResponse struct {
	Error string `json:"error"`
}
