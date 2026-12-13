package egress

import "time"

// Info describes the external Egress identity (IP, geo, ASN) observed by a destination website.
type Info struct {
	IP        string    `json:"ip"`
	Country   string    `json:"country,omitempty"`
	City      string    `json:"city,omitempty"`
	ASN       string    `json:"asn,omitempty"`
	Org       string    `json:"org,omitempty"`
	Source    string    `json:"source,omitempty"`
	FetchedAt time.Time `json:"fetched_at,omitempty"`
}

// EndpointReachability represents the direct ISP TCP reachability state of an Outbound Endpoint.
type EndpointReachability string

const (
	EndpointOK          EndpointReachability = "OK"
	EndpointUnreachable EndpointReachability = "UNREACHABLE"
)

// EndpointStatus holds the latest direct TCP probe result for a configured Outbound Endpoint.
type EndpointStatus struct {
	Outbound    string               `json:"outbound"`
	Address     string               `json:"address"`
	Interface   string               `json:"interface"`
	Status      EndpointReachability `json:"status"`
	LatencyMs   int                  `json:"latency_ms,omitempty"`
	LastError   string               `json:"last_error,omitempty"`
	LastChecked time.Time            `json:"last_checked,omitempty"`
}

// Snapshot holds the latest Egress GeoIP data and Outbound Endpoint TCP reachability results.
type Snapshot struct {
	LocalVPNs map[string]Info           `json:"local_vpns,omitempty"`
	Outbounds map[string]Info           `json:"outbounds,omitempty"`
	Endpoints map[string]EndpointStatus `json:"endpoints,omitempty"`
	UpdatedAt time.Time                 `json:"updated_at,omitempty"`
}
