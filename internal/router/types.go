package router

import "time"

// State represents the reachability state of the router Clash API.
type State string

const (
	StateOnline  State = "ONLINE"
	StateOffline State = "OFFLINE"
)

// OutboundStatus represents the health classification of a router Outbound.
type OutboundStatus string

const (
	OutboundOK   OutboundStatus = "OK"
	OutboundSLOW OutboundStatus = "SLOW"
	OutboundDEAD OutboundStatus = "DEAD"
)

// Proxy represents a single entry returned by Clash API GET /proxies.
type Proxy struct {
	Name  string   `json:"name"`
	Type  string   `json:"type"`
	Now   string   `json:"now,omitempty"`
	All   []string `json:"all,omitempty"`
	Alive bool     `json:"alive"`
}

// ConnectionMetadata describes the network tuple of an active Clash connection.
type ConnectionMetadata struct {
	Network         string `json:"network"`
	Type            string `json:"type"`
	SourceIP        string `json:"sourceIP"`
	DestinationIP   string `json:"destinationIP"`
	SourcePort      string `json:"sourcePort"`
	DestinationPort string `json:"destinationPort"`
	Host            string `json:"host"`
	DNSMode         string `json:"dnsMode,omitempty"`
	ProcessPath     string `json:"processPath,omitempty"`
}

// Connection represents a single active connection from Clash API GET /connections.
type Connection struct {
	ID          string             `json:"id"`
	Metadata    ConnectionMetadata `json:"metadata"`
	Upload      int64              `json:"upload"`
	Download    int64              `json:"download"`
	Start       time.Time          `json:"start"`
	Chains      []string           `json:"chains"`
	Rule        string             `json:"rule"`
	RulePayload string             `json:"rulePayload"`
}

// ConnectionsResponse is the JSON payload returned by Clash API GET /connections.
type ConnectionsResponse struct {
	DownloadTotal int64        `json:"downloadTotal"`
	UploadTotal   int64        `json:"uploadTotal"`
	Connections   []Connection `json:"connections"`
}

// Outbound holds the monitored health state of a single router Outbound.
type Outbound struct {
	Name                string         `json:"name"`
	Type                string         `json:"type"`
	Status              OutboundStatus `json:"status"`
	LatencyMs           int            `json:"latency_ms"`
	ConsecutiveFailures int            `json:"consecutive_failures,omitempty"`
	LastError           string         `json:"last_error,omitempty"`
	LastFailure         *time.Time     `json:"last_failure,omitempty"`
	LastChecked         time.Time      `json:"last_checked,omitempty"`
}

// Snapshot is the point-in-time state of the router and its monitored Outbounds.
type Snapshot struct {
	State     State      `json:"state"`
	ClashURL  string     `json:"clash_url"`
	Outbounds []Outbound `json:"outbounds"`
	LastError string     `json:"last_error,omitempty"`
	UpdatedAt time.Time  `json:"updated_at"`
}

// PickConnectionOutbound selects the best outbound name from a Clash connection's chains,
// preferring entries present in knownOutbounds and falling back to chains[0].
func PickConnectionOutbound(
	chains []string,
	knownOutbounds map[string]struct{},
) string {
	if len(chains) == 0 {
		return ""
	}
	if len(knownOutbounds) > 0 {
		for _, chain := range chains {
			if _, ok := knownOutbounds[chain]; ok {
				return chain
			}
		}
	}

	return chains[0]
}
