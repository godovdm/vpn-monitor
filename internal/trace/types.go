package trace

import (
	"time"

	"github.com/godovdm/vpn-monitor/internal/egress"
)

// DNSStatus classifies the outcome of Domain Trace DNS resolution.
type DNSStatus string

const (
	DNSStatusOK     DNSStatus = "OK"
	DNSStatusFakeIP DNSStatus = "FAKE_IP"
	DNSStatusStub   DNSStatus = "STUB"
	DNSStatusError  DNSStatus = "ERROR"
)

// DNSResult holds the DNS stage findings for a Domain Trace.
type DNSResult struct {
	Status    DNSStatus `json:"status"`
	IPs       []string  `json:"ips,omitempty"`
	Server    string    `json:"server,omitempty"`
	LatencyMs int       `json:"latency_ms,omitempty"`
	Note      string    `json:"note,omitempty"`
	Error     string    `json:"error,omitempty"`
}

// MacRouteResult holds the macOS routing stage findings for a Domain Trace.
type MacRouteResult struct {
	Interface        string `json:"interface,omitempty"`
	Gateway          string `json:"gateway,omitempty"`
	LocalVPN         string `json:"local_vpn,omitempty"`
	LocalVPNBypassed bool   `json:"local_vpn_bypassed,omitempty"`
	Error            string `json:"error,omitempty"`
}

// RouterStatus describes the outcome of router (podkop / Clash API) correlation.
type RouterStatus string

const (
	RouterStatusMatched   RouterStatus = "MATCHED"
	RouterStatusBypassed  RouterStatus = "BYPASSED"
	RouterStatusOffline   RouterStatus = "OFFLINE"
	RouterStatusUnmatched RouterStatus = "UNMATCHED"
	RouterStatusSkipped   RouterStatus = "SKIPPED"
)

// RouterResult holds the router correlation findings for a Domain Trace.
type RouterResult struct {
	Status       RouterStatus `json:"status"`
	Outbound     string       `json:"outbound,omitempty"`
	Chains       []string     `json:"chains,omitempty"`
	Rule         string       `json:"rule,omitempty"`
	RawRule      string       `json:"raw_rule,omitempty"`
	BypassedBy   string       `json:"bypassed_by,omitempty"`
	ConnectionID string       `json:"connection_id,omitempty"`
	Error        string       `json:"error,omitempty"`
}

// ReachabilityStatus summarizes end-to-end TCP -> TLS -> HTTP reachability.
type ReachabilityStatus string

const (
	ReachabilityOK      ReachabilityStatus = "OK"
	ReachabilityFail    ReachabilityStatus = "FAIL"
	ReachabilitySkipped ReachabilityStatus = "SKIPPED"
)

// StageResult captures the outcome of a single reachability stage (TCP, TLS, or HTTP).
type StageResult struct {
	OK        bool   `json:"ok"`
	LatencyMs int    `json:"latency_ms,omitempty"`
	Status    int    `json:"http_status,omitempty"`
	Error     string `json:"error,omitempty"`
}

// ReachabilityResult holds the stage-by-stage TCP -> TLS -> HTTP reachability verdict.
type ReachabilityResult struct {
	Status       ReachabilityStatus `json:"status"`
	FailureStage string             `json:"failure_stage,omitempty"`
	TCP          *StageResult       `json:"tcp,omitempty"`
	TLS          *StageResult       `json:"tls,omitempty"`
	HTTP         *StageResult       `json:"http,omitempty"`
	TotalMs      int                `json:"total_ms,omitempty"`
	Error        string             `json:"error,omitempty"`
}

// Result is the complete end-to-end Domain Trace diagnostic output.
type Result struct {
	Domain       string             `json:"domain"`
	Timestamp    time.Time          `json:"timestamp"`
	DNS          DNSResult          `json:"dns"`
	Mac          MacRouteResult     `json:"mac"`
	Router       RouterResult       `json:"router"`
	Egress       *egress.Info       `json:"egress,omitempty"`
	Reachability ReachabilityResult `json:"reachability"`
}
