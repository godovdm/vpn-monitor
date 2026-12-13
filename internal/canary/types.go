package canary

import "time"

// Status represents the health verdict of a Canary check.
type Status string

const (
	StatusOK         Status = "OK"
	StatusSlow       Status = "SLOW"
	StatusWrongRoute Status = "WRONG_ROUTE"
	StatusFail       Status = "FAIL"
)

// FailureStage identifies the network stage where a Canary check failed.
type FailureStage string

const (
	StageDNS  FailureStage = "dns"
	StageTCP  FailureStage = "tcp"
	StageTLS  FailureStage = "tls"
	StageHTTP FailureStage = "http"
)

// Result holds the latest probe outcome for a single configured Canary target.
type Result struct {
	Name         string        `json:"name"`
	URL          string        `json:"url"`
	Status       Status        `json:"status"`
	HTTPStatus   int           `json:"http_status,omitempty"`
	Latency      time.Duration `json:"latency"`
	Interface    string        `json:"interface,omitempty"`
	Via          string        `json:"via,omitempty"`
	ExpectedVia  string        `json:"expected_via,omitempty"`
	FailureStage FailureStage  `json:"failure_stage,omitempty"`
	Error        string        `json:"error,omitempty"`
	CheckedAt    time.Time     `json:"checked_at"`
}
