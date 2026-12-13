package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/godovdm/vpn-monitor/internal/api"
	"github.com/godovdm/vpn-monitor/internal/config"
	"github.com/godovdm/vpn-monitor/internal/egress"
	"github.com/godovdm/vpn-monitor/internal/trace"
)

func runCheck(
	ctx context.Context,
	globalConfigPath string,
	args []string,
	stdout io.Writer,
	stderr io.Writer,
) error {
	fs := flag.NewFlagSet(
		"check",
		flag.ContinueOnError,
	)
	fs.SetOutput(stderr)

	configPath := globalConfigPath
	var serverURL string
	var asJSON bool
	var verbose bool

	fs.StringVar(
		&configPath,
		"config",
		globalConfigPath,
		"path to config.yaml",
	)
	fs.StringVar(
		&serverURL,
		"server",
		"",
		"daemon base URL (overrides config)",
	)
	fs.BoolVar(
		&asJSON,
		"json",
		false,
		"output domain trace as JSON",
	)
	fs.BoolVar(
		&verbose,
		"verbose",
		false,
		"show full raw router rule and per-stage timings",
	)
	fs.BoolVar(
		&verbose,
		"v",
		false,
		"show full raw router rule and per-stage timings (shorthand)",
	)

	if err := fs.Parse(reorderCheckArgs(args)); err != nil {
		return errUsage
	}

	positional := fs.Args()
	if len(positional) != 1 || strings.TrimSpace(positional[0]) == "" {
		_, _ = fmt.Fprintln(
			stderr,
			"Usage: vpn-monitor check <domain> [--json] [-v|--verbose]",
		)
		return errUsage
	}
	domain := positional[0]

	if serverURL == "" {
		cfg, err := config.Load(configPath)
		if err != nil {
			return err
		}
		serverURL = cfg.Daemon.BaseURL()
	}

	client := api.NewClient(
		serverURL,
		nil,
	)
	res, err := client.Check(
		ctx,
		domain,
	)
	if err != nil {
		return formatDaemonError(
			client.BaseURL(),
			err,
		)
	}

	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent(
			"",
			"  ",
		)
		return enc.Encode(res)
	}

	renderCheck(
		stdout,
		res,
		verbose,
	)

	return nil
}

// reorderCheckArgs moves flags before positional arguments so both
// `check google.com --json -v` and `check --json -v google.com` work.
func reorderCheckArgs(args []string) []string {
	flags := make(
		[]string,
		0,
		len(args),
	)
	positional := make(
		[]string,
		0,
		1,
	)

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positional = append(
				positional,
				args[i+1:]...,
			)
			break
		}
		if strings.HasPrefix(
			arg,
			"-",
		) && arg != "-" {
			flags = append(
				flags,
				arg,
			)
			if isValueFlag(arg) && i+1 < len(args) {
				i++
				flags = append(
					flags,
					args[i],
				)
			}
			continue
		}
		positional = append(
			positional,
			arg,
		)
	}

	return append(
		flags,
		positional...,
	)
}

func isValueFlag(arg string) bool {
	if strings.Contains(
		arg,
		"=",
	) {
		return false
	}
	trimmed := strings.TrimLeft(
		arg,
		"-",
	)
	return trimmed == "config" || trimmed == "server"
}

func renderCheck(
	w io.Writer,
	res trace.Result,
	verbose bool,
) {
	_, _ = fmt.Fprintf(
		w,
		"Domain:   %s\n",
		res.Domain,
	)
	_, _ = fmt.Fprintf(
		w,
		"DNS:      %s\n",
		formatTraceDNS(res.DNS),
	)
	_, _ = fmt.Fprintf(
		w,
		"Mac:      %s\n",
		formatTraceMac(res.Mac),
	)
	_, _ = fmt.Fprintf(
		w,
		"Router:   %s\n",
		formatTraceRouter(res.Router),
	)
	if verbose && res.Router.RawRule != "" {
		_, _ = fmt.Fprintf(
			w,
			"Rule:     %s\n",
			res.Router.RawRule,
		)
	}
	_, _ = fmt.Fprintf(
		w,
		"Egress:   %s\n",
		formatTraceEgress(res.Egress),
	)
	_, _ = fmt.Fprintf(
		w,
		"Result:   %s\n",
		formatTraceReachability(res.Reachability),
	)
	if verbose {
		if stages := formatTraceStages(res.Reachability); stages != "" {
			_, _ = fmt.Fprintf(
				w,
				"Stages:   %s\n",
				stages,
			)
		}
	}
}

func formatTraceDNS(d trace.DNSResult) string {
	if d.Status == trace.DNSStatusError {
		if d.Error != "" {
			return fmt.Sprintf(
				"[ERROR] %s",
				d.Error,
			)
		}
		return "[ERROR]"
	}

	ipText := strings.Join(
		d.IPs,
		", ",
	)
	var meta []string
	if d.Note != "" {
		meta = append(
			meta,
			d.Note,
		)
	}
	if d.Server != "" {
		meta = append(
			meta,
			"via "+d.Server,
		)
	}
	meta = append(
		meta,
		fmt.Sprintf(
			"%dms",
			d.LatencyMs,
		),
	)

	return fmt.Sprintf(
		"%s [%s] (%s)",
		ipText,
		d.Status,
		strings.Join(
			meta,
			", ",
		),
	)
}

func formatTraceMac(m trace.MacRouteResult) string {
	if m.Error != "" {
		return fmt.Sprintf(
			"error (%s)",
			m.Error,
		)
	}
	if m.Interface == "" {
		return "unknown"
	}
	if m.LocalVPN != "" {
		return fmt.Sprintf(
			"%s → Local VPN (%s)",
			m.Interface,
			m.LocalVPN,
		)
	}
	if m.Gateway != "" {
		return fmt.Sprintf(
			"%s → Router %s (Local VPN bypassed)",
			m.Interface,
			m.Gateway,
		)
	}

	return fmt.Sprintf(
		"%s (Local VPN bypassed)",
		m.Interface,
	)
}

func formatTraceRouter(r trace.RouterResult) string {
	switch r.Status {
	case trace.RouterStatusBypassed:
		return fmt.Sprintf(
			"bypassed (via %s)",
			r.BypassedBy,
		)
	case trace.RouterStatusOffline:
		if r.Error != "" {
			return fmt.Sprintf(
				"OFFLINE (%s)",
				r.Error,
			)
		}
		return "OFFLINE"
	case trace.RouterStatusMatched:
		if r.Rule != "" {
			return fmt.Sprintf(
				"podkop [%s] → Outbound [%s]",
				r.Rule,
				r.Outbound,
			)
		}
		return fmt.Sprintf(
			"podkop → Outbound [%s]",
			r.Outbound,
		)
	case trace.RouterStatusUnmatched:
		return "unmatched (no active Clash connection)"
	case trace.RouterStatusSkipped:
		return "skipped"
	default:
		return string(r.Status)
	}
}

func formatTraceEgress(info *egress.Info) string {
	if info == nil || info.IP == "" {
		return "unavailable"
	}

	return formatEgressInfo(*info)
}

func formatTraceReachability(r trace.ReachabilityResult) string {
	switch r.Status {
	case trace.ReachabilityOK:
		return fmt.Sprintf(
			"✅ TCP/TLS/HTTP OK (%dms)",
			r.TotalMs,
		)
	case trace.ReachabilityFail:
		stage := r.FailureStage
		if stage == "" {
			stage = "unknown"
		}
		if r.Error != "" {
			return fmt.Sprintf(
				"❌ FAIL at %s: %s",
				stage,
				r.Error,
			)
		}
		return fmt.Sprintf(
			"❌ FAIL at %s",
			stage,
		)
	default:
		return string(r.Status)
	}
}

func formatTraceStages(r trace.ReachabilityResult) string {
	var parts []string
	if r.TCP != nil {
		if r.TCP.OK {
			parts = append(
				parts,
				fmt.Sprintf(
					"TCP %dms",
					r.TCP.LatencyMs,
				),
			)
		} else {
			parts = append(
				parts,
				fmt.Sprintf(
					"TCP FAIL (%dms)",
					r.TCP.LatencyMs,
				),
			)
		}
	}
	if r.TLS != nil {
		if r.TLS.OK {
			parts = append(
				parts,
				fmt.Sprintf(
					"TLS %dms",
					r.TLS.LatencyMs,
				),
			)
		} else {
			parts = append(
				parts,
				fmt.Sprintf(
					"TLS FAIL (%dms)",
					r.TLS.LatencyMs,
				),
			)
		}
	}
	if r.HTTP != nil {
		if r.HTTP.OK {
			parts = append(
				parts,
				fmt.Sprintf(
					"HTTP %d (%dms)",
					r.HTTP.Status,
					r.HTTP.LatencyMs,
				),
			)
		} else if r.HTTP.Status > 0 {
			parts = append(
				parts,
				fmt.Sprintf(
					"HTTP %d FAIL (%dms)",
					r.HTTP.Status,
					r.HTTP.LatencyMs,
				),
			)
		} else {
			parts = append(
				parts,
				fmt.Sprintf(
					"HTTP FAIL (%dms)",
					r.HTTP.LatencyMs,
				),
			)
		}
	}

	return strings.Join(
		parts,
		" · ",
	)
}
