package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/godovdm/vpn-monitor/internal/api"
	"github.com/godovdm/vpn-monitor/internal/canary"
	"github.com/godovdm/vpn-monitor/internal/clock"
	"github.com/godovdm/vpn-monitor/internal/config"
	"github.com/godovdm/vpn-monitor/internal/daemon"
	"github.com/godovdm/vpn-monitor/internal/egress"
	"github.com/godovdm/vpn-monitor/internal/events"
	"github.com/godovdm/vpn-monitor/internal/host"
	"github.com/godovdm/vpn-monitor/internal/router"
	"github.com/godovdm/vpn-monitor/internal/service"
)

// Options configures optional dependencies for CLI execution.
type Options struct {
	ServiceSystem service.System
}

// Run executes the vpn-monitor CLI command and returns a process exit code.
func Run(
	ctx context.Context,
	args []string,
	stdout io.Writer,
	stderr io.Writer,
) int {
	return RunWithOptions(
		ctx,
		args,
		stdout,
		stderr,
		Options{
			ServiceSystem: nil,
		},
	)
}

// RunWithOptions executes the vpn-monitor CLI command with explicit dependency overrides.
func RunWithOptions(
	ctx context.Context,
	args []string,
	stdout io.Writer,
	stderr io.Writer,
	opts Options,
) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}

	rootFlags := flag.NewFlagSet(
		"vpn-monitor",
		flag.ContinueOnError,
	)
	rootFlags.SetOutput(stderr)

	var globalConfigPath string
	rootFlags.StringVar(
		&globalConfigPath,
		"config",
		"",
		"path to config.yaml",
	)

	if err := rootFlags.Parse(args); err != nil {
		return 2
	}

	rest := rootFlags.Args()
	if len(rest) == 0 {
		printUsage(stderr)
		return 2
	}

	cmd := rest[0]
	cmdArgs := rest[1:]

	var err error
	switch cmd {
	case "serve":
		err = runServe(
			ctx,
			globalConfigPath,
			cmdArgs,
			stdout,
			stderr,
		)
	case "status":
		err = runStatus(
			ctx,
			globalConfigPath,
			cmdArgs,
			stdout,
			stderr,
		)
	case "check":
		err = runCheck(
			ctx,
			globalConfigPath,
			cmdArgs,
			stdout,
			stderr,
		)
	case "events":
		err = runEvents(
			ctx,
			globalConfigPath,
			cmdArgs,
			stdout,
			stderr,
		)
	case "service":
		err = runService(
			ctx,
			globalConfigPath,
			cmdArgs,
			stdout,
			stderr,
			opts.ServiceSystem,
		)
	case "help", "-h", "--help":
		printUsage(stdout)
		return 0
	default:
		_, _ = fmt.Fprintf(
			stderr,
			"unknown command: %q\n\n",
			cmd,
		)
		printUsage(stderr)
		return 2
	}

	if err != nil {
		if errors.Is(err, errUsage) {
			return 2
		}
		_, _ = fmt.Fprintf(
			stderr,
			"error: %v\n",
			err,
		)
		return 1
	}

	return 0
}

func runServe(
	ctx context.Context,
	globalConfigPath string,
	args []string,
	stdout io.Writer,
	stderr io.Writer,
) error {
	fs := flag.NewFlagSet(
		"serve",
		flag.ContinueOnError,
	)
	fs.SetOutput(stderr)

	configPath := globalConfigPath
	fs.StringVar(
		&configPath,
		"config",
		globalConfigPath,
		"path to config.yaml",
	)

	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := config.Load(configPath)
	if err != nil {
		return err
	}

	clk := clock.NewReal()
	store := events.NewRingStore(
		cfg.Daemon.EventBufferSize,
		events.WithClock(clk),
	)
	probe := host.NewMacProbe()
	d := daemon.New(
		cfg,
		probe,
		store,
		clk,
	)

	_, _ = fmt.Fprintf(
		stdout,
		"vpn-monitor daemon listening on %s\n",
		cfg.Daemon.BaseURL(),
	)

	return d.Run(ctx)
}

func runStatus(
	ctx context.Context,
	globalConfigPath string,
	args []string,
	stdout io.Writer,
	stderr io.Writer,
) error {
	fs := flag.NewFlagSet(
		"status",
		flag.ContinueOnError,
	)
	fs.SetOutput(stderr)

	configPath := globalConfigPath
	var serverURL string
	var asJSON bool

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
		"output status as JSON",
	)

	if err := fs.Parse(args); err != nil {
		return err
	}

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
	status, err := client.Status(ctx)
	if err != nil {
		if errors.Is(err, api.ErrDaemonUnreachable) {
			return fmt.Errorf(
				"vpn-monitor daemon is not running at %s\nhint: start it with 'vpn-monitor serve'",
				client.BaseURL(),
			)
		}

		return err
	}

	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent(
			"",
			"  ",
		)
		return enc.Encode(status)
	}

	renderStatus(
		stdout,
		status,
	)

	return nil
}

func runEvents(
	ctx context.Context,
	globalConfigPath string,
	args []string,
	stdout io.Writer,
	stderr io.Writer,
) error {
	fs := flag.NewFlagSet(
		"events",
		flag.ContinueOnError,
	)
	fs.SetOutput(stderr)

	configPath := globalConfigPath
	var serverURL string
	var limit int
	var follow bool
	var asJSON bool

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
	fs.IntVar(
		&limit,
		"limit",
		0,
		"maximum number of recent events to show (0 for all)",
	)
	fs.BoolVar(
		&follow,
		"follow",
		false,
		"stream live events as they arrive",
	)
	fs.BoolVar(
		&follow,
		"f",
		false,
		"stream live events as they arrive (shorthand)",
	)
	fs.BoolVar(
		&asJSON,
		"json",
		false,
		"output events as JSON (NDJSON when used with --follow)",
	)

	if err := fs.Parse(args); err != nil {
		return err
	}
	if limit < 0 {
		return errors.New("--limit must be >= 0")
	}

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

	history, err := client.Events(
		ctx,
		limit,
	)
	if err != nil {
		return formatDaemonError(
			client.BaseURL(),
			err,
		)
	}

	if !follow {
		if asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent(
				"",
				"  ",
			)
			return enc.Encode(history)
		}

		if len(history) == 0 {
			_, _ = fmt.Fprintln(
				stdout,
				"No events recorded.",
			)
			return nil
		}

		for _, ev := range history {
			renderEventLine(
				stdout,
				ev,
			)
		}
		return nil
	}

	var lastID uint64
	jsonEnc := json.NewEncoder(stdout)
	writeStreamEvent := func(ev events.Event) error {
		if ev.ID > 0 && ev.ID <= lastID {
			return nil
		}
		if ev.ID > lastID {
			lastID = ev.ID
		}

		if asJSON {
			return jsonEnc.Encode(ev)
		}

		renderEventLine(
			stdout,
			ev,
		)
		return nil
	}

	for _, ev := range history {
		if err := writeStreamEvent(ev); err != nil {
			return err
		}
	}

	err = client.StreamEvents(
		ctx,
		writeStreamEvent,
	)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return nil
		}

		return formatDaemonError(
			client.BaseURL(),
			err,
		)
	}

	return nil
}

func formatDaemonError(
	baseURL string,
	err error,
) error {
	if errors.Is(err, api.ErrDaemonUnreachable) {
		return fmt.Errorf(
			"vpn-monitor daemon is not running at %s\nhint: start it with 'vpn-monitor serve'",
			baseURL,
		)
	}

	return err
}

func renderEventLine(
	w io.Writer,
	ev events.Event,
) {
	ts := ev.Timestamp.Format("2006-01-02 15:04:05")
	parts := []string{ts, ev.Type}
	if ev.Target != "" {
		parts = append(
			parts,
			ev.Target,
		)
	}
	if ev.Message != "" {
		parts = append(
			parts,
			ev.Message,
		)
	}
	if ev.Duration > 0 {
		parts = append(
			parts,
			fmt.Sprintf(
				"(duration: %s)",
				ev.Duration,
			),
		)
	}

	_, _ = fmt.Fprintln(
		w,
		strings.Join(
			parts,
			"  ",
		),
	)
}

func renderStatus(
	w io.Writer,
	status api.StatusResponse,
) {
	_, _ = fmt.Fprintln(
		w,
		"Mac Host",
	)
	_, _ = fmt.Fprintf(
		w,
		"  Interfaces:    %s\n",
		formatInterfaces(status.Host.Interfaces),
	)
	_, _ = fmt.Fprintf(
		w,
		"  Local VPN:     %s\n",
		formatLocalVPNs(
			status.Host.LocalVPNs,
			status.Egress,
		),
	)
	_, _ = fmt.Fprintf(
		w,
		"  Default Route: %s\n",
		formatRoute(status.Host.DefaultRoute),
	)
	_, _ = fmt.Fprintf(
		w,
		"  DNS:           %s\n",
		formatDNS(status.Host.DNSServers),
	)

	if status.Router != nil {
		renderRouterStatus(
			w,
			status.Router,
			status.Egress,
		)
	} else if status.Egress != nil && len(status.Egress.Endpoints) > 0 {
		renderStandaloneEndpoints(
			w,
			status.Egress,
		)
	}

	if len(status.Canaries) > 0 {
		renderCanaries(
			w,
			status.Canaries,
		)
	}
}

func renderRouterStatus(
	w io.Writer,
	r *router.Snapshot,
	eg *egress.Snapshot,
) {
	_, _ = fmt.Fprintln(
		w,
		"",
	)
	_, _ = fmt.Fprintln(
		w,
		"Router (podkop)",
	)

	if r.State != router.StateOnline {
		if r.LastError != "" {
			_, _ = fmt.Fprintf(
				w,
				"  Status:        %s (%s)\n",
				r.State,
				r.LastError,
			)
		} else {
			_, _ = fmt.Fprintf(
				w,
				"  Status:        %s\n",
				r.State,
			)
		}
		if eg != nil && len(eg.Endpoints) > 0 {
			renderEndpointTable(
				w,
				eg,
			)
		}
		return
	}

	_, _ = fmt.Fprintf(
		w,
		"  Status:        %s (%s)\n",
		r.State,
		r.ClashURL,
	)

	if len(r.Outbounds) == 0 {
		_, _ = fmt.Fprintln(
			w,
			"  Outbounds:     none",
		)
		if eg != nil && len(eg.Endpoints) > 0 {
			renderEndpointTable(
				w,
				eg,
			)
		}
		return
	}

	hasEndpointOrEgress := eg != nil && (len(eg.Endpoints) > 0 || len(eg.Outbounds) > 0)

	tw := tabwriter.NewWriter(
		w,
		0,
		0,
		2,
		' ',
		0,
	)
	if hasEndpointOrEgress {
		_, _ = fmt.Fprintln(
			tw,
			"  OUTBOUND\tSTATUS\tLATENCY\tENDPOINT\tEGRESS\tLAST FAILURE",
		)
		for _, ob := range r.Outbounds {
			_, _ = fmt.Fprintf(
				tw,
				"  %s\t%s\t%s\t%s\t%s\t%s\n",
				ob.Name,
				ob.Status,
				formatOutboundLatency(ob),
				formatOutboundEndpoint(
					ob.Name,
					eg,
				),
				formatOutboundEgress(
					ob.Name,
					eg,
				),
				formatLastFailure(ob),
			)
		}
	} else {
		_, _ = fmt.Fprintln(
			tw,
			"  OUTBOUND\tSTATUS\tLATENCY\tLAST FAILURE",
		)
		for _, ob := range r.Outbounds {
			_, _ = fmt.Fprintf(
				tw,
				"  %s\t%s\t%s\t%s\n",
				ob.Name,
				ob.Status,
				formatOutboundLatency(ob),
				formatLastFailure(ob),
			)
		}
	}
	_ = tw.Flush()
}

func renderStandaloneEndpoints(
	w io.Writer,
	eg *egress.Snapshot,
) {
	_, _ = fmt.Fprintln(
		w,
		"",
	)
	_, _ = fmt.Fprintln(
		w,
		"Outbound Endpoints",
	)
	renderEndpointTable(
		w,
		eg,
	)
}

func renderEndpointTable(
	w io.Writer,
	eg *egress.Snapshot,
) {
	names := slices.Sorted(maps.Keys(eg.Endpoints))
	tw := tabwriter.NewWriter(
		w,
		0,
		0,
		2,
		' ',
		0,
	)
	_, _ = fmt.Fprintln(
		tw,
		"  OUTBOUND\tENDPOINT\tEGRESS",
	)
	for _, name := range names {
		_, _ = fmt.Fprintf(
			tw,
			"  %s\t%s\t%s\n",
			name,
			formatOutboundEndpoint(
				name,
				eg,
			),
			formatOutboundEgress(
				name,
				eg,
			),
		)
	}
	_ = tw.Flush()
}

func formatOutboundEndpoint(
	name string,
	eg *egress.Snapshot,
) string {
	if eg == nil {
		return "-"
	}
	ep, ok := eg.Endpoints[name]
	if !ok {
		return "-"
	}

	if ep.Status == egress.EndpointOK {
		if ep.LatencyMs <= 0 {
			return "TCP OK <1ms"
		}
		return fmt.Sprintf(
			"TCP OK %dms",
			ep.LatencyMs,
		)
	}

	return string(egress.EndpointUnreachable)
}

func formatOutboundEgress(
	name string,
	eg *egress.Snapshot,
) string {
	if eg == nil {
		return "-"
	}
	info, ok := eg.Outbounds[name]
	if !ok {
		return "-"
	}

	return formatEgressInfo(info)
}

func formatEgressInfo(info egress.Info) string {
	if info.IP == "" {
		return "-"
	}

	var locParts []string
	if info.Country != "" {
		locParts = append(
			locParts,
			info.Country,
		)
	}
	if info.City != "" {
		locParts = append(
			locParts,
			info.City,
		)
	}

	loc := strings.Join(
		locParts,
		", ",
	)
	var metaParts []string
	if loc != "" {
		metaParts = append(
			metaParts,
			loc,
		)
	}
	if info.ASN != "" {
		metaParts = append(
			metaParts,
			info.ASN,
		)
	}

	if len(metaParts) == 0 {
		return info.IP
	}

	return fmt.Sprintf(
		"%s (%s)",
		info.IP,
		strings.Join(
			metaParts,
			" · ",
		),
	)
}

func formatOutboundLatency(ob router.Outbound) string {
	if ob.LatencyMs <= 0 {
		return "-"
	}

	return fmt.Sprintf(
		"%dms",
		ob.LatencyMs,
	)
}

func formatLastFailure(ob router.Outbound) string {
	if ob.LastFailure == nil {
		return "-"
	}

	ts := ob.LastFailure.UTC().Format(time.RFC3339)
	if ob.LastError != "" {
		return fmt.Sprintf(
			"%s (%s)",
			ts,
			ob.LastError,
		)
	}

	return ts
}

func renderCanaries(
	w io.Writer,
	canaries []canary.Result,
) {
	_, _ = fmt.Fprintln(
		w,
		"",
	)
	_, _ = fmt.Fprintln(
		w,
		"Canaries",
	)

	tw := tabwriter.NewWriter(
		w,
		0,
		0,
		2,
		' ',
		0,
	)
	for _, c := range canaries {
		_, _ = fmt.Fprintf(
			tw,
			"  %s\t%s\t%s\t%s\n",
			c.Name,
			c.Status,
			formatCanaryLatency(c.Latency),
			formatCanaryDetail(c),
		)
	}
	_ = tw.Flush()
}

func formatCanaryLatency(d time.Duration) string {
	if d <= 0 {
		return "-"
	}
	ms := d.Round(time.Millisecond)
	if ms < time.Millisecond {
		return "<1ms"
	}
	return ms.String()
}

func formatCanaryDetail(c canary.Result) string {
	route := formatCanaryRoute(c)
	switch c.Status {
	case canary.StatusWrongRoute:
		if c.ExpectedVia != "" {
			if route == "" {
				return fmt.Sprintf(
					"expected %s",
					c.ExpectedVia,
				)
			}
			return fmt.Sprintf(
				"%s (expected %s)",
				route,
				c.ExpectedVia,
			)
		}
		return route
	case canary.StatusFail:
		errDetail := c.Error
		if c.FailureStage != "" && errDetail != "" {
			errDetail = fmt.Sprintf(
				"%s: %s",
				c.FailureStage,
				errDetail,
			)
		} else if c.FailureStage != "" {
			errDetail = c.FailureStage
		}
		if route != "" && errDetail != "" {
			return fmt.Sprintf(
				"%s [%s]",
				route,
				errDetail,
			)
		}
		if errDetail != "" {
			return fmt.Sprintf(
				"[%s]",
				errDetail,
			)
		}
		return route
	default:
		return route
	}
}

func formatCanaryRoute(c canary.Result) string {
	if c.Interface == "" && c.Via == "" {
		return ""
	}
	if c.Interface == "" {
		return c.Via
	}
	if c.Via == "" {
		return c.Interface
	}
	return fmt.Sprintf(
		"%s (%s)",
		c.Interface,
		c.Via,
	)
}

func formatInterfaces(ifaces []host.Interface) string {
	if len(ifaces) == 0 {
		return "none"
	}

	parts := make(
		[]string,
		0,
		len(ifaces),
	)
	for _, iface := range ifaces {
		addrs := append(
			append(
				[]string{},
				iface.IPv4...,
			),
			iface.IPv6...,
		)
		if len(addrs) == 0 {
			parts = append(
				parts,
				iface.Name,
			)
			continue
		}
		parts = append(
			parts,
			fmt.Sprintf(
				"%s (%s)",
				iface.Name,
				strings.Join(
					addrs,
					", ",
				),
			),
		)
	}

	return strings.Join(
		parts,
		", ",
	)
}

func formatLocalVPNs(
	vpns []host.LocalVPN,
	eg *egress.Snapshot,
) string {
	if len(vpns) == 0 {
		return "none"
	}

	parts := make(
		[]string,
		0,
		len(vpns),
	)
	for _, vpn := range vpns {
		entry := fmt.Sprintf(
			"%s (%s · %s)",
			vpn.Name,
			vpn.Interface,
			vpn.IPv4,
		)
		if eg != nil {
			if info, ok := eg.LocalVPNs[vpn.Interface]; ok {
				entry = fmt.Sprintf(
					"%s -> %s",
					entry,
					formatEgressInfo(info),
				)
			}
		}
		parts = append(
			parts,
			entry,
		)
	}

	return strings.Join(
		parts,
		", ",
	)
}

func formatRoute(route host.Route) string {
	if route.Interface == "" && route.Gateway == "" {
		return "none"
	}
	if route.Gateway == "" {
		return route.Interface
	}

	return fmt.Sprintf(
		"%s via %s",
		route.Interface,
		route.Gateway,
	)
}

func formatDNS(servers []string) string {
	if len(servers) == 0 {
		return "none"
	}

	return strings.Join(
		servers,
		", ",
	)
}

func printUsage(w io.Writer) {
	_, _ = fmt.Fprintln(
		w,
		"Usage: vpn-monitor [--config path] <command> [flags]",
	)
	_, _ = fmt.Fprintln(
		w,
		"",
	)
	_, _ = fmt.Fprintln(
		w,
		"Commands:",
	)
	_, _ = fmt.Fprintln(
		w,
		"  serve     Run the local vpn-monitor HTTP/SSE daemon",
	)
	_, _ = fmt.Fprintln(
		w,
		"  status    Show current Mac host, Local VPN, and network status",
	)
	_, _ = fmt.Fprintln(
		w,
		"  check     Run an on-demand Domain Trace (DNS, Mac route, router, Egress, TCP/TLS/HTTP)",
	)
	_, _ = fmt.Fprintln(
		w,
		"  events    Show recent events or follow live events via SSE",
	)
	_, _ = fmt.Fprintln(
		w,
		"  service   Manage the macOS launchd LaunchAgent (install | uninstall | status)",
	)
}
