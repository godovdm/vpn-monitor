package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/godovdm/vpn-monitor/internal/api"
	"github.com/godovdm/vpn-monitor/internal/canary"
	"github.com/godovdm/vpn-monitor/internal/clock"
	"github.com/godovdm/vpn-monitor/internal/config"
	"github.com/godovdm/vpn-monitor/internal/daemon"
	"github.com/godovdm/vpn-monitor/internal/events"
	"github.com/godovdm/vpn-monitor/internal/host"
)

// Run executes the vpn-monitor CLI command and returns a process exit code.
func Run(
	ctx context.Context,
	args []string,
	stdout io.Writer,
	stderr io.Writer,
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

	store := events.NewRingStore(cfg.Daemon.EventBufferSize)
	clk := clock.NewReal()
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
		formatLocalVPNs(status.Host.LocalVPNs),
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

	if len(status.Canaries) > 0 {
		renderCanaries(
			w,
			status.Canaries,
		)
	}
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
			formatLatency(c.Latency),
			formatCanaryDetail(c),
		)
	}
	_ = tw.Flush()
}

func formatLatency(d time.Duration) string {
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

func formatLocalVPNs(vpns []host.LocalVPN) string {
	if len(vpns) == 0 {
		return "none"
	}

	parts := make(
		[]string,
		0,
		len(vpns),
	)
	for _, vpn := range vpns {
		parts = append(
			parts,
			fmt.Sprintf(
				"%s (%s · %s)",
				vpn.Name,
				vpn.Interface,
				vpn.IPv4,
			),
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
}
