package cli

import (
	"context"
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
	"github.com/godovdm/vpn-monitor/internal/config"
	"github.com/godovdm/vpn-monitor/internal/egress"
	"github.com/godovdm/vpn-monitor/internal/host"
	"github.com/godovdm/vpn-monitor/internal/router"
)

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
		return formatDaemonError(
			client.BaseURL(),
			err,
		)
	}

	if asJSON {
		return encodeJSON(
			stdout,
			status,
		)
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
			errDetail = string(c.FailureStage)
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
