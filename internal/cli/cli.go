package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/godovdm/vpn-monitor/internal/api"
	"github.com/godovdm/vpn-monitor/internal/clock"
	"github.com/godovdm/vpn-monitor/internal/config"
	"github.com/godovdm/vpn-monitor/internal/daemon"
	"github.com/godovdm/vpn-monitor/internal/events"
	"github.com/godovdm/vpn-monitor/internal/host"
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

func encodeJSON(
	w io.Writer,
	v any,
) error {
	enc := json.NewEncoder(w)
	enc.SetIndent(
		"",
		"  ",
	)

	return enc.Encode(v)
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
