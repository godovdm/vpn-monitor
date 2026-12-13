package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/godovdm/vpn-monitor/internal/service"
)

var errUsage = errors.New("usage")

func runService(
	ctx context.Context,
	globalConfigPath string,
	args []string,
	stdout io.Writer,
	stderr io.Writer,
	sys service.System,
) error {
	if len(args) == 0 {
		printServiceUsage(stderr)
		return errUsage
	}

	if sys == nil {
		sys = service.NewMacSystem()
	}
	mgr := service.NewManager(
		sys,
		"",
	)

	subcmd := args[0]
	subArgs := args[1:]

	switch subcmd {
	case "install":
		return runServiceInstall(
			ctx,
			mgr,
			globalConfigPath,
			subArgs,
			stdout,
			stderr,
		)
	case "uninstall":
		return runServiceUninstall(
			ctx,
			mgr,
			subArgs,
			stdout,
			stderr,
		)
	case "status":
		return runServiceStatus(
			ctx,
			mgr,
			subArgs,
			stdout,
			stderr,
		)
	case "help", "-h", "--help":
		printServiceUsage(stdout)
		return nil
	default:
		_, _ = fmt.Fprintf(
			stderr,
			"unknown service subcommand: %q\n\n",
			subcmd,
		)
		printServiceUsage(stderr)
		return errUsage
	}
}

func runServiceInstall(
	ctx context.Context,
	mgr *service.Manager,
	globalConfigPath string,
	args []string,
	stdout io.Writer,
	stderr io.Writer,
) error {
	fs := flag.NewFlagSet(
		"service install",
		flag.ContinueOnError,
	)
	fs.SetOutput(stderr)

	configPath := globalConfigPath
	var asJSON bool

	fs.StringVar(
		&configPath,
		"config",
		globalConfigPath,
		"path to config.yaml",
	)
	fs.BoolVar(
		&asJSON,
		"json",
		false,
		"output result as JSON",
	)

	if err := fs.Parse(args); err != nil {
		return err
	}

	res, err := mgr.Install(
		ctx,
		service.InstallOptions{
			ConfigPath: configPath,
		},
	)
	if err != nil {
		return err
	}

	if asJSON {
		return encodeJSON(
			stdout,
			res,
		)
	}

	_, _ = fmt.Fprintf(
		stdout,
		"Installed and loaded LaunchAgent %s\n",
		res.Label,
	)
	_, _ = fmt.Fprintf(
		stdout,
		"  Plist:  %s\n",
		res.PlistPath,
	)
	_, _ = fmt.Fprintf(
		stdout,
		"  Binary: %s\n",
		res.BinaryPath,
	)
	if res.ConfigPath != "" {
		_, _ = fmt.Fprintf(
			stdout,
			"  Config: %s\n",
			res.ConfigPath,
		)
	}
	_, _ = fmt.Fprintf(
		stdout,
		"  Logs:   %s\n",
		res.LogPath,
	)

	return nil
}

func runServiceUninstall(
	ctx context.Context,
	mgr *service.Manager,
	args []string,
	stdout io.Writer,
	stderr io.Writer,
) error {
	fs := flag.NewFlagSet(
		"service uninstall",
		flag.ContinueOnError,
	)
	fs.SetOutput(stderr)

	var asJSON bool
	fs.BoolVar(
		&asJSON,
		"json",
		false,
		"output result as JSON",
	)

	if err := fs.Parse(args); err != nil {
		return err
	}

	res, err := mgr.Uninstall(ctx)
	if err != nil {
		return err
	}

	if asJSON {
		return encodeJSON(
			stdout,
			res,
		)
	}

	if !res.WasInstalled && !res.WasLoaded {
		_, _ = fmt.Fprintf(
			stdout,
			"LaunchAgent %s is already uninstalled\n",
			res.Label,
		)
		return nil
	}

	_, _ = fmt.Fprintf(
		stdout,
		"Uninstalled LaunchAgent %s (%s)\n",
		res.Label,
		res.PlistPath,
	)

	return nil
}

func runServiceStatus(
	ctx context.Context,
	mgr *service.Manager,
	args []string,
	stdout io.Writer,
	stderr io.Writer,
) error {
	fs := flag.NewFlagSet(
		"service status",
		flag.ContinueOnError,
	)
	fs.SetOutput(stderr)

	var asJSON bool
	fs.BoolVar(
		&asJSON,
		"json",
		false,
		"output status as JSON",
	)

	if err := fs.Parse(args); err != nil {
		return err
	}

	st, err := mgr.Status(ctx)
	if err != nil {
		return err
	}

	if asJSON {
		return encodeJSON(
			stdout,
			st,
		)
	}

	installState := "not installed"
	if st.Installed {
		installState = "installed"
	}

	loadState := "not loaded"
	if st.Loaded {
		if st.Running {
			if st.PID > 0 {
				loadState = fmt.Sprintf(
					"running (pid %d)",
					st.PID,
				)
			} else {
				loadState = "running"
			}
		} else {
			loadState = "loaded (not running)"
		}
	}

	_, _ = fmt.Fprintln(
		stdout,
		"LaunchAgent",
	)
	_, _ = fmt.Fprintf(
		stdout,
		"  Label:  %s\n",
		st.Label,
	)
	_, _ = fmt.Fprintf(
		stdout,
		"  Plist:  %s (%s)\n",
		st.PlistPath,
		installState,
	)
	_, _ = fmt.Fprintf(
		stdout,
		"  State:  %s\n",
		loadState,
	)

	return nil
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

func printServiceUsage(w io.Writer) {
	_, _ = fmt.Fprintln(
		w,
		"Usage: vpn-monitor service <subcommand> [flags]",
	)
	_, _ = fmt.Fprintln(
		w,
		"",
	)
	_, _ = fmt.Fprintln(
		w,
		"Subcommands:",
	)
	_, _ = fmt.Fprintln(
		w,
		"  install     Install and load the macOS launchd LaunchAgent",
	)
	_, _ = fmt.Fprintln(
		w,
		"  uninstall   Unload and remove the macOS launchd LaunchAgent",
	)
	_, _ = fmt.Fprintln(
		w,
		"  status      Show whether the LaunchAgent is installed and running",
	)
}
