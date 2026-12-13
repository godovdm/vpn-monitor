package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/godovdm/vpn-monitor/internal/api"
	"github.com/godovdm/vpn-monitor/internal/config"
	"github.com/godovdm/vpn-monitor/internal/events"
)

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
			return encodeJSON(
				stdout,
				history,
			)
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
