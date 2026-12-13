package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io/fs"
	"slices"
	"strings"
	"testing"

	"github.com/godovdm/vpn-monitor/internal/cli"
	"github.com/godovdm/vpn-monitor/internal/service"
)

type fakeServiceSystem struct {
	homeDir    string
	executable string
	uid        int
	files      map[string][]byte
	loaded     bool
	running    bool
	pid        int
}

func newFakeServiceSystem() *fakeServiceSystem {
	return &fakeServiceSystem{
		homeDir:    "/Users/alice",
		executable: "/usr/local/bin/vpn-monitor",
		uid:        501,
		files:      make(map[string][]byte),
		loaded:     false,
		running:    false,
		pid:        0,
	}
}

func (f *fakeServiceSystem) HomeDir() (string, error) {
	return f.homeDir, nil
}

func (f *fakeServiceSystem) Executable() (string, error) {
	return f.executable, nil
}

func (f *fakeServiceSystem) UID() int {
	return f.uid
}

func (*fakeServiceSystem) MkdirAll(_ string, _ fs.FileMode) error {
	return nil
}

func (f *fakeServiceSystem) ReadFile(path string) ([]byte, error) {
	data, ok := f.files[path]
	if !ok {
		return nil, fs.ErrNotExist
	}

	return slices.Clone(data), nil
}

func (f *fakeServiceSystem) WriteFile(path string, data []byte, _ fs.FileMode) error {
	f.files[path] = slices.Clone(data)
	return nil
}

func (f *fakeServiceSystem) Remove(path string) error {
	if _, ok := f.files[path]; !ok {
		return fs.ErrNotExist
	}
	delete(
		f.files,
		path,
	)

	return nil
}

func (f *fakeServiceSystem) RunLaunchctl(_ context.Context, args ...string) ([]byte, error) {
	if len(args) == 0 {
		return nil, nil
	}
	switch args[0] {
	case "bootstrap":
		f.loaded = true
		f.running = true
		f.pid = 7777
		return nil, nil
	case "bootout":
		if !f.loaded {
			return []byte("Boot-out failed: 3: No such process"), service.ErrNotLoaded
		}
		f.loaded = false
		f.running = false
		f.pid = 0
		return nil, nil
	case "print":
		if !f.loaded {
			return []byte("Could not find service"), service.ErrNotLoaded
		}
		if f.running {
			return []byte("gui/501/com.godovdm.vpn-monitor = {\n\tstate = running\n\tpid = 7777\n}\n"), nil
		}
		return []byte("gui/501/com.godovdm.vpn-monitor = {\n\tstate = waiting\n}\n"), nil
	default:
		return nil, nil
	}
}

func TestCLIServiceLifecycle(t *testing.T) {
	t.Parallel()

	sys := newFakeServiceSystem()
	opts := cli.Options{
		ServiceSystem: sys,
	}

	// 1. Install with --config.
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	code := cli.RunWithOptions(
		context.Background(),
		[]string{"service", "install", "--config", "/Users/alice/.config/vpn-monitor/custom.yaml"},
		&stdout,
		&stderr,
		opts,
	)
	if code != 0 {
		t.Fatalf(
			"service install exit code = %d, stderr = %q",
			code,
			stderr.String(),
		)
	}
	if !strings.Contains(
		stdout.String(),
		"com.godovdm.vpn-monitor.plist",
	) {
		t.Errorf(
			"install stdout missing plist path: %q",
			stdout.String(),
		)
	}

	// 2. Status (human output).
	stdout.Reset()
	stderr.Reset()
	code = cli.RunWithOptions(
		context.Background(),
		[]string{"service", "status"},
		&stdout,
		&stderr,
		opts,
	)
	if code != 0 {
		t.Fatalf(
			"service status exit code = %d, stderr = %q",
			code,
			stderr.String(),
		)
	}
	for _, want := range []string{
		"com.godovdm.vpn-monitor",
		"installed",
		"running",
		"7777",
	} {
		if !strings.Contains(
			stdout.String(),
			want,
		) {
			t.Errorf(
				"service status output missing %q:\n%s",
				want,
				stdout.String(),
			)
		}
	}

	// 3. Status (--json).
	stdout.Reset()
	stderr.Reset()
	code = cli.RunWithOptions(
		context.Background(),
		[]string{"service", "status", "--json"},
		&stdout,
		&stderr,
		opts,
	)
	if code != 0 {
		t.Fatalf(
			"service status --json exit code = %d, stderr = %q",
			code,
			stderr.String(),
		)
	}
	var st service.Status
	if err := json.Unmarshal(
		stdout.Bytes(),
		&st,
	); err != nil {
		t.Fatalf(
			"invalid status JSON: %v\nraw: %s",
			err,
			stdout.String(),
		)
	}
	if !st.Installed || !st.Loaded || !st.Running || st.PID != 7777 {
		t.Errorf(
			"parsed status = %+v, want Installed=true Loaded=true Running=true PID=7777",
			st,
		)
	}

	// 4. Uninstall.
	stdout.Reset()
	stderr.Reset()
	code = cli.RunWithOptions(
		context.Background(),
		[]string{"service", "uninstall"},
		&stdout,
		&stderr,
		opts,
	)
	if code != 0 {
		t.Fatalf(
			"service uninstall exit code = %d, stderr = %q",
			code,
			stderr.String(),
		)
	}

	// 5. Status after uninstall (--json).
	stdout.Reset()
	stderr.Reset()
	code = cli.RunWithOptions(
		context.Background(),
		[]string{"service", "status", "--json"},
		&stdout,
		&stderr,
		opts,
	)
	if code != 0 {
		t.Fatalf(
			"service status after uninstall exit code = %d, stderr = %q",
			code,
			stderr.String(),
		)
	}
	var stAfter service.Status
	if err := json.Unmarshal(
		stdout.Bytes(),
		&stAfter,
	); err != nil {
		t.Fatalf(
			"invalid status JSON after uninstall: %v",
			err,
		)
	}
	if stAfter.Installed || stAfter.Loaded || stAfter.Running {
		t.Errorf(
			"status after uninstall = %+v, want all false",
			stAfter,
		)
	}
}

func TestCLIServiceUsageErrors(t *testing.T) {
	t.Parallel()

	sys := newFakeServiceSystem()
	opts := cli.Options{
		ServiceSystem: sys,
	}

	for _, args := range [][]string{
		{"service"},
		{"service", "restart"},
	} {
		var stdout bytes.Buffer
		var stderr bytes.Buffer
		code := cli.RunWithOptions(
			context.Background(),
			args,
			&stdout,
			&stderr,
			opts,
		)
		if code == 0 {
			t.Errorf(
				"RunWithOptions(%v) exit code = 0, want non-zero",
				args,
			)
		}
		if !strings.Contains(
			stderr.String(),
			"install",
		) {
			t.Errorf(
				"RunWithOptions(%v) stderr should mention subcommands, got: %q",
				args,
				stderr.String(),
			)
		}
	}
}
