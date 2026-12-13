package service_test

import (
	"context"
	"encoding/xml"
	"errors"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/godovdm/vpn-monitor/internal/service"
)

type launchctlCall struct {
	args []string
}

type fakeSystem struct {
	homeDir    string
	executable string
	uid        int
	dirs       map[string]fs.FileMode
	files      map[string][]byte
	calls      []launchctlCall
	loaded     bool
	running    bool
	pid        int
	runHook    func(ctx context.Context, args []string) ([]byte, error)
}

func newFakeSystem() *fakeSystem {
	return &fakeSystem{
		homeDir:    "/Users/alice",
		executable: "/usr/local/bin/vpn-monitor",
		uid:        501,
		dirs:       make(map[string]fs.FileMode),
		files:      make(map[string][]byte),
		calls:      nil,
		loaded:     false,
		running:    false,
		pid:        0,
		runHook:    nil,
	}
}

func (f *fakeSystem) HomeDir() (string, error) {
	return f.homeDir, nil
}

func (f *fakeSystem) Executable() (string, error) {
	return f.executable, nil
}

func (f *fakeSystem) UID() int {
	return f.uid
}

func (f *fakeSystem) MkdirAll(path string, perm fs.FileMode) error {
	f.dirs[path] = perm
	return nil
}

func (f *fakeSystem) ReadFile(path string) ([]byte, error) {
	data, ok := f.files[path]
	if !ok {
		return nil, fs.ErrNotExist
	}

	return slices.Clone(data), nil
}

func (f *fakeSystem) WriteFile(path string, data []byte, _ fs.FileMode) error {
	f.files[path] = slices.Clone(data)
	return nil
}

func (f *fakeSystem) Remove(path string) error {
	if _, ok := f.files[path]; !ok {
		return fs.ErrNotExist
	}
	delete(
		f.files,
		path,
	)

	return nil
}

func (f *fakeSystem) RunLaunchctl(ctx context.Context, args ...string) ([]byte, error) {
	f.calls = append(
		f.calls,
		launchctlCall{
			args: slices.Clone(args),
		},
	)
	if f.runHook != nil {
		return f.runHook(ctx, args)
	}
	if len(args) == 0 {
		return nil, nil
	}

	switch args[0] {
	case "bootstrap":
		f.loaded = true
		f.running = true
		f.pid = 4242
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
			return []byte("Could not find service in domain for user gui: 501"), service.ErrNotLoaded
		}
		if f.running {
			return []byte("gui/501/com.godovdm.vpn-monitor = {\n\tstate = running\n\tpid = 4242\n}\n"), nil
		}
		return []byte("gui/501/com.godovdm.vpn-monitor = {\n\tstate = waiting\n}\n"), nil
	default:
		return nil, nil
	}
}

func TestManagerInstallWritesValidPlistAndLoadsAgent(t *testing.T) {
	t.Parallel()

	sys := newFakeSystem()
	mgr := service.NewManager(
		sys,
		"",
	)

	res, err := mgr.Install(
		context.Background(),
		service.InstallOptions{
			ConfigPath: "",
		},
	)
	if err != nil {
		t.Fatalf(
			"Install() error = %v",
			err,
		)
	}

	wantPlistPath := filepath.Join(
		"/Users/alice",
		"Library",
		"LaunchAgents",
		"com.godovdm.vpn-monitor.plist",
	)
	if res.Label != service.DefaultLabel {
		t.Errorf(
			"res.Label = %q, want %q",
			res.Label,
			service.DefaultLabel,
		)
	}
	if res.PlistPath != wantPlistPath {
		t.Errorf(
			"res.PlistPath = %q, want %q",
			res.PlistPath,
			wantPlistPath,
		)
	}

	raw, ok := sys.files[wantPlistPath]
	if !ok {
		t.Fatalf(
			"plist file not written at %q",
			wantPlistPath,
		)
	}

	// Verify well-formed XML.
	var doc any
	if err := xml.Unmarshal(
		raw,
		&doc,
	); err != nil {
		t.Fatalf(
			"generated plist is invalid XML: %v\n%s",
			err,
			string(raw),
		)
	}

	content := string(raw)
	for _, want := range []string{
		"<key>Label</key>",
		"<string>com.godovdm.vpn-monitor</string>",
		"<key>ProgramArguments</key>",
		"<string>/usr/local/bin/vpn-monitor</string>",
		"<string>serve</string>",
		"<key>RunAtLoad</key>",
		"<true/>",
		"<key>KeepAlive</key>",
	} {
		if !strings.Contains(
			content,
			want,
		) {
			t.Errorf(
				"plist missing %q:\n%s",
				want,
				content,
			)
		}
	}

	if strings.Contains(
		content,
		"--config",
	) {
		t.Errorf(
			"plist should not include --config when ConfigPath is empty:\n%s",
			content,
		)
	}

	wantDir := filepath.Join(
		"/Users/alice",
		"Library",
		"LaunchAgents",
	)
	if _, ok := sys.dirs[wantDir]; !ok {
		t.Errorf(
			"LaunchAgents dir %q was not created",
			wantDir,
		)
	}

	// Expect launchctl bootstrap gui/501 <plistPath>.
	foundBootstrap := false
	for _, call := range sys.calls {
		if slices.Equal(
			call.args,
			[]string{"bootstrap", "gui/501", wantPlistPath},
		) {
			foundBootstrap = true
		}
	}
	if !foundBootstrap {
		t.Errorf(
			"expected launchctl bootstrap call, got calls: %+v",
			sys.calls,
		)
	}
}

func TestManagerInstallWithConfigAndReinstallUnloadsFirst(t *testing.T) {
	t.Parallel()

	sys := newFakeSystem()
	sys.loaded = true
	sys.running = true
	sys.pid = 1001
	mgr := service.NewManager(
		sys,
		"",
	)

	cfgPath := "/Users/alice/my&configs/vpn-monitor.yaml"
	res, err := mgr.Install(
		context.Background(),
		service.InstallOptions{
			ConfigPath: cfgPath,
		},
	)
	if err != nil {
		t.Fatalf(
			"Install() error = %v",
			err,
		)
	}

	if res.ConfigPath != cfgPath {
		t.Errorf(
			"res.ConfigPath = %q, want %q",
			res.ConfigPath,
			cfgPath,
		)
	}

	raw := sys.files[res.PlistPath]
	var doc any
	if err := xml.Unmarshal(
		raw,
		&doc,
	); err != nil {
		t.Fatalf(
			"plist with & in path must be valid XML: %v\n%s",
			err,
			string(raw),
		)
	}

	content := string(raw)
	if !strings.Contains(
		content,
		"<string>--config</string>",
	) {
		t.Errorf(
			"plist missing --config arg:\n%s",
			content,
		)
	}
	if !strings.Contains(
		content,
		"<string>/Users/alice/my&amp;configs/vpn-monitor.yaml</string>",
	) {
		t.Errorf(
			"plist missing XML-escaped config path:\n%s",
			content,
		)
	}

	// Verify bootout happened before bootstrap when already loaded.
	bootoutIdx := -1
	bootstrapIdx := -1
	for i, call := range sys.calls {
		if len(call.args) > 0 && call.args[0] == "bootout" {
			bootoutIdx = i
		}
		if len(call.args) > 0 && call.args[0] == "bootstrap" {
			bootstrapIdx = i
		}
	}
	if bootoutIdx < 0 || bootstrapIdx < 0 || bootoutIdx >= bootstrapIdx {
		t.Errorf(
			"expected bootout before bootstrap on reinstall, got calls: %+v",
			sys.calls,
		)
	}
}

func TestManagerUninstallUnloadsAndRemovesPlist(t *testing.T) {
	t.Parallel()

	sys := newFakeSystem()
	mgr := service.NewManager(
		sys,
		"",
	)

	installRes, err := mgr.Install(
		context.Background(),
		service.InstallOptions{
			ConfigPath: "",
		},
	)
	if err != nil {
		t.Fatalf(
			"Install() error = %v",
			err,
		)
	}

	uninstallRes, err := mgr.Uninstall(context.Background())
	if err != nil {
		t.Fatalf(
			"Uninstall() error = %v",
			err,
		)
	}
	if !uninstallRes.WasInstalled || !uninstallRes.WasLoaded {
		t.Errorf(
			"Uninstall() = %+v, want WasInstalled=true and WasLoaded=true",
			uninstallRes,
		)
	}
	if _, exists := sys.files[installRes.PlistPath]; exists {
		t.Errorf(
			"plist %q should be removed after Uninstall()",
			installRes.PlistPath,
		)
	}
	if sys.loaded {
		t.Error("service should be unloaded after Uninstall()")
	}
}

func TestManagerUninstallIsIdempotentWhenAlreadyAbsent(t *testing.T) {
	t.Parallel()

	sys := newFakeSystem()
	mgr := service.NewManager(
		sys,
		"",
	)

	res, err := mgr.Uninstall(context.Background())
	if err != nil {
		t.Fatalf(
			"Uninstall() on absent service error = %v",
			err,
		)
	}
	if res.WasInstalled || res.WasLoaded {
		t.Errorf(
			"Uninstall() = %+v, want WasInstalled=false and WasLoaded=false",
			res,
		)
	}
}

func TestManagerStatusReportsInstalledLoadedAndRunningStates(t *testing.T) {
	t.Parallel()

	sys := newFakeSystem()
	mgr := service.NewManager(
		sys,
		"",
	)

	// 1. Not installed, not loaded.
	st, err := mgr.Status(context.Background())
	if err != nil {
		t.Fatalf(
			"Status() (absent) error = %v",
			err,
		)
	}
	if st.Installed || st.Loaded || st.Running || st.PID != 0 {
		t.Errorf(
			"Status() (absent) = %+v, want all false/0",
			st,
		)
	}

	// 2. Installed and running after Install.
	if _, err := mgr.Install(
		context.Background(),
		service.InstallOptions{
			ConfigPath: "",
		},
	); err != nil {
		t.Fatalf(
			"Install() error = %v",
			err,
		)
	}

	st, err = mgr.Status(context.Background())
	if err != nil {
		t.Fatalf(
			"Status() (running) error = %v",
			err,
		)
	}
	if !st.Installed || !st.Loaded || !st.Running || st.PID != 4242 {
		t.Errorf(
			"Status() (running) = %+v, want Installed=true Loaded=true Running=true PID=4242",
			st,
		)
	}

	// 3. Installed and loaded, but waiting (not running).
	sys.running = false
	sys.pid = 0
	st, err = mgr.Status(context.Background())
	if err != nil {
		t.Fatalf(
			"Status() (waiting) error = %v",
			err,
		)
	}
	if !st.Installed || !st.Loaded || st.Running || st.PID != 0 {
		t.Errorf(
			"Status() (waiting) = %+v, want Installed=true Loaded=true Running=false PID=0",
			st,
		)
	}

	// 4. Installed plist on disk, but unloaded from launchd.
	sys.loaded = false
	st, err = mgr.Status(context.Background())
	if err != nil {
		t.Fatalf(
			"Status() (unloaded) error = %v",
			err,
		)
	}
	if !st.Installed || st.Loaded || st.Running || st.PID != 0 {
		t.Errorf(
			"Status() (unloaded) = %+v, want Installed=true Loaded=false Running=false PID=0",
			st,
		)
	}
}

func TestManagerPropagatesUnexpectedLaunchctlErrors(t *testing.T) {
	t.Parallel()

	permErr := errors.New("permission denied")
	sys := newFakeSystem()
	sys.runHook = func(_ context.Context, _ []string) ([]byte, error) {
		return []byte("Operation not permitted"), permErr
	}
	mgr := service.NewManager(
		sys,
		"",
	)

	if _, err := mgr.Status(context.Background()); !errors.Is(err, permErr) {
		t.Errorf(
			"Status() error = %v, want %v",
			err,
			permErr,
		)
	}
	if _, err := mgr.Uninstall(context.Background()); !errors.Is(err, permErr) {
		t.Errorf(
			"Uninstall() error = %v, want %v",
			err,
			permErr,
		)
	}
}
