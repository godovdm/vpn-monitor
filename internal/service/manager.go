package service

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	// DefaultLabel is the default macOS LaunchAgent label for vpn-monitor.
	DefaultLabel = "com.godovdm.vpn-monitor"

	dirPerm   = 0o755
	plistPerm = 0o644
)

// ErrNotLoaded indicates that the LaunchAgent is not currently loaded in launchd.
var ErrNotLoaded = errors.New("launchd service not loaded")

// InstallOptions configures LaunchAgent installation.
type InstallOptions struct {
	ConfigPath string
}

// InstallResult describes an installed LaunchAgent.
type InstallResult struct {
	Label      string `json:"label"`
	PlistPath  string `json:"plist_path"`
	BinaryPath string `json:"binary_path"`
	ConfigPath string `json:"config_path,omitempty"`
	LogPath    string `json:"log_path"`
}

// UninstallResult describes the outcome of uninstalling the LaunchAgent.
type UninstallResult struct {
	Label        string `json:"label"`
	PlistPath    string `json:"plist_path"`
	WasInstalled bool   `json:"was_installed"`
	WasLoaded    bool   `json:"was_loaded"`
}

// Status reports the current LaunchAgent installation and launchd state.
type Status struct {
	Label     string `json:"label"`
	PlistPath string `json:"plist_path"`
	Installed bool   `json:"installed"`
	Loaded    bool   `json:"loaded"`
	Running   bool   `json:"running"`
	PID       int    `json:"pid,omitempty"`
}

// Manager manages the lifecycle of the vpn-monitor macOS LaunchAgent.
type Manager struct {
	sys   System
	label string
}

// NewManager creates a LaunchAgent Manager backed by the given System seam.
// If label is empty, DefaultLabel is used.
func NewManager(
	sys System,
	label string,
) *Manager {
	if label == "" {
		label = DefaultLabel
	}

	return &Manager{
		sys:   sys,
		label: label,
	}
}

// PlistPath returns the LaunchAgent plist path inside ~/Library/LaunchAgents.
func (m *Manager) PlistPath() (string, error) {
	home, err := m.sys.HomeDir()
	if err != nil {
		return "", fmt.Errorf(
			"resolve home directory: %w",
			err,
		)
	}

	return filepath.Join(
		home,
		"Library",
		"LaunchAgents",
		m.label+".plist",
	), nil
}

// Install writes the LaunchAgent plist and loads it via launchctl.
func (m *Manager) Install(
	ctx context.Context,
	opts InstallOptions,
) (InstallResult, error) {
	home, err := m.sys.HomeDir()
	if err != nil {
		return InstallResult{
				Label:      "",
				PlistPath:  "",
				BinaryPath: "",
				ConfigPath: "",
				LogPath:    "",
			}, fmt.Errorf(
				"resolve home directory: %w",
				err,
			)
	}

	binPath, err := m.sys.Executable()
	if err != nil {
		return InstallResult{
				Label:      "",
				PlistPath:  "",
				BinaryPath: "",
				ConfigPath: "",
				LogPath:    "",
			}, fmt.Errorf(
				"resolve executable path: %w",
				err,
			)
	}

	launchAgentsDir := filepath.Join(
		home,
		"Library",
		"LaunchAgents",
	)
	if err := m.sys.MkdirAll(
		launchAgentsDir,
		dirPerm,
	); err != nil {
		return InstallResult{
				Label:      "",
				PlistPath:  "",
				BinaryPath: "",
				ConfigPath: "",
				LogPath:    "",
			}, fmt.Errorf(
				"create LaunchAgents directory: %w",
				err,
			)
	}

	logsDir := filepath.Join(
		home,
		"Library",
		"Logs",
	)
	if err := m.sys.MkdirAll(
		logsDir,
		dirPerm,
	); err != nil {
		return InstallResult{
				Label:      "",
				PlistPath:  "",
				BinaryPath: "",
				ConfigPath: "",
				LogPath:    "",
			}, fmt.Errorf(
				"create Logs directory: %w",
				err,
			)
	}

	plistPath := filepath.Join(
		launchAgentsDir,
		m.label+".plist",
	)
	logPath := filepath.Join(
		logsDir,
		"vpn-monitor.log",
	)

	configPath := opts.ConfigPath
	if configPath != "" && !filepath.IsAbs(configPath) {
		absPath, err := filepath.Abs(configPath)
		if err != nil {
			return InstallResult{
					Label:      "",
					PlistPath:  "",
					BinaryPath: "",
					ConfigPath: "",
					LogPath:    "",
				}, fmt.Errorf(
					"resolve config path: %w",
					err,
				)
		}
		configPath = absPath
	}

	plistBytes, err := renderPlist(
		m.label,
		binPath,
		configPath,
		logPath,
	)
	if err != nil {
		return InstallResult{
			Label:      "",
			PlistPath:  "",
			BinaryPath: "",
			ConfigPath: "",
			LogPath:    "",
		}, err
	}

	if err := m.sys.WriteFile(
		plistPath,
		plistBytes,
		plistPerm,
	); err != nil {
		return InstallResult{
				Label:      "",
				PlistPath:  "",
				BinaryPath: "",
				ConfigPath: "",
				LogPath:    "",
			}, fmt.Errorf(
				"write plist %s: %w",
				plistPath,
				err,
			)
	}

	if err := m.unloadIfLoaded(ctx); err != nil {
		return InstallResult{
			Label:      "",
			PlistPath:  "",
			BinaryPath: "",
			ConfigPath: "",
			LogPath:    "",
		}, err
	}

	out, err := m.sys.RunLaunchctl(
		ctx,
		"bootstrap",
		m.domainTarget(),
		plistPath,
	)
	if err != nil {
		return InstallResult{
				Label:      "",
				PlistPath:  "",
				BinaryPath: "",
				ConfigPath: "",
				LogPath:    "",
			}, fmt.Errorf(
				"launchctl bootstrap: %w (%s)",
				err,
				strings.TrimSpace(string(out)),
			)
	}

	return InstallResult{
		Label:      m.label,
		PlistPath:  plistPath,
		BinaryPath: binPath,
		ConfigPath: configPath,
		LogPath:    logPath,
	}, nil
}

// Uninstall unloads the LaunchAgent via launchctl and removes its plist file.
// It is idempotent if the agent is already unloaded or the plist is already absent.
func (m *Manager) Uninstall(ctx context.Context) (UninstallResult, error) {
	plistPath, err := m.PlistPath()
	if err != nil {
		return UninstallResult{
			Label:        "",
			PlistPath:    "",
			WasInstalled: false,
			WasLoaded:    false,
		}, err
	}

	wasLoaded, err := m.unload(ctx)
	if err != nil {
		return UninstallResult{
			Label:        "",
			PlistPath:    "",
			WasInstalled: false,
			WasLoaded:    false,
		}, err
	}

	wasInstalled := true
	if err := m.sys.Remove(plistPath); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			wasInstalled = false
		} else {
			return UninstallResult{
					Label:        "",
					PlistPath:    "",
					WasInstalled: false,
					WasLoaded:    false,
				}, fmt.Errorf(
					"remove plist %s: %w",
					plistPath,
					err,
				)
		}
	}

	return UninstallResult{
		Label:        m.label,
		PlistPath:    plistPath,
		WasInstalled: wasInstalled,
		WasLoaded:    wasLoaded,
	}, nil
}

// Status checks whether the LaunchAgent plist is installed and whether it is loaded/running in launchd.
func (m *Manager) Status(ctx context.Context) (Status, error) {
	plistPath, err := m.PlistPath()
	if err != nil {
		return Status{
			Label:     "",
			PlistPath: "",
			Installed: false,
			Loaded:    false,
			Running:   false,
			PID:       0,
		}, err
	}

	installed := true
	if _, err := m.sys.ReadFile(plistPath); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			installed = false
		} else {
			return Status{
					Label:     "",
					PlistPath: "",
					Installed: false,
					Loaded:    false,
					Running:   false,
					PID:       0,
				}, fmt.Errorf(
					"read plist %s: %w",
					plistPath,
					err,
				)
		}
	}

	out, err := m.sys.RunLaunchctl(
		ctx,
		"print",
		m.serviceTarget(),
	)
	if err != nil {
		if isNotLoaded(ctx, out, err) {
			return Status{
				Label:     m.label,
				PlistPath: plistPath,
				Installed: installed,
				Loaded:    false,
				Running:   false,
				PID:       0,
			}, nil
		}

		return Status{
				Label:     "",
				PlistPath: "",
				Installed: false,
				Loaded:    false,
				Running:   false,
				PID:       0,
			}, fmt.Errorf(
				"launchctl print: %w (%s)",
				err,
				strings.TrimSpace(string(out)),
			)
	}

	running, pid := parseLaunchctlPrint(string(out))

	return Status{
		Label:     m.label,
		PlistPath: plistPath,
		Installed: installed,
		Loaded:    true,
		Running:   running,
		PID:       pid,
	}, nil
}

func parseLaunchctlPrint(output string) (bool, int) {
	var running bool
	var pid int

	for _, line := range strings.Split(
		output,
		"\n",
	) {
		trimmed := strings.TrimSpace(line)
		if val, ok := strings.CutPrefix(
			trimmed,
			"state =",
		); ok {
			if strings.TrimSpace(val) == "running" {
				running = true
			}
		} else if val, ok := strings.CutPrefix(
			trimmed,
			"pid =",
		); ok {
			if parsed, err := strconv.Atoi(strings.TrimSpace(val)); err == nil && parsed > 0 {
				pid = parsed
				running = true
			}
		}
	}

	return running, pid
}

func (m *Manager) unload(ctx context.Context) (bool, error) {
	out, err := m.sys.RunLaunchctl(
		ctx,
		"bootout",
		m.serviceTarget(),
	)
	if err == nil {
		return true, nil
	}
	if isNotLoaded(ctx, out, err) {
		return false, nil
	}

	return false, fmt.Errorf(
		"launchctl bootout: %w (%s)",
		err,
		strings.TrimSpace(string(out)),
	)
}

func (m *Manager) unloadIfLoaded(ctx context.Context) error {
	_, err := m.unload(ctx)
	return err
}

func isNotLoaded(
	ctx context.Context,
	output []byte,
	err error,
) bool {
	if err == nil || ctx.Err() != nil {
		return false
	}
	if errors.Is(err, ErrNotLoaded) {
		return true
	}

	lower := strings.ToLower(string(output))
	return strings.Contains(
		lower,
		"could not find service",
	) || strings.Contains(
		lower,
		"no such process",
	)
}

func (m *Manager) domainTarget() string {
	return fmt.Sprintf(
		"gui/%d",
		m.sys.UID(),
	)
}

func (m *Manager) serviceTarget() string {
	return fmt.Sprintf(
		"gui/%d/%s",
		m.sys.UID(),
		m.label,
	)
}

func renderPlist(
	label string,
	binaryPath string,
	configPath string,
	logPath string,
) ([]byte, error) {
	programArgs := []string{
		binaryPath,
		"serve",
	}
	if configPath != "" {
		programArgs = append(
			programArgs,
			"--config",
			configPath,
		)
	}

	var buf bytes.Buffer
	buf.WriteString("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n")
	buf.WriteString("<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n")
	buf.WriteString("<plist version=\"1.0\">\n")
	buf.WriteString("<dict>\n")

	if err := writePlistString(
		&buf,
		"Label",
		label,
	); err != nil {
		return nil, err
	}

	buf.WriteString("\t<key>ProgramArguments</key>\n")
	buf.WriteString("\t<array>\n")
	for _, arg := range programArgs {
		buf.WriteString("\t\t<string>")
		if err := xml.EscapeText(
			&buf,
			[]byte(arg),
		); err != nil {
			return nil, fmt.Errorf(
				"escape plist arg: %w",
				err,
			)
		}
		buf.WriteString("</string>\n")
	}
	buf.WriteString("\t</array>\n")

	buf.WriteString("\t<key>RunAtLoad</key>\n")
	buf.WriteString("\t<true/>\n")
	buf.WriteString("\t<key>KeepAlive</key>\n")
	buf.WriteString("\t<true/>\n")

	if err := writePlistString(
		&buf,
		"StandardOutPath",
		logPath,
	); err != nil {
		return nil, err
	}
	if err := writePlistString(
		&buf,
		"StandardErrorPath",
		logPath,
	); err != nil {
		return nil, err
	}

	buf.WriteString("</dict>\n")
	buf.WriteString("</plist>\n")

	return buf.Bytes(), nil
}

func writePlistString(
	buf *bytes.Buffer,
	key string,
	val string,
) error {
	buf.WriteString("\t<key>")
	if err := xml.EscapeText(
		buf,
		[]byte(key),
	); err != nil {
		return fmt.Errorf(
			"escape plist key: %w",
			err,
		)
	}
	buf.WriteString("</key>\n\t<string>")
	if err := xml.EscapeText(
		buf,
		[]byte(val),
	); err != nil {
		return fmt.Errorf(
			"escape plist value: %w",
			err,
		)
	}
	buf.WriteString("</string>\n")

	return nil
}
