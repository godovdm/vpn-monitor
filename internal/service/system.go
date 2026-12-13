package service

import (
	"context"
	"io/fs"
	"os"
	"os/exec"
)

// System is the narrow OS boundary seam for macOS LaunchAgent management.
type System interface {
	HomeDir() (string, error)
	Executable() (string, error)
	UID() int
	MkdirAll(path string, perm fs.FileMode) error
	ReadFile(path string) ([]byte, error)
	WriteFile(path string, data []byte, perm fs.FileMode) error
	Remove(path string) error
	RunLaunchctl(ctx context.Context, args ...string) ([]byte, error)
}

// MacSystem implements System using real macOS filesystem and launchctl calls.
type MacSystem struct{}

// NewMacSystem returns a System backed by the local macOS host.
func NewMacSystem() *MacSystem {
	return &MacSystem{}
}

// HomeDir returns the current user's home directory.
func (*MacSystem) HomeDir() (string, error) {
	return os.UserHomeDir()
}

// Executable returns the path to the currently running executable.
func (*MacSystem) Executable() (string, error) {
	return os.Executable()
}

// UID returns the numeric user ID of the caller.
func (*MacSystem) UID() int {
	return os.Getuid()
}

// MkdirAll creates a directory along with any necessary parents.
func (*MacSystem) MkdirAll(path string, perm fs.FileMode) error {
	return os.MkdirAll(
		path,
		perm,
	)
}

// ReadFile reads the named file and returns its contents.
func (*MacSystem) ReadFile(path string) ([]byte, error) {
	return os.ReadFile(path)
}

// WriteFile writes data to the named file with the given permissions.
func (*MacSystem) WriteFile(path string, data []byte, perm fs.FileMode) error {
	return os.WriteFile(
		path,
		data,
		perm,
	)
}

// Remove deletes the named file.
func (*MacSystem) Remove(path string) error {
	return os.Remove(path)
}

// RunLaunchctl runs `launchctl <args...>` and returns combined stdout/stderr output.
func (*MacSystem) RunLaunchctl(ctx context.Context, args ...string) ([]byte, error) {
	return exec.CommandContext(
		ctx,
		"launchctl",
		args...,
	).CombinedOutput()
}
