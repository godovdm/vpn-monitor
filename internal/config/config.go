package config

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	// EnvConfigPath overrides the default config file location.
	EnvConfigPath = "VPN_MONITOR_CONFIG"
	// EnvClashSecret overrides router.secret from the environment.
	EnvClashSecret = "CLASH_SECRET"

	defaultHost             = "127.0.0.1"
	defaultPort             = 18765
	defaultHostPollInterval = 5 * time.Second
	defaultEventBufferSize  = 500

	defaultClashURL             = "http://192.168.2.1:9090"
	defaultRouterPollInterval   = 30 * time.Second
	defaultDelayTimeout         = 5 * time.Second
	defaultSlowThreshold        = 500 * time.Millisecond
	defaultDelayTestURL         = "http://www.gstatic.com/generate_204"
	defaultEndpointPollInterval = 60 * time.Second
	defaultCanaryPollInterval   = 60 * time.Second
	defaultEgressCacheTTL       = 30 * time.Minute
	defaultPhysicalInterface    = "en0"
)

// Config holds the full vpn-monitor configuration.
type Config struct {
	Daemon             DaemonConfig   `yaml:"daemon"`
	Router             RouterConfig   `yaml:"router"`
	Canaries           []CanaryConfig `yaml:"canaries"`
	CanaryPollInterval time.Duration  `yaml:"canary_poll_interval"`
	DNS                DNSConfig      `yaml:"dns"`
	Egress             EgressConfig   `yaml:"egress"`
}

// DaemonConfig configures the local HTTP/SSE daemon.
type DaemonConfig struct {
	Host             string        `yaml:"host"`
	Port             int           `yaml:"port"`
	HostPollInterval time.Duration `yaml:"host_poll_interval"`
	EventBufferSize  int           `yaml:"event_buffer_size"`
}

// Addr returns the host:port listen address for the daemon.
func (d DaemonConfig) Addr() string {
	return net.JoinHostPort(
		d.Host,
		strconv.Itoa(d.Port),
	)
}

// BaseURL returns the HTTP base URL for reaching the local daemon.
func (d DaemonConfig) BaseURL() string {
	return "http://" + d.Addr()
}

// RouterConfig configures OpenWrt podkop (sing-box) Clash API and Outbound Endpoints.
type RouterConfig struct {
	ClashURL             string            `yaml:"clash_url"`
	Secret               string            `yaml:"secret"`
	PollInterval         time.Duration     `yaml:"poll_interval"`
	DelayTimeout         time.Duration     `yaml:"delay_timeout"`
	SlowThreshold        time.Duration     `yaml:"slow_threshold"`
	DelayTestURL         string            `yaml:"delay_test_url"`
	SocksProxy           string            `yaml:"socks_proxy"`
	Endpoints            map[string]string `yaml:"endpoints"`
	EndpointPollInterval time.Duration     `yaml:"endpoint_poll_interval"`
}

// CanaryConfig defines a single Canary target to monitor.
type CanaryConfig struct {
	Name          string        `yaml:"name"`
	URL           string        `yaml:"url"`
	ExpectedVia   string        `yaml:"expected_via"`
	SlowThreshold time.Duration `yaml:"slow_threshold"`
}

// DNSConfig configures DNS classification overrides.
type DNSConfig struct {
	StubIPs []string `yaml:"stub_ips"`
}

// EgressConfig configures Egress GeoIP caching and physical interface probing.
type EgressConfig struct {
	CacheTTL          time.Duration `yaml:"cache_ttl"`
	PhysicalInterface string        `yaml:"physical_interface"`
}

// Default returns a Config populated with sensible working defaults.
func Default() Config {
	return Config{
		Daemon: DaemonConfig{
			Host:             defaultHost,
			Port:             defaultPort,
			HostPollInterval: defaultHostPollInterval,
			EventBufferSize:  defaultEventBufferSize,
		},
		Router: RouterConfig{
			ClashURL:             defaultClashURL,
			Secret:               "",
			PollInterval:         defaultRouterPollInterval,
			DelayTimeout:         defaultDelayTimeout,
			SlowThreshold:        defaultSlowThreshold,
			DelayTestURL:         defaultDelayTestURL,
			SocksProxy:           "",
			Endpoints:            map[string]string{},
			EndpointPollInterval: defaultEndpointPollInterval,
		},
		Canaries:           nil,
		CanaryPollInterval: defaultCanaryPollInterval,
		DNS: DNSConfig{
			StubIPs: nil,
		},
		Egress: EgressConfig{
			CacheTTL:          defaultEgressCacheTTL,
			PhysicalInterface: defaultPhysicalInterface,
		},
	}
}

// DefaultPath returns ~/.config/vpn-monitor/config.yaml.
func DefaultPath() (string, error) {
	return defaultPathFrom(os.UserHomeDir)
}

func defaultPathFrom(homeDir func() (string, error)) (string, error) {
	home, err := homeDir()
	if err != nil {
		return "", fmt.Errorf(
			"resolve home directory: %w",
			err,
		)
	}

	return filepath.Join(
		home,
		".config",
		"vpn-monitor",
		"config.yaml",
	), nil
}

// Load reads configuration using explicitPath, VPN_MONITOR_CONFIG, or the default path.
func Load(explicitPath string) (Config, error) {
	return LoadFrom(
		explicitPath,
		os.Getenv,
		os.UserHomeDir,
	)
}

// LoadFrom reads configuration with injectable env and home directory resolvers.
func LoadFrom(
	explicitPath string,
	getenv func(string) string,
	homeDir func() (string, error),
) (Config, error) {
	cfg := Default()

	path := explicitPath
	required := explicitPath != ""
	if path == "" {
		if envPath := getenv(EnvConfigPath); envPath != "" {
			path = envPath
			required = true
		}
	}

	if path == "" {
		var err error
		path, err = defaultPathFrom(homeDir)
		if err != nil {
			return Config{}, err
		}
	}

	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && !required {
			applyEnvOverrides(
				&cfg,
				getenv,
			)
			return cfg, nil
		}

		return Config{}, fmt.Errorf(
			"read config %q: %w",
			path,
			err,
		)
	}

	if err := yaml.Unmarshal(
		data,
		&cfg,
	); err != nil {
		return Config{}, fmt.Errorf(
			"parse config %q: %w",
			path,
			err,
		)
	}

	if cfg.Router.Endpoints == nil {
		cfg.Router.Endpoints = map[string]string{}
	}

	applyEnvOverrides(
		&cfg,
		getenv,
	)

	return cfg, nil
}

func applyEnvOverrides(
	cfg *Config,
	getenv func(string) string,
) {
	if secret := getenv(EnvClashSecret); secret != "" {
		cfg.Router.Secret = secret
	}
}
