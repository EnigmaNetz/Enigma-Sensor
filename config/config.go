package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"EnigmaNetz/Enigma-Go-Sensor/internal/flowlogs/lbrules"
)

// Config represents the application configuration
type Config struct {
	// NetworkID is a user-defined identifier for this network/sensor (required)
	NetworkID string `json:"network_id"`

	// Logging configuration
	Logging struct {
		// File is the path to the log file. If empty, logs to stdout only
		File string `json:"file"`
		// MaxSizeMB is the maximum size of log file before rotation (min 10MB, max 500MB)
		MaxSizeMB int64 `json:"max_size_mb"`
		// LogRetentionDays is the number of days to keep log files (min 1, max 30)
		LogRetentionDays int `json:"log_retention_days"`
		// MaxBackups is the maximum number of old log files to retain (min 1, max 10)
		MaxBackups int `json:"max_backups"`
	} `json:"logging"`

	// Capture configuration
	Capture struct {
		// Enabled turns live packet capture on or off (default: true). A sensor that only reads
		// Azure flow logs or ingests PCAP files sets it to false and needs no capture interface.
		Enabled *bool `json:"enabled,omitempty"`
		// OutputDir is where capture files are stored
		OutputDir string `json:"output_dir"`
		// WindowSeconds is how long each capture runs
		WindowSeconds int `json:"window_seconds"`
		// Loop determines if the sensor should run in a continuous loop
		Loop bool `json:"loop"`
		// Interface specifies which network interface to capture from. "any" captures on every interface
		Interface string `json:"interface"`
		// MaxProcessingWorkers is the max number of concurrent PCAP processing workers (default: 10, min: 1, max: 20)
		MaxProcessingWorkers int `json:"max_processing_workers"`
		// RetentionHours is how long to keep zeek_out folders after processing (0 = delete immediately after upload, max 720)
		RetentionHours *int `json:"retention_hours,omitempty"`
	} `json:"capture"`

	// Enigma API configuration
	EnigmaAPI struct {
		// Server is the Enigma API server address
		Server string `json:"server"`
		// APIKey is the Enigma API key
		APIKey string `json:"api_key"`
		// CACertFile is an optional PEM CA certificate file for gRPC TLS
		CACertFile string `json:"ca_cert_file"`
		// Upload is whether to upload captured data to the Enigma API
		Upload bool `json:"upload"`
		// MaxPayloadSizeMB is the most uncompressed record data in one upload before it is split
		// into several (default: 25MB, capped at 96MB)
		MaxPayloadSizeMB int64 `json:"max_payload_size_mb"`
	} `json:"enigma_api"`

	// Buffering configuration for local retries during publisher outages
	Buffering struct {
		// Dir is the directory to store buffered payloads
		Dir string `json:"dir"`
		// MaxAgeHours is the maximum age of buffered items before purge
		MaxAgeHours int `json:"max_age_hours"`
		// MaxSizeMB caps the total size of buffered payloads; the oldest are dropped first
		MaxSizeMB int64 `json:"max_size_mb"`
		// MinFreeMB is the free disk space buffering must leave on the buffer's volume
		MinFreeMB int64 `json:"min_free_mb"`
	} `json:"buffering"`

	// Zeek configuration
	Zeek struct {
		// Path is ignored on every platform: Linux runs the Zeek bundled with
		// the sensor, macOS runs /opt/zeek/bin/zeek and Windows runs its
		// extracted runtime (see internal/zeekruntime). Kept so existing config
		// files still parse.
		Path string `json:"path"`
		// SamplingPercentage is the percentage of traffic to process (0-100)
		SamplingPercentage float64 `json:"sampling_percentage"`
		// ExcludedSubnets is a comma-delimited list of CIDRs (e.g.
		// "10.0.0.0/8,172.20.10.0/24"). Any flow/record whose source or
		// destination IP falls inside one of these subnets is dropped from the
		// produced logs and never uploaded. Stored as a single string (not an
		// array) so it flows through the reflection-based SENSOR_ env overrides
		// (SENSOR_ZEEK_EXCLUDED_SUBNETS). Empty = feature off.
		ExcludedSubnets string `json:"excluded_subnets"`
	} `json:"zeek"`

	// PcapIngest configuration for offline PCAP file processing
	PcapIngest struct {
		// Enabled controls whether the PCAP ingest watcher is active
		Enabled bool `json:"enabled"`
		// WatchDir is the directory to watch for incoming PCAP files
		WatchDir string `json:"watch_dir"`
		// PollIntervalSeconds is how often to poll for new files (default: 10, min: 1, max: 300)
		PollIntervalSeconds int `json:"poll_interval_seconds"`
		// FileStableSeconds is how long a file's size must be unchanged before processing (default: 5, min: 1, max: 60)
		FileStableSeconds int `json:"file_stable_seconds"`
	} `json:"pcap_ingest"`

	// AzureFlowLogs reads Azure VNet flow logs from a storage account and uploads them as conn
	// records, for VMs a packet capture cannot see (B1CF-2140)
	AzureFlowLogs struct {
		// Enabled turns the flow log poller on
		Enabled bool `json:"enabled"`
		// StorageAccount is the storage account the flow logs are written to, or a
		// comma-separated list of them, for VNets in several regions. Keep the first account
		// first when adding more: its read positions are kept under its blob names alone
		StorageAccount string `json:"storage_account"`
		// Container holds the flow logs (default: insights-logs-flowlogflowevent)
		Container string `json:"container"`
		// BlobEndpoint overrides https://<storage_account>.blob.core.windows.net, for a
		// sovereign cloud. Must be https, and works with one storage account only
		BlobEndpoint string `json:"blob_endpoint"`
		// ManagedIdentityClientID selects a user-assigned managed identity; empty uses the VM's
		// system-assigned identity
		ManagedIdentityClientID string `json:"managed_identity_client_id"`
		// VNetCIDRs is a comma-separated list of the virtual network's address spaces, for
		// local_orig and local_resp. Empty means the private address ranges
		VNetCIDRs string `json:"vnet_cidrs"`
		// LBRules is a comma-separated list of <backend IP or CIDR>:<port>[/tcp|/udp]=<service>
		// entries that set service for flows to load balancer backends
		LBRules string `json:"lb_rules"`
		// PollIntervalSeconds is how often new flow log records are read (default: 60, min: 10, max: 3600)
		PollIntervalSeconds int `json:"poll_interval_seconds"`
		// MaxFlowAgeMinutes is how long a connection stays open before its counters so far are
		// uploaded (default: 60, min: 5, max: 1440)
		MaxFlowAgeMinutes int `json:"max_flow_age_minutes"`
		// StateFile records how far each flow log has been read (default: logs/flowlogs-state.json)
		StateFile string `json:"state_file"`
	} `json:"azure_flow_logs"`

	// Diagnostics controls the remote diagnostics bundle (B1CF-2337)
	Diagnostics DiagnosticsConfig `json:"diagnostics"`
}

// DiagnosticsConfig is the diagnostics section of the config.
type DiagnosticsConfig struct {
	// AllowRemoteRequest lets Enigma request a diagnostics bundle from this sensor through the
	// heartbeat (default: false). The heartbeat reports this setting; it cannot be changed remotely.
	AllowRemoteRequest bool `json:"allow_remote_request"`
}

// CaptureEnabled reports whether live packet capture runs. Unset means it does.
func (c *Config) CaptureEnabled() bool {
	return c.Capture.Enabled == nil || *c.Capture.Enabled
}

// FlowLogVNetCIDRs returns the configured virtual network address spaces as a trimmed,
// non-empty slice. Entries are validated by ValidateAndSetDefaults at load time.
func (c *Config) FlowLogVNetCIDRs() []string {
	return splitCSV(c.AzureFlowLogs.VNetCIDRs)
}

// FlowLogAccount is a storage account the flow log poller reads, and its blob service endpoint.
type FlowLogAccount struct {
	Name     string
	Endpoint string
}

// FlowLogAccounts returns the storage accounts the flow log poller reads, in the configured
// order. With blob_endpoint set there is one, at that endpoint.
func (c *Config) FlowLogAccounts() []FlowLogAccount {
	a := c.AzureFlowLogs
	if a.BlobEndpoint != "" {
		name := ""
		if names := splitCSV(a.StorageAccount); len(names) > 0 {
			name = names[0]
		}
		if u, err := url.Parse(a.BlobEndpoint); name == "" && err == nil {
			name = u.Host
		}
		return []FlowLogAccount{{Name: name, Endpoint: a.BlobEndpoint}}
	}
	var out []FlowLogAccount
	for _, name := range splitCSV(a.StorageAccount) {
		out = append(out, FlowLogAccount{Name: name, Endpoint: "https://" + name + ".blob.core.windows.net"})
	}
	return out
}

// DefaultFlowLogContainer is where Network Watcher writes VNet flow logs.
const DefaultFlowLogContainer = "insights-logs-flowlogflowevent"

var (
	storageAccountName = regexp.MustCompile(`^[a-z0-9]{3,24}$`)
	// containerName follows Azure's rules: 3 to 63 lowercase letters, digits and single hyphens
	containerName = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9]|-[a-z0-9]){2,62}$`)
	guidPattern   = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)

// validateAzureFlowLogs sets the flow log defaults and checks the section when it is enabled.
func (config *Config) validateAzureFlowLogs() error {
	a := &config.AzureFlowLogs
	if !a.Enabled {
		return nil
	}
	if config.Capture.OutputDir == "" {
		return fmt.Errorf("capture.output_dir is required when azure_flow_logs is enabled: the converted logs are written there")
	}
	accounts := splitCSV(a.StorageAccount)
	if a.BlobEndpoint == "" {
		if len(accounts) == 0 {
			return fmt.Errorf("azure_flow_logs.storage_account is required: one storage account, or a comma-separated list")
		}
		seen := map[string]bool{}
		for _, name := range accounts {
			if !storageAccountName.MatchString(name) {
				return fmt.Errorf("azure_flow_logs.storage_account: each account must be 3 to 24 lowercase letters and digits, got %q", name)
			}
			if seen[name] {
				return fmt.Errorf("azure_flow_logs.storage_account lists %q twice", name)
			}
			seen[name] = true
		}
	} else {
		if len(accounts) > 1 {
			return fmt.Errorf("azure_flow_logs.blob_endpoint supports one storage account only; list one account, and run a sensor for each further account in that cloud")
		}
		u, err := url.Parse(a.BlobEndpoint)
		if err != nil || u.Scheme != "https" || u.Host == "" || (u.Path != "" && u.Path != "/") {
			return fmt.Errorf("azure_flow_logs.blob_endpoint must be an https URL with no path, got %q", a.BlobEndpoint)
		}
	}
	if a.Container == "" {
		a.Container = DefaultFlowLogContainer
	} else if !containerName.MatchString(a.Container) {
		return fmt.Errorf("azure_flow_logs.container %q is not a valid container name", a.Container)
	}
	if a.ManagedIdentityClientID != "" && !guidPattern.MatchString(a.ManagedIdentityClientID) {
		return fmt.Errorf("azure_flow_logs.managed_identity_client_id must be a client ID (a GUID), got %q", a.ManagedIdentityClientID)
	}
	// The poller parses these with netip too, so a value that passes here cannot fail there.
	// netip keeps an IPv4-mapped IPv6 prefix as IPv6, which never matches a tuple, so it is refused.
	for _, entry := range splitCSV(a.VNetCIDRs) {
		if p, err := netip.ParsePrefix(entry); err != nil || !p.Addr().Is4() {
			return fmt.Errorf("azure_flow_logs.vnet_cidrs: invalid IPv4 CIDR %q (expected e.g. 10.0.0.0/16)", entry)
		}
	}
	if _, err := lbrules.Parse(a.LBRules); err != nil {
		return fmt.Errorf("azure_flow_logs.lb_rules: %w", err)
	}
	if a.PollIntervalSeconds == 0 {
		a.PollIntervalSeconds = 60
	} else if a.PollIntervalSeconds < 10 || a.PollIntervalSeconds > 3600 {
		return fmt.Errorf("azure_flow_logs.poll_interval_seconds must be between 10 and 3600, got %d", a.PollIntervalSeconds)
	}
	if a.MaxFlowAgeMinutes == 0 {
		a.MaxFlowAgeMinutes = 60
	} else if a.MaxFlowAgeMinutes < 5 || a.MaxFlowAgeMinutes > 1440 {
		return fmt.Errorf("azure_flow_logs.max_flow_age_minutes must be between 5 and 1440, got %d", a.MaxFlowAgeMinutes)
	}
	if a.StateFile == "" {
		a.StateFile = "logs/flowlogs-state.json"
	}
	return nil
}

// splitCSV splits a comma-delimited string into trimmed, non-empty entries.
func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// ExcludedSubnetList returns the configured excluded subnet CIDRs as a trimmed,
// non-empty slice. Returns nil when the feature is off. Entries are validated by
// ValidateAndSetDefaults at load time.
func (c *Config) ExcludedSubnetList() []string {
	return splitCSV(c.Zeek.ExcludedSubnets)
}

// validateNetworkID validates the network_id format
// Rules: 1-64 characters, alphanumeric + spaces/hyphens/underscores, must start/end with alphanumeric
func validateNetworkID(networkID string) error {
	networkID = strings.TrimSpace(networkID)

	if networkID == "" {
		return fmt.Errorf("network_id is required in config.json")
	}

	if networkID == "REPLACE_WITH_YOUR_NETWORK_ID" {
		return fmt.Errorf("network_id must be set to a real value (not the placeholder from config.example.json)")
	}

	if len(networkID) > 64 {
		return fmt.Errorf("network_id must be 64 characters or less, got %d", len(networkID))
	}

	// Must start and end with alphanumeric, can contain letters, numbers, spaces, hyphens, underscores
	validPattern := regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9\-_ ]*[a-zA-Z0-9]$|^[a-zA-Z0-9]$`)
	if !validPattern.MatchString(networkID) {
		return fmt.Errorf("network_id must start and end with a letter or number, and can only contain letters, numbers, spaces, hyphens, and underscores")
	}

	return nil
}

// ValidateAndSetDefaults normalizes the configuration and sets defaults
// Returns an error if any explicit values are out of bounds (0/missing values get defaults)
func (config *Config) ValidateAndSetDefaults() error {
	// Validate network_id (required, no default)
	if err := validateNetworkID(config.NetworkID); err != nil {
		return err
	}
	config.NetworkID = strings.TrimSpace(config.NetworkID)

	// Validate and set MaxSizeMB with bounds: min 10MB, max 500MB, default 50MB
	if config.Logging.MaxSizeMB == 0 {
		config.Logging.MaxSizeMB = 50 // 50MB default
	} else if config.Logging.MaxSizeMB < 10 {
		return fmt.Errorf("logging.max_size_mb must be at least 10MB, got %d", config.Logging.MaxSizeMB)
	} else if config.Logging.MaxSizeMB > 500 {
		return fmt.Errorf("logging.max_size_mb must be at most 500MB, got %d", config.Logging.MaxSizeMB)
	}
	// Validate and set LogRetentionDays with bounds: min 1, max 30, default 7
	if config.Logging.LogRetentionDays == 0 {
		config.Logging.LogRetentionDays = 7 // 7 days default
	} else if config.Logging.LogRetentionDays < 1 {
		return fmt.Errorf("logging.log_retention_days must be at least 1, got %d", config.Logging.LogRetentionDays)
	} else if config.Logging.LogRetentionDays > 30 {
		return fmt.Errorf("logging.log_retention_days must be at most 30, got %d", config.Logging.LogRetentionDays)
	}
	// Validate and set MaxBackups with bounds: min 1, max 10, default 5
	if config.Logging.MaxBackups == 0 {
		config.Logging.MaxBackups = 5 // 5 backups default
	} else if config.Logging.MaxBackups < 1 {
		return fmt.Errorf("logging.max_backups must be at least 1, got %d", config.Logging.MaxBackups)
	} else if config.Logging.MaxBackups > 10 {
		return fmt.Errorf("logging.max_backups must be at most 10, got %d", config.Logging.MaxBackups)
	}
	if config.EnigmaAPI.Server == "" {
		config.EnigmaAPI.Server = "api.enigmaai.net:443"
	}
	if config.EnigmaAPI.MaxPayloadSizeMB == 0 {
		config.EnigmaAPI.MaxPayloadSizeMB = 25 // 25MB default
	}
	if config.Capture.Interface == "" {
		config.Capture.Interface = "any"
	}
	if config.Capture.MaxProcessingWorkers == 0 {
		config.Capture.MaxProcessingWorkers = 10
	} else if config.Capture.MaxProcessingWorkers < 1 || config.Capture.MaxProcessingWorkers > 20 {
		return fmt.Errorf("capture.max_processing_workers must be between 1 and 20, got %d", config.Capture.MaxProcessingWorkers)
	}
	// Validate Capture RetentionHours: nil means "not configured" (fall back to log_retention_days), 0 = immediate cleanup, max 720
	if config.Capture.RetentionHours != nil {
		if *config.Capture.RetentionHours < 0 {
			return fmt.Errorf("capture.retention_hours must be at least 0, got %d", *config.Capture.RetentionHours)
		} else if *config.Capture.RetentionHours > 720 {
			return fmt.Errorf("capture.retention_hours must be at most 720, got %d", *config.Capture.RetentionHours)
		}
	}
	// Zeek path can be empty by default
	if config.Zeek.SamplingPercentage == 0 {
		config.Zeek.SamplingPercentage = 100 // Default to 100% (process all traffic)
	}
	// Validate excluded_subnets: empty = feature off. Every comma-separated
	// entry must be a valid CIDR; reject malformed lists with a clear error.
	for _, entry := range splitCSV(config.Zeek.ExcludedSubnets) {
		if _, _, err := net.ParseCIDR(entry); err != nil {
			return fmt.Errorf("zeek.excluded_subnets: invalid CIDR %q (expected e.g. 10.0.0.0/8): %w", entry, err)
		}
	}
	// Defaults for buffering
	if config.Buffering.Dir == "" {
		config.Buffering.Dir = "logs/buffer"
	}
	if config.Buffering.MaxAgeHours == 0 {
		config.Buffering.MaxAgeHours = 2 // Default to 2 hours retention
	}
	if config.Buffering.MaxSizeMB == 0 {
		config.Buffering.MaxSizeMB = 500
	} else if config.Buffering.MaxSizeMB < 10 || config.Buffering.MaxSizeMB > 1048576 {
		return fmt.Errorf("buffering.max_size_mb must be between 10 and 1048576, got %d", config.Buffering.MaxSizeMB)
	}
	if config.Buffering.MinFreeMB == 0 {
		config.Buffering.MinFreeMB = 1024
	} else if config.Buffering.MinFreeMB < 1 || config.Buffering.MinFreeMB > 1048576 {
		return fmt.Errorf("buffering.min_free_mb must be between 1 and 1048576, got %d", config.Buffering.MinFreeMB)
	}
	// Defaults and validation for PcapIngest
	if config.PcapIngest.Enabled && config.PcapIngest.WatchDir == "" {
		return fmt.Errorf("pcap_ingest.watch_dir is required when pcap_ingest is enabled")
	}
	if config.PcapIngest.PollIntervalSeconds == 0 {
		config.PcapIngest.PollIntervalSeconds = 10
	} else if config.PcapIngest.PollIntervalSeconds < 1 {
		config.PcapIngest.PollIntervalSeconds = 1
	} else if config.PcapIngest.PollIntervalSeconds > 300 {
		config.PcapIngest.PollIntervalSeconds = 300
	}
	if config.PcapIngest.FileStableSeconds == 0 {
		config.PcapIngest.FileStableSeconds = 5
	} else if config.PcapIngest.FileStableSeconds < 1 {
		config.PcapIngest.FileStableSeconds = 1
	} else if config.PcapIngest.FileStableSeconds > 60 {
		config.PcapIngest.FileStableSeconds = 60
	}
	if err := config.validateAzureFlowLogs(); err != nil {
		return err
	}
	if !config.CaptureEnabled() && !config.PcapIngest.Enabled && !config.AzureFlowLogs.Enabled {
		return fmt.Errorf("capture.enabled is false, so pcap_ingest or azure_flow_logs must be enabled")
	}
	return nil
}

// validateInterfaceName validates that an interface name contains only safe characters
// to prevent command injection attacks when the interface name is passed to system commands
func validateInterfaceName(name string) error {
	// Allow only alphanumeric, dash, underscore, and dot characters
	// This pattern matches common interface naming conventions (eth0, wlan0, en0, etc.)
	validPattern := regexp.MustCompile(`^[a-zA-Z0-9\-_.]+$`)

	if len(name) == 0 {
		return fmt.Errorf("interface name cannot be empty")
	}

	if len(name) > 255 {
		return fmt.Errorf("interface name too long: %d characters (max 255)", len(name))
	}

	if !validPattern.MatchString(name) {
		return fmt.Errorf("interface name contains invalid characters: must contain only letters, numbers, hyphens, underscores, and dots")
	}

	// Additional check for potentially dangerous sequences
	forbidden := []string{"..", "/", "\\", "|", "&", ";", "$", "`", "(", ")", "{", "}", "[", "]", "<", ">", "\"", "'", " ", "\t", "\n", "\r"}
	for _, f := range forbidden {
		if strings.Contains(name, f) {
			return fmt.Errorf("interface name contains forbidden sequence: %s", f)
		}
	}

	return nil
}

// GetFirstInterface returns the first valid interface from comma-separated list, or "any" if empty
func (c *Config) GetFirstInterface() (string, error) {
	if c.Capture.Interface == "" {
		return "any", nil
	}

	// Split by comma and find first non-empty interface
	interfaces := strings.Split(c.Capture.Interface, ",")
	for _, iface := range interfaces {
		trimmed := strings.TrimSpace(iface)
		if trimmed == "" {
			continue
		}

		// Special cases that don't need validation
		if trimmed == "any" || trimmed == "all" {
			return trimmed, nil
		}

		// Validate the interface name for security
		if err := validateInterfaceName(trimmed); err != nil {
			return "", fmt.Errorf("invalid interface '%s': %w", trimmed, err)
		}

		return trimmed, nil
	}

	// If all interfaces are empty, default to "any"
	return "any", nil
}

// GetAllInterfaces returns all valid interfaces from comma-separated list, or ["any"] if empty
func (c *Config) GetAllInterfaces() ([]string, error) {
	if c.Capture.Interface == "" {
		return []string{"any"}, nil
	}

	// Split by comma and collect all valid interfaces
	interfaces := strings.Split(c.Capture.Interface, ",")
	var validInterfaces []string

	for _, iface := range interfaces {
		trimmed := strings.TrimSpace(iface)
		if trimmed == "" {
			continue
		}

		// Special cases that don't need validation
		if trimmed == "any" || trimmed == "all" {
			validInterfaces = append(validInterfaces, trimmed)
			continue
		}

		// Validate the interface name for security
		if err := validateInterfaceName(trimmed); err != nil {
			return nil, fmt.Errorf("invalid interface '%s': %w", trimmed, err)
		}

		validInterfaces = append(validInterfaces, trimmed)
	}

	// If no valid interfaces found, default to "any"
	if len(validInterfaces) == 0 {
		return []string{"any"}, nil
	}

	return validInterfaces, nil
}

// LoadConfig loads configuration from a JSON file
func LoadConfig(configPath string) (*Config, error) {
	// Set default config path if not provided
	if configPath == "" {
		configPath = "config.json"
	}

	// Read config file
	data, err := os.ReadFile(filepath.Clean(configPath))
	if err != nil {
		return nil, fmt.Errorf("failed to read config file: %w", err)
	}

	// Parse config
	var config Config
	if err := json.Unmarshal(data, &config); err != nil {
		return nil, fmt.Errorf("failed to parse config file: %v", err)
	}

	// Apply environment variable overrides (SENSOR_* prefix)
	if err := ApplyEnvOverrides(&config); err != nil {
		return nil, fmt.Errorf("environment override error: %w", err)
	}

	// Normalize and apply defaults in one place
	if err := config.ValidateAndSetDefaults(); err != nil {
		return nil, fmt.Errorf("invalid configuration: %w", err)
	}

	return &config, nil
}

// RedactedValue replaces secrets wherever a config is printed.
const RedactedValue = "[REDACTED]"

// Redacted returns a copy of the config that is safe to log: secrets are
// replaced with a placeholder.
func (c *Config) Redacted() Config {
	r := *c
	if r.EnigmaAPI.APIKey != "" {
		r.EnigmaAPI.APIKey = RedactedValue
	}
	return r
}

// WindowsServiceLogDir is where NSSM writes the Windows service's console output
// (set in installer/windows/enigma-sensor-installer.iss).
const WindowsServiceLogDir = `C:\ProgramData\EnigmaSensor\logs`

// Paths returns the config files the sensor reads, in lookup order: the system
// path an installer writes, then config.json in the working directory.
func Paths(goos string) []string {
	if goos == "windows" {
		return []string{`C:\ProgramData\EnigmaSensor\config.json`, "config.json"}
	}
	return []string{"/etc/enigma-sensor/config.json", "config.json"}
}

// FindPath returns the first of paths that exists. A path that cannot be
// checked for a reason other than not existing is returned too, so loading it
// reports the real error instead of silently falling through to the next path.
// It returns an error wrapping os.ErrNotExist when none exists.
func FindPath(paths []string) (string, error) {
	for _, path := range paths {
		if _, err := os.Stat(path); err == nil || !errors.Is(err, os.ErrNotExist) {
			return path, nil
		}
	}
	return "", fmt.Errorf("no config file found (tried %s): %w", strings.Join(paths, ", "), os.ErrNotExist)
}
