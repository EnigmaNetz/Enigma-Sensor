package heartbeat

import (
	"encoding/json"
	"fmt"

	"EnigmaNetz/Enigma-Go-Sensor/config"
)

// sentConfigKeys is the allowlist of config settings a heartbeat carries, from Epic B1CF-2337
// ("Config in the heartbeat"):
//
//	network_id, logging.max_size_mb, logging.log_retention_days, logging.max_backups,
//	capture.window_seconds, capture.loop, capture.interface, capture.retention_hours,
//	enigma_api.upload, buffering.max_age_hours, zeek.sampling_percentage,
//	pcap_ingest.enabled, pcap_ingest.poll_interval_seconds, pcap_ingest.file_stable_seconds,
//	azure_flow_logs.enabled, azure_flow_logs.poll_interval_seconds,
//	diagnostics.allow_remote_request
//
// sentConfig below copies exactly these, one by one. A new config field is never sent until it
// is added to both; TestConfigJSON_EveryFieldClassified fails until it is listed here or in
// neverSentConfigKeys.
var sentConfigKeys = []string{
	"network_id",
	"logging.max_size_mb",
	"logging.log_retention_days",
	"logging.max_backups",
	"capture.window_seconds",
	"capture.loop",
	"capture.interface",
	"capture.retention_hours",
	"enigma_api.upload",
	"buffering.max_age_hours",
	"zeek.sampling_percentage",
	"pcap_ingest.enabled",
	"pcap_ingest.poll_interval_seconds",
	"pcap_ingest.file_stable_seconds",
	"azure_flow_logs.enabled",
	"azure_flow_logs.poll_interval_seconds",
	"diagnostics.allow_remote_request",
}

// neverSentConfigKeys are the settings a heartbeat never carries: secrets, the server address,
// paths, subnet and CIDR lists, Azure account names and identity, and everything else the Epic's
// allowlist does not name.
var neverSentConfigKeys = []string{
	"logging.file",
	"capture.enabled",
	"capture.output_dir",
	"capture.max_processing_workers",
	"enigma_api.server",
	"enigma_api.api_key",
	"enigma_api.ca_cert_file",
	"enigma_api.max_payload_size_mb",
	"buffering.dir",
	"buffering.max_size_mb",
	"buffering.min_free_mb",
	"zeek.path",
	"zeek.excluded_subnets",
	"pcap_ingest.watch_dir",
	"azure_flow_logs.storage_account",
	"azure_flow_logs.container",
	"azure_flow_logs.blob_endpoint",
	"azure_flow_logs.managed_identity_client_id",
	"azure_flow_logs.vnet_cidrs",
	"azure_flow_logs.lb_rules",
	"azure_flow_logs.max_flow_age_minutes",
	"azure_flow_logs.state_file",
}

// sentConfig is the heartbeat's config JSON: the allowlisted settings only, built field by
// field, never by copying Config and removing fields.
type sentConfig struct {
	NetworkID string `json:"network_id"`
	Logging   struct {
		MaxSizeMB        int64 `json:"max_size_mb"`
		LogRetentionDays int   `json:"log_retention_days"`
		MaxBackups       int   `json:"max_backups"`
	} `json:"logging"`
	Capture struct {
		WindowSeconds  int    `json:"window_seconds"`
		Loop           bool   `json:"loop"`
		Interface      string `json:"interface"`
		RetentionHours *int   `json:"retention_hours"` // null: falls back to log_retention_days
	} `json:"capture"`
	EnigmaAPI struct {
		Upload bool `json:"upload"`
	} `json:"enigma_api"`
	Buffering struct {
		MaxAgeHours int `json:"max_age_hours"`
	} `json:"buffering"`
	Zeek struct {
		SamplingPercentage float64 `json:"sampling_percentage"`
	} `json:"zeek"`
	PcapIngest struct {
		Enabled             bool `json:"enabled"`
		PollIntervalSeconds int  `json:"poll_interval_seconds"`
		FileStableSeconds   int  `json:"file_stable_seconds"`
	} `json:"pcap_ingest"`
	AzureFlowLogs struct {
		Enabled             bool `json:"enabled"`
		PollIntervalSeconds int  `json:"poll_interval_seconds"`
	} `json:"azure_flow_logs"`
	Diagnostics struct {
		AllowRemoteRequest bool `json:"allow_remote_request"`
	} `json:"diagnostics"`
}

// ConfigJSON returns the allowlisted effective config as a JSON string.
func ConfigJSON(cfg *config.Config) (string, error) {
	var s sentConfig
	s.NetworkID = cfg.NetworkID
	s.Logging.MaxSizeMB = cfg.Logging.MaxSizeMB
	s.Logging.LogRetentionDays = cfg.Logging.LogRetentionDays
	s.Logging.MaxBackups = cfg.Logging.MaxBackups
	s.Capture.WindowSeconds = cfg.Capture.WindowSeconds
	s.Capture.Loop = cfg.Capture.Loop
	s.Capture.Interface = cfg.Capture.Interface
	if cfg.Capture.RetentionHours != nil {
		h := *cfg.Capture.RetentionHours
		s.Capture.RetentionHours = &h
	}
	s.EnigmaAPI.Upload = cfg.EnigmaAPI.Upload
	s.Buffering.MaxAgeHours = cfg.Buffering.MaxAgeHours
	s.Zeek.SamplingPercentage = cfg.Zeek.SamplingPercentage
	s.PcapIngest.Enabled = cfg.PcapIngest.Enabled
	s.PcapIngest.PollIntervalSeconds = cfg.PcapIngest.PollIntervalSeconds
	s.PcapIngest.FileStableSeconds = cfg.PcapIngest.FileStableSeconds
	s.AzureFlowLogs.Enabled = cfg.AzureFlowLogs.Enabled
	s.AzureFlowLogs.PollIntervalSeconds = cfg.AzureFlowLogs.PollIntervalSeconds
	s.Diagnostics.AllowRemoteRequest = cfg.Diagnostics.AllowRemoteRequest

	b, err := json.Marshal(s)
	if err != nil {
		return "", fmt.Errorf("failed to encode heartbeat config: %w", err)
	}
	return string(b), nil
}
