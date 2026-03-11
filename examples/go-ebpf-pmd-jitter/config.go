//go:build linux
// +build linux

/*
Copyright Authors of bpfman.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package main

// This example is the only one in bpfman/examples that uses a YAML config file
// and Prometheus export; do not copy this pattern into other examples without
// explicit need.

import (
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

// Config is the top-level configuration for go-ebpf-pmd-jitter.
// It is intended to be loaded from a file (e.g. mounted from a Kubernetes ConfigMap).
type Config struct {
	Prometheus *PrometheusConfig `yaml:"prometheus,omitempty"`
	Logging    *LoggingConfig    `yaml:"logging,omitempty"`
}

// PrometheusConfig controls export of metrics to Prometheus (HTTP and/or OTLP).
type PrometheusConfig struct {
	// Enabled turns on the HTTP server and /metrics endpoint when true.
	Enabled bool `yaml:"enabled"`
	// ListenAddress is the address:port to bind (e.g. ":9090").
	ListenAddress string `yaml:"listen_address"`
	// MetricsPath is the HTTP path for the metrics handler (default "/metrics").
	MetricsPath string `yaml:"metrics_path,omitempty"`
	// OTLPGrpcEndpoint is the OTLP gRPC endpoint for metrics (e.g. "localhost:4317").
	// When set, metrics are pushed to this endpoint so they flow through the same
	// pipeline as bpf-metrics-exporter (OTLP → Collector → Prometheus/Mimir).
	OTLPGrpcEndpoint string `yaml:"otlp_grpc_endpoint,omitempty"`
}

// LoggingConfig controls console and interval behavior.
type LoggingConfig struct {
	// IntervalSeconds is the period for reading eBPF stats and updating metrics/logs (default 3).
	IntervalSeconds int `yaml:"interval_seconds,omitempty"`
	// EnableConsole enables log.Printf of latency stats to stdout. When nil/unset, defaults to true.
	EnableConsole *bool `yaml:"enable_console,omitempty"`
}

// DefaultConfig returns a config with defaults. Prometheus is disabled by default.
func DefaultConfig() *Config {
	return &Config{
		Prometheus: &PrometheusConfig{
			Enabled:       false,
			ListenAddress: ":9090",
			MetricsPath:   "/metrics",
		},
		Logging: &LoggingConfig{
			IntervalSeconds: 3,
			EnableConsole:   ptrBool(true),
		},
	}
}

// LoadConfig reads configuration from path. If path is empty or the file cannot
// be read, returns DefaultConfig() and no error. This allows running without
// a config file (e.g. no ConfigMap mounted).
func LoadConfig(path string) (*Config, error) {
	defaultCfg := DefaultConfig()
	if path == "" {
		return defaultCfg, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return defaultCfg, nil
		}
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	var c Config
	if err := yaml.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	// Merge with defaults so missing fields are filled
	if c.Prometheus == nil {
		c.Prometheus = defaultCfg.Prometheus
	} else {
		if c.Prometheus.MetricsPath == "" {
			c.Prometheus.MetricsPath = defaultCfg.Prometheus.MetricsPath
		}
		if c.Prometheus.ListenAddress == "" {
			c.Prometheus.ListenAddress = defaultCfg.Prometheus.ListenAddress
		}
		// OTLPGrpcEndpoint has no default; user must set to enable
	}
	if c.Logging == nil {
		c.Logging = defaultCfg.Logging
	} else {
		if c.Logging.IntervalSeconds <= 0 {
			c.Logging.IntervalSeconds = defaultCfg.Logging.IntervalSeconds
		}
		if c.Logging.EnableConsole == nil {
			c.Logging.EnableConsole = ptrBool(true)
		}
	}
	return &c, nil
}

func ptrBool(b bool) *bool { return &b }
