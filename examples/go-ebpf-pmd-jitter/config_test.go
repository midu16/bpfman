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

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadConfig_EmptyPath(t *testing.T) {
	cfg, err := LoadConfig("")
	if err != nil {
		t.Fatalf("LoadConfig(\"\"): %v", err)
	}
	if cfg == nil {
		t.Fatal("LoadConfig(\"\") returned nil config")
	}
	if cfg.Prometheus == nil || cfg.Prometheus.Enabled {
		t.Error("default config should have Prometheus disabled")
	}
	if cfg.Logging == nil || cfg.Logging.IntervalSeconds != 3 {
		t.Error("default config should have Logging.IntervalSeconds 3")
	}
}

func TestLoadConfig_MissingFile(t *testing.T) {
	cfg, err := LoadConfig("/nonexistent/path/config.yaml")
	if err != nil {
		t.Fatalf("LoadConfig(missing): %v", err)
	}
	if cfg == nil {
		t.Fatal("LoadConfig(missing) should return default config")
	}
}

func TestLoadConfig_ValidYAML(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	const yaml = `
prometheus:
  enabled: true
  listen_address: ":9091"
  metrics_path: "/metrics"
  otlp_grpc_endpoint: "localhost:4317"
logging:
  interval_seconds: 5
  enable_console: false
`
	if err := os.WriteFile(path, []byte(yaml), 0644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.Prometheus == nil || !cfg.Prometheus.Enabled {
		t.Error("expected Prometheus enabled")
	}
	if cfg.Prometheus.ListenAddress != ":9091" {
		t.Errorf("expected listen_address :9091, got %q", cfg.Prometheus.ListenAddress)
	}
	if cfg.Prometheus.OTLPGrpcEndpoint != "localhost:4317" {
		t.Errorf("expected otlp_grpc_endpoint localhost:4317, got %q", cfg.Prometheus.OTLPGrpcEndpoint)
	}
	if cfg.Logging == nil || cfg.Logging.IntervalSeconds != 5 {
		t.Errorf("expected interval_seconds 5, got %v", cfg.Logging.IntervalSeconds)
	}
	if cfg.Logging.EnableConsole == nil || *cfg.Logging.EnableConsole {
		t.Error("expected enable_console false")
	}
}

func TestLoadConfig_InvalidYAML(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(path, []byte("not: valid: yaml: ["), 0644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	_, err := LoadConfig(path)
	if err == nil {
		t.Fatal("LoadConfig(invalid yaml) should error")
	}
}

func TestDefaultConfig_EnableConsole(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Logging == nil || cfg.Logging.EnableConsole == nil || !*cfg.Logging.EnableConsole {
		t.Error("DefaultConfig should have Logging.EnableConsole true")
	}
}
