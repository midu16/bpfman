# go-ebpf-pmd-jitter

Kernel stack packet latency (XDP→TC) with min/max/avg, jitter, and histogram. Optionally exports metrics to Prometheus when configured via a config file (e.g. from a Kubernetes ConfigMap).

**Note:** This is the only bpfman example that uses a YAML config file, ConfigMap mount, or Prometheus metrics export; other examples use only CLI flags and log to console.

## Running locally

1. Generate the eBPF bytecode (from repo root or this directory):
   ```bash
   go generate ./examples/go-ebpf-pmd-jitter/...
   ```
2. Run from **this directory** so the default bytecode file `bpf_x86_bpfel.o` is found:
   ```bash
   cd examples/go-ebpf-pmd-jitter
   go build -o go-ebpf-pmd-jitter .
   sudo ./go-ebpf-pmd-jitter -iface <interface>
   ```
   Or from elsewhere, pass the bytecode path explicitly:
   ```bash
   sudo ./go-ebpf-pmd-jitter -iface <interface> -file /path/to/examples/go-ebpf-pmd-jitter/bpf_x86_bpfel.o
   ```

## Configuration

Configuration is optional. If no config file is provided:

- Prometheus export is **disabled**
- Console logging of latency stats is **enabled** every 3 seconds

### Config file

Use `-config <path>` or the `CONFIG_PATH` environment variable to point to a YAML file. Example:

```yaml
prometheus:
  enabled: true
  listen_address: ":9090"
  metrics_path: "/metrics"
  # Optional: push metrics via OTLP to the same pipeline as bpf-metrics-exporter
  otlp_grpc_endpoint: "localhost:4317"

logging:
  interval_seconds: 3
  enable_console: true
```

- **prometheus.enabled**: when `true`, an HTTP server serves Prometheus metrics at **prometheus.listen_address** and **prometheus.metrics_path** (default `:9090` and `/metrics`).
- **prometheus.otlp_grpc_endpoint**: when set (e.g. `localhost:4317`), metrics are pushed via OTLP to this endpoint so they flow through the **same pipeline as bpf-metrics-exporter** (OTLP → OTEL Collector → Prometheus/Mimir). See [Export through bpf-metrics-exporter](#export-through-bpf-metrics-exporter).
- **logging.interval_seconds**: period in seconds for reading eBPF stats and updating metrics (default `3`).
- **logging.enable_console**: when `true`, log latency stats to stdout (default `true` when unset).

### Kubernetes ConfigMap

The directory `config/` contains:

- **config/config.yaml** — example local config file.
- **config/configmap.yaml** — Kubernetes ConfigMap that you can apply and mount into the pod.

1. Create the ConfigMap (and namespace if needed):

   ```bash
   kubectl create namespace go-ebpf-pmd-jitter
   kubectl apply -f config/configmap.yaml
   ```

2. In your Deployment/DaemonSet, mount the ConfigMap and point the app at it:

   ```yaml
   volumeMounts:
     - name: go-ebpf-pmd-jitter-config
       mountPath: /etc/go-ebpf-pmd-jitter
       readOnly: true
   volumes:
     - name: go-ebpf-pmd-jitter-config
       configMap:
         name: go-ebpf-pmd-jitter-config
   env:
     - name: CONFIG_PATH
       value: /etc/go-ebpf-pmd-jitter/config.yaml
   ```

   Or pass the flag: `args: ["-config", "/etc/go-ebpf-pmd-jitter/config.yaml", "-crd", "-iface", "eth0"]` (and other bpfman args as needed).

3. Expose the metrics port (e.g. 9090) and add a Service so Prometheus can scrape the target.

## Prometheus metrics

When `prometheus.enabled` is true, the following metrics are exposed (prefix `ebpf_pmd_jitter_`):

| Metric | Type | Description |
|--------|------|-------------|
| `ebpf_pmd_jitter_latency_sample_count` | Gauge | Number of XDP→TC latency samples aggregated. |
| `ebpf_pmd_jitter_latency_min_ns` | Gauge | Minimum observed latency (nanoseconds). |
| `ebpf_pmd_jitter_latency_max_ns` | Gauge | Maximum observed latency (nanoseconds). |
| `ebpf_pmd_jitter_latency_avg_ns` | Gauge | Average latency (nanoseconds). |
| `ebpf_pmd_jitter_latency_jitter_ns` | Gauge | Jitter / standard deviation (nanoseconds). |
| `ebpf_pmd_jitter_latency_histogram_bucket_count` | Gauge | Count per bucket (label `le`: 0-1µs, 1-10µs, …). |

## Running locally

```bash
# Without config (console only)
sudo ./go-ebpf-pmd-jitter -direction ingress -iface eth0

# With config (Prometheus on :9090)
sudo ./go-ebpf-pmd-jitter -config ./config/config.yaml -direction ingress -iface eth0
```

Metrics will be at `http://localhost:9090/metrics` when enabled.

## Export through bpf-metrics-exporter

The **bpf-metrics-exporter** (Rust binary in this repo) exports kernel BPF subsystem metrics to OpenTelemetry (OTLP gRPC, default `http://localhost:4317`). The same observability stack (OTEL Collector → Prometheus Remote Write / Mimir) can receive metrics from go-ebpf-pmd-jitter so both appear in one place.

**Option 1 — OTLP push (recommended):** Set `prometheus.otlp_grpc_endpoint` in your config to the same endpoint used by bpf-metrics-exporter (e.g. `localhost:4317`). go-ebpf-pmd-jitter will push its metrics via OTLP; the OTEL Collector that receives bpf-metrics-exporter will also receive these, and both will be exported to the same Prometheus/Mimir backend.

```yaml
prometheus:
  enabled: true
  listen_address: ":9090"
  metrics_path: "/metrics"
  otlp_grpc_endpoint: "http://localhost:4317"
```

Run the stack (see [Observability](../docs/developer-guide/observability.md)): start the OTEL Collector and Mimir, then run `bpf-metrics-exporter` and go-ebpf-pmd-jitter with the config above. Both exporters send to the same OTLP receiver.

**Option 2 — HTTP scrape:** If you only enable `prometheus.enabled` (HTTP), you can add a Prometheus scrape job for go-ebpf-pmd-jitter’s `:9090/metrics`, or configure the OTEL Collector with a Prometheus receiver to scrape that target and re-export to the same backend.
