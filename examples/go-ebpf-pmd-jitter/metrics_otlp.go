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
	"context"
	"log"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc"
	"go.opentelemetry.io/otel/metric"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	semconv "go.opentelemetry.io/otel/semconv/v1.24.0"
)

const otlpServiceName = "go-ebpf-pmd-jitter"

// otlpMeters holds last values for OTLP observable callbacks (same pipeline as bpf-metrics-exporter).
type otlpMeters struct {
	lastCount    int64
	lastMinNs    int64
	lastMaxNs    int64
	lastAvgNs    float64
	lastJitterNs float64
	lastHist     [8]int64
}

var globalOTLPMeters *otlpMeters
var globalOTLPProvider *sdkmetric.MeterProvider

// InitOTLP sets up the OTLP meter provider and instruments for the given gRPC endpoint.
// Metrics are pushed to the same pipeline as bpf-metrics-exporter (default http://localhost:4317).
// Call ShutdownOTLP on exit to flush.
func InitOTLP(ctx context.Context, endpoint string) error {
	if endpoint == "" {
		return nil
	}
	if len(endpoint) > 7 && endpoint[:7] == "http://" {
		endpoint = endpoint[7:]
	} else if len(endpoint) > 8 && endpoint[:8] == "https://" {
		endpoint = endpoint[8:]
	}

	exporter, err := otlpmetricgrpc.New(ctx,
		otlpmetricgrpc.WithEndpoint(endpoint),
		otlpmetricgrpc.WithInsecure(),
	)
	if err != nil {
		return err
	}

	res, err := resource.New(ctx,
		resource.WithAttributes(semconv.ServiceName(otlpServiceName)),
	)
	if err != nil {
		return err
	}

	provider := sdkmetric.NewMeterProvider(
		sdkmetric.WithResource(res),
		sdkmetric.WithReader(sdkmetric.NewPeriodicReader(exporter, sdkmetric.WithInterval(5*time.Second))),
	)
	globalOTLPProvider = provider
	globalOTLPMeters = &otlpMeters{}

	meter := provider.Meter("ebpf-pmd-jitter")

	latencyCount, _ := meter.Int64ObservableGauge("ebpf_pmd_jitter.latency_sample_count",
		metric.WithDescription("Number of XDP→TC latency samples aggregated"),
	)
	latencyMinNs, _ := meter.Int64ObservableGauge("ebpf_pmd_jitter.latency_min_ns",
		metric.WithDescription("Minimum observed latency in nanoseconds (XDP→TC)"),
	)
	latencyMaxNs, _ := meter.Int64ObservableGauge("ebpf_pmd_jitter.latency_max_ns",
		metric.WithDescription("Maximum observed latency in nanoseconds (XDP→TC)"),
	)
	latencyAvgNs, _ := meter.Float64ObservableGauge("ebpf_pmd_jitter.latency_avg_ns",
		metric.WithDescription("Average latency in nanoseconds (XDP→TC)"),
	)
	latencyJitterNs, _ := meter.Float64ObservableGauge("ebpf_pmd_jitter.latency_jitter_ns",
		metric.WithDescription("Latency jitter (standard deviation) in nanoseconds"),
	)
	histBucketCount, _ := meter.Int64ObservableGauge("ebpf_pmd_jitter.latency_histogram_bucket_count",
		metric.WithDescription("Count of latency samples in histogram bucket (attribute le)"),
	)

	_, err = meter.RegisterCallback(
		func(ctx context.Context, o metric.Observer) error {
			if globalOTLPMeters == nil {
				return nil
			}
			m := globalOTLPMeters
			o.ObserveInt64(latencyCount, m.lastCount)
			o.ObserveInt64(latencyMinNs, m.lastMinNs)
			o.ObserveInt64(latencyMaxNs, m.lastMaxNs)
			o.ObserveFloat64(latencyAvgNs, m.lastAvgNs)
			o.ObserveFloat64(latencyJitterNs, m.lastJitterNs)
			for i, le := range histLabels {
				o.ObserveInt64(histBucketCount, m.lastHist[i], metric.WithAttributes(attribute.String("le", le)))
			}
			return nil
		},
		latencyCount, latencyMinNs, latencyMaxNs, latencyAvgNs, latencyJitterNs, histBucketCount,
	)
	if err != nil {
		return err
	}

	log.Printf("OTLP metrics pushing to %s (same pipeline as bpf-metrics-exporter)", endpoint)
	return nil
}

// UpdateOTLPMetrics updates the last values that the OTLP observable callbacks will report.
// Call from the same place as UpdatePrometheusMetrics (each tick).
func UpdateOTLPMetrics(count, minNs, maxNs uint64, avgNs, jitterNs float64, hist [8]uint64) {
	if globalOTLPMeters == nil {
		return
	}
	globalOTLPMeters.lastCount = int64(count)
	globalOTLPMeters.lastMinNs = int64(minNs)
	globalOTLPMeters.lastMaxNs = int64(maxNs)
	globalOTLPMeters.lastAvgNs = avgNs
	globalOTLPMeters.lastJitterNs = jitterNs
	for i := 0; i < 8; i++ {
		globalOTLPMeters.lastHist[i] = int64(hist[i])
	}
}

// ShutdownOTLP flushes and shuts down the OTLP meter provider. Call on exit.
func ShutdownOTLP(ctx context.Context) {
	if globalOTLPProvider != nil {
		_ = globalOTLPProvider.Shutdown(ctx)
		globalOTLPProvider = nil
	}
	globalOTLPMeters = nil
}
