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
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

const metricsNamespace = "ebpf_pmd_jitter"

var (
	latencyCount = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: metricsNamespace,
		Name:      "latency_sample_count",
		Help:      "Number of XDP→TC latency samples aggregated.",
	})
	latencyMinNs = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: metricsNamespace,
		Name:      "latency_min_ns",
		Help:      "Minimum observed latency in nanoseconds (XDP→TC).",
	})
	latencyMaxNs = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: metricsNamespace,
		Name:      "latency_max_ns",
		Help:      "Maximum observed latency in nanoseconds (XDP→TC).",
	})
	latencyAvgNs = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: metricsNamespace,
		Name:      "latency_avg_ns",
		Help:      "Average latency in nanoseconds (XDP→TC).",
	})
	latencyJitterNs = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: metricsNamespace,
		Name:      "latency_jitter_ns",
		Help:      "Latency jitter (standard deviation) in nanoseconds.",
	})
	latencyHistogramBuckets = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Namespace: metricsNamespace,
			Name:      "latency_histogram_bucket_count",
			Help:      "Count of latency samples in each histogram bucket (le=label).",
		},
		[]string{"le"},
	)
)

func init() {
	prometheus.MustRegister(latencyCount, latencyMinNs, latencyMaxNs, latencyAvgNs, latencyJitterNs, latencyHistogramBuckets)
}

// UpdatePrometheusMetrics sets all Prometheus gauges from the aggregated stats.
func UpdatePrometheusMetrics(count, minNs, maxNs uint64, avgNs, jitterNs float64, hist [8]uint64) {
	latencyCount.Set(float64(count))
	latencyMinNs.Set(float64(minNs))
	latencyMaxNs.Set(float64(maxNs))
	latencyAvgNs.Set(avgNs)
	latencyJitterNs.Set(jitterNs)
	for i, h := range hist {
		latencyHistogramBuckets.WithLabelValues(histLabels[i]).Set(float64(h))
	}
}

// StartPrometheusServer starts the HTTP server for /metrics on the given address.
// The metricsPath is used to register the handler (e.g. "/metrics").
// Blocks until the server fails; typically run in a goroutine.
func StartPrometheusServer(listenAddress, metricsPath string) error {
	mux := http.NewServeMux()
	mux.Handle(metricsPath, promhttp.Handler())
	return http.ListenAndServe(listenAddress, mux)
}
