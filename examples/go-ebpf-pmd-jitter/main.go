//go:build linux
// +build linux

package main

import (
	"context"
	"fmt"
	"log"
	"math"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	bpfmanHelpers "github.com/bpfman/bpfman-operator/pkg/helpers"
	gobpfman "github.com/bpfman/bpfman/clients/gobpfman/v1"
	configMgmt "github.com/bpfman/bpfman/examples/pkg/config-mgmt"
	"github.com/cilium/ebpf"
)

// LatencyStats mirrors the eBPF struct latency_stats (per-CPU).
type LatencyStats struct {
	Count   uint64
	SumNs   uint64
	SumSqNs uint64
	MinNs   uint64
	MaxNs   uint64
	Hist    [8]uint64
}

const (
	DefaultByteCodeFile  = "bpf_x86_bpfel.o"
	BpfProgramMapIndex  = "latency_stats_map"
	MapsMountPoint      = "/run/ebpf-pmd-jitter/maps"
	XDPProgramSection   = "xdp_record_ts"
	TCProgramSection  = "tc_latency_stats"
)

// Histogram bucket labels (ns): 0-1µs, 1-10µs, 10-100µs, 100µs-1ms, 1-10ms, 10-100ms, 100ms-1s, >1s
var histLabels = []string{"0-1µs", "1-10µs", "10-100µs", "100µs-1ms", "1-10ms", "10-100ms", "100ms-1s", ">1s"}

// defaultBytecodePath returns a path to the default bytecode file: next to the
// executable if present, otherwise the filename (resolved from CWD by config-mgmt).
func defaultBytecodePath() string {
	exe, err := os.Executable()
	if err != nil {
		return DefaultByteCodeFile
	}
	path := filepath.Join(filepath.Dir(exe), DefaultByteCodeFile)
	if _, err := os.Stat(path); err == nil {
		return path
	}
	return DefaultByteCodeFile
}

// getConfigPath returns the config file path from CONFIG_PATH env or -config flag in os.Args.
// Parsed manually so we do not conflict with config-mgmt's flag set.
func getConfigPath() string {
	if p := os.Getenv("CONFIG_PATH"); p != "" {
		return p
	}
	for i, arg := range os.Args[1:] {
		if arg == "-config" && i+2 <= len(os.Args[1:]) {
			return os.Args[1:][i+1]
		}
	}
	return ""
}

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -no-strip -cflags "-O2 -g -Wall" -target amd64,arm64,ppc64le,s390x bpf ./bpf/latency.c -- -I.:/usr/include/bpf:/usr/include/linux
func main() {
	cfg, err := LoadConfig(getConfigPath())
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	if cfg.Prometheus != nil && cfg.Prometheus.Enabled {
		go func() {
			if err := StartPrometheusServer(cfg.Prometheus.ListenAddress, cfg.Prometheus.MetricsPath); err != nil {
				log.Printf("Prometheus server: %v", err)
			}
		}()
		log.Printf("Prometheus metrics on %s%s", cfg.Prometheus.ListenAddress, cfg.Prometheus.MetricsPath)
	}
	if cfg.Prometheus != nil && cfg.Prometheus.OTLPGrpcEndpoint != "" {
		if err := InitOTLP(context.Background(), cfg.Prometheus.OTLPGrpcEndpoint); err != nil {
			log.Printf("OTLP init: %v (metrics will not be pushed to bpf-metrics-exporter pipeline)", err)
		} else {
			defer ShutdownOTLP(context.Background())
		}
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGINT, syscall.SIGTERM)

	paramData, err := configMgmt.ParseParamData(configMgmt.ProgTypeTc, defaultBytecodePath())
	if err != nil {
		log.Printf("error processing parameters: %v\n", err)
		return
	}

	var direction bpfmanHelpers.TcProgramDirection
	if paramData.Direction == configMgmt.TcDirectionIngress {
		direction = bpfmanHelpers.Ingress
	} else {
		direction = bpfmanHelpers.Egress
	}

	var mapPath string
	var progIds []uint

	if paramData.CrdFlag {
		mapPath = fmt.Sprintf("%s/%s", MapsMountPoint, BpfProgramMapIndex)
	} else {
		ctx := context.Background()
		conn, err := configMgmt.CreateConnection(ctx)
		if err != nil {
			log.Printf("failed to create client connection: %v", err)
			return
		}
		c := gobpfman.NewBpfmanClient(conn)

		if paramData.BytecodeSrc != configMgmt.SrcProgId {
			loadRequest := &gobpfman.LoadRequest{
				Bytecode: paramData.BytecodeSource,
				Info: []*gobpfman.LoadInfo{
					{Name: XDPProgramSection, ProgramType: gobpfman.BpfmanProgramType_XDP},
					{Name: TCProgramSection, ProgramType: gobpfman.BpfmanProgramType_TC},
				},
			}
			if paramData.MapOwnerId != 0 {
				id := uint32(paramData.MapOwnerId)
				loadRequest.MapOwnerId = &id
			}

			loadRes, err := c.Load(ctx, loadRequest)
			if err != nil {
				conn.Close()
				log.Print(err)
				return
			}
			if len(loadRes.Programs) != 2 {
				log.Printf("expected 2 programs, got %d\n", len(loadRes.Programs))
				conn.Close()
				return
			}

			for i, prog := range loadRes.Programs {
				ki := prog.GetKernelInfo()
				if ki == nil {
					log.Printf("kernelInfo not returned for program %d", i)
					conn.Close()
					return
				}
				progIds = append(progIds, uint(ki.GetId()))
			}
			log.Printf("XDP program id %d, TC program id %d\n", progIds[0], progIds[1])

			// Attach XDP (proceed_on: Pass=2, DispatcherReturn=31, matching bpfman defaults)
			_, err = c.Attach(ctx, &gobpfman.AttachRequest{
				Id: uint32(progIds[0]),
				Attach: &gobpfman.AttachInfo{
					Info: &gobpfman.AttachInfo_XdpAttachInfo{
						XdpAttachInfo: &gobpfman.XDPAttachInfo{
							Priority:   int32(paramData.Priority),
							Iface:      paramData.Iface,
							ProceedOn:  []int32{2, 31}, // Pass, DispatcherReturn
						},
					},
				},
			})
			if err != nil {
				log.Printf("attach XDP: %v", err)
				conn.Close()
				return
			}
			// Attach TC (proceed_on: Pipe=3, DispatcherReturn=30, matching bpfman defaults)
			_, err = c.Attach(ctx, &gobpfman.AttachRequest{
				Id: uint32(progIds[1]),
				Attach: &gobpfman.AttachInfo{
					Info: &gobpfman.AttachInfo_TcAttachInfo{
						TcAttachInfo: &gobpfman.TCAttachInfo{
							Priority:   int32(paramData.Priority),
							Iface:      paramData.Iface,
							Direction:  direction.String(),
							ProceedOn:  []int32{3, 30}, // Pipe, DispatcherReturn
						},
					},
				},
			})
			if err != nil {
				log.Printf("attach TC: %v", err)
				conn.Close()
				return
			}

			defer func() {
				for _, id := range progIds {
					_, _ = c.Unload(ctx, &gobpfman.UnloadRequest{Id: uint32(id)})
				}
				conn.Close()
			}()

			mapPath, err = configMgmt.CalcMapPinPath(loadRes.Programs[0].GetInfo(), BpfProgramMapIndex)
			if err != nil {
				log.Print(err)
				return
			}
		} else {
			// Already loaded: use first program id for map path
			progIds = append(progIds, paramData.ProgId)
			defer conn.Close()
			mapPath, err = configMgmt.RetrieveMapPinPath(ctx, c, paramData.ProgId, BpfProgramMapIndex)
			if err != nil {
				log.Print(err)
				return
			}
		}
	}

	statsMap, err := ebpf.LoadPinnedMap(mapPath, &ebpf.LoadPinOptions{})
	if err != nil {
		log.Printf("failed to load pinned map %s: %v", mapPath, err)
		return
	}

	interval := 3 * time.Second
	enableConsole := true
	if cfg.Logging != nil {
		if cfg.Logging.IntervalSeconds > 0 {
			interval = time.Duration(cfg.Logging.IntervalSeconds) * time.Second
		}
		if cfg.Logging.EnableConsole != nil {
			enableConsole = *cfg.Logging.EnableConsole
		}
	}

	ticker := time.NewTicker(interval)
	go func() {
		for range ticker.C {
			key := uint32(0)
			var perCpu []LatencyStats
			if err := statsMap.Lookup(&key, &perCpu); err != nil {
				log.Printf("map lookup: %v", err)
				continue
			}
			var count, sumNs, sumSqNs uint64
			minNs := uint64(math.MaxUint64)
			var maxNs uint64
			var hist [8]uint64
			for _, s := range perCpu {
				count += s.Count
				sumNs += s.SumNs
				sumSqNs += s.SumSqNs
				if s.MinNs > 0 && s.MinNs < minNs {
					minNs = s.MinNs
				}
				if s.MaxNs > maxNs {
					maxNs = s.MaxNs
				}
				for i := 0; i < 8; i++ {
					hist[i] += s.Hist[i]
				}
			}
			if minNs == math.MaxUint64 {
				minNs = 0
			}
			avgNs := float64(0)
			jitterNs := float64(0)
			if count > 0 {
				avgNs = float64(sumNs) / float64(count)
				// variance = E[X^2] - (E[X])^2; jitter = stddev = sqrt(variance)
				ex2 := float64(sumSqNs) / float64(count)
				variance := ex2 - (avgNs * avgNs)
				if variance > 0 {
					jitterNs = math.Sqrt(variance)
				}
			}
			UpdatePrometheusMetrics(count, minNs, maxNs, avgNs, jitterNs, hist)
			UpdateOTLPMetrics(count, minNs, maxNs, avgNs, jitterNs, hist)
			if enableConsole {
				log.Printf("latency (XDP→TC): count=%d min=%d ns max=%d ns avg=%.0f ns jitter=%.0f ns\n",
					count, minNs, maxNs, avgNs, jitterNs)
				for i, h := range hist {
					if h > 0 {
						log.Printf("  hist[%s]=%d\n", histLabels[i], h)
					}
				}
			}
		}
	}()

	<-stop
	log.Printf("Exiting...\n")
}
