package ecs

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestHelpSupportsFlagBoundaries(t *testing.T) {
	help := "\x1b[32mUsage of goecs:\x1b[0m\r\n" +
		"  -menu\r\n\tEnable interactive menu\r\n" +
		"  -nt3\r\n\tEnable NT3 test\r\n" +
		"  -nt3loc string\r\n\tNT3 location\r\n" +
		"  -nt3t string\r\n\tNT3 IP type\r\n" +
		"  --upload=false\r\n\tUpload report\r\n"

	if !helpSupportsFlag(help, "menu") {
		t.Fatal("expected -menu to be detected with CRLF")
	}
	if !helpSupportsFlag(help, "nt3") {
		t.Fatal("expected -nt3 to be detected")
	}
	if !helpSupportsFlag(help, "nt3loc") {
		t.Fatal("expected -nt3loc to be detected")
	}
	if !helpSupportsFlag(help, "upload") {
		t.Fatal("expected --upload=false to be detected")
	}
	if helpSupportsFlag("  -nt3loc string\n", "nt3") {
		t.Fatal("-nt3 should not falsely match -nt3loc")
	}
}

func TestBuildSupportedCLIArgsFromHelpPassesExplicitNT3(t *testing.T) {
	help := "  -menu\n  -l string\n  -log\n  -upload\n  -basic\n  -backtrace\n  -nt3\n  -nt3loc string\n  -nt3t string\n"

	offArgs := buildSupportedCLIArgsFromHelp(help, RunOptions{
		Basic:     true,
		Backtrace: true,
		NT3:       false,
	})
	if !slices.Contains(offArgs, "-nt3=false") {
		t.Fatalf("expected -nt3=false in args, got %v", offArgs)
	}

	onArgs := buildSupportedCLIArgsFromHelp(help, RunOptions{
		NT3:         true,
		NT3Location: "GZ",
		NT3Type:     "ipv4",
	})
	if !slices.Contains(onArgs, "-nt3=true") || !slices.Contains(onArgs, "-nt3loc=GZ") || !slices.Contains(onArgs, "-nt3t=ipv4") {
		t.Fatalf("expected nt3 flags in args, got %v", onArgs)
	}
}

func TestCleanTerminalOutputStripsWSHandshakeNoise(t *testing.T) {
	raw := "---------------------基础信息查询---------------------\n" +
		"CPU 型号: AMD EPYC 9654\n" +
		"2026/12/08 15:56:00 dial: websocket: bad handshake\n" +
		"websocket: bad handshake\n" +
		"-------------------三网回程路由检测-------------------\n" +
		"广州电信: CN2 GIA\n"

	cleaned := CleanTerminalOutput(raw)
	if strings.Contains(strings.ToLower(cleaned), "bad handshake") {
		t.Fatalf("expected handshake noise to be stripped, got:\n%s", cleaned)
	}
	if !strings.Contains(cleaned, "AMD EPYC 9654") || !strings.Contains(cleaned, "CN2 GIA") {
		t.Fatalf("expected substantive lines preserved, got:\n%s", cleaned)
	}
}

func TestLiveStreamCollectorTripsOnWSHandshakeFlood(t *testing.T) {
	var logBuf bytes.Buffer
	var tripped atomic.Bool
	done := make(chan struct{})

	c := newLiveStreamCollector(&logBuf, nil, liveStreamOptions{
		maxWSHandshakeErrs: 3,
		onWSHandshakeTrip: func() {
			if tripped.CompareAndSwap(false, true) {
				close(done)
			}
		},
	})
	defer c.Close()

	_, _ = c.Write([]byte("dial: websocket: bad handshake\n"))
	_, _ = c.Write([]byte("dial: websocket: bad handshake\n"))
	_, _ = c.Write([]byte("dial: websocket: bad handshake\n"))
	_, _ = c.Write([]byte("dial: websocket: bad handshake\n"))

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("expected handshake circuit breaker callback to fire")
	}

	if !c.TrippedHandshake() {
		t.Fatal("expected TrippedHandshake() to be true")
	}
	if strings.Contains(c.CapturedString(), "bad handshake") {
		t.Fatalf("handshake noise must not enter rawBuf: %q", c.CapturedString())
	}
	if count := strings.Count(logBuf.String(), "bad handshake"); count != 1 {
		t.Fatalf("expected repeated handshake lines collapsed to 1 log line, got %d:\n%s", count, logBuf.String())
	}
}

func writeFakeGoECS(t *testing.T, scriptBody string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell script fake goecs test is unix-only")
	}
	p := filepath.Join(t.TempDir(), "goecs")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+scriptBody), 0o755); err != nil {
		t.Fatalf("write fake goecs: %v", err)
	}
	return p
}

func TestRunGoECSBenchmarkNT3SakuraFallbackSucceeds(t *testing.T) {
	fakeBin := writeFakeGoECS(t, `
if [ "$1" = "-h" ]; then
  printf "  -menu\n  -l string\n  -log\n  -upload\n  -basic\n  -backtrace\n  -nt3\n  -nt3loc string\n  -nt3t string\n"
  exit 0
fi
case "$*" in
  *"-nt3=true"*)
    if [ "$NEXTTRACE_POWPROVIDER" = "sakura" ]; then
      echo "goecs header banner"
      echo "-------------------三网回程路由检测-------------------"
      echo "1  202.97.1.1  12.4 ms  AS4134  广州电信"
      exit 0
    fi
    echo "dial: websocket: bad handshake"
    echo "dial: websocket: bad handshake"
    echo "dial: websocket: bad handshake"
    sleep 30
    exit 1
    ;;
  *)
    echo "---------------------基础信息查询---------------------"
    echo "CPU 型号          : AMD EPYC 9654"
    echo "内存              : 512 MiB / 4.00 GiB"
    echo "TCP 加速方式      : bbr"
    echo "---------------------上游回程快速识别---------------------"
    echo "广州电信          : 59.43 CN2 GIA 精品网直连"
    exit 0
    ;;
esac
`)

	t.Setenv("NEXTTRACE_POWPROVIDER", "")
	mod := &Module{}
	var logBuf bytes.Buffer

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	raw, err := mod.runGoECSBenchmark(ctx, fakeBin, RunOptions{
		Preset:      "network",
		Basic:       true,
		Backtrace:   true,
		NT3:         true,
		NT3Location: "GZ",
		NT3Type:     "ipv4",
	}, t.TempDir(), &logBuf, func(int) {})
	if err != nil {
		t.Fatalf("expected benchmark to succeed via sakura fallback, got err: %v\nlog:\n%s", err, logBuf.String())
	}
	if !strings.Contains(raw, "AMD EPYC 9654") {
		t.Fatalf("missing stage 1 basic output in raw:\n%s", raw)
	}
	if !strings.Contains(raw, "202.97.1.1") {
		t.Fatalf("missing stage 2 sakura NT3 output in raw:\n%s", raw)
	}
	if strings.Contains(raw, "goecs header banner") {
		t.Fatalf("expected stage 2 duplicate header trimmed, got:\n%s", raw)
	}
	if strings.Contains(strings.ToLower(raw), "bad handshake") {
		t.Fatalf("expected no bad handshake noise in captured raw:\n%s", raw)
	}
}

func TestRunGoECSBenchmarkNT3CircuitBreaksAndPreservesMainReport(t *testing.T) {
	fakeBin := writeFakeGoECS(t, `
if [ "$1" = "-h" ]; then
  printf "  -menu\n  -l string\n  -log\n  -upload\n  -basic\n  -backtrace\n  -nt3\n  -nt3loc string\n  -nt3t string\n"
  exit 0
fi
case "$*" in
  *"-nt3=true"*)
    while true; do
      echo "dial: websocket: bad handshake"
      sleep 0.05
    done
    ;;
  *)
    echo "---------------------基础信息查询---------------------"
    echo "CPU 型号          : AMD EPYC 9654"
    echo "内存              : 512 MiB / 4.00 GiB"
    echo "TCP 加速方式      : bbr"
    echo "-------------------三网回程路由检测-------------------"
    echo "广州电信          : 59.43 CN2 GIA 精品网直连"
    exit 0
    ;;
esac
`)

	t.Setenv("NEXTTRACE_POWPROVIDER", "")
	mod := &Module{}
	var logBuf bytes.Buffer

	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	raw, err := mod.runGoECSBenchmark(ctx, fakeBin, RunOptions{
		Preset:      "full",
		Basic:       true,
		Backtrace:   true,
		NT3:         true,
		NT3Location: "GZ",
		NT3Type:     "ipv4",
	}, t.TempDir(), &logBuf, func(int) {})
	if err != nil {
		t.Fatalf("expected graceful degradation without failing main benchmark, got err: %v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("expected fast circuit-break, took %v", time.Since(start))
	}
	if !strings.Contains(raw, "AMD EPYC 9654") || !strings.Contains(raw, "CN2 GIA") {
		t.Fatalf("expected main benchmark results preserved, got:\n%s", raw)
	}
	if !strings.Contains(logBuf.String(), "已自动降级") {
		t.Fatalf("expected auto-degrade notice in log, got:\n%s", logBuf.String())
	}
}

func TestRunGoECSBenchmarkNT3OnlyFailsFastWithActionableError(t *testing.T) {
	fakeBin := writeFakeGoECS(t, `
if [ "$1" = "-h" ]; then
  printf "  -menu\n  -l string\n  -log\n  -upload\n  -nt3\n  -nt3loc string\n  -nt3t string\n"
  exit 0
fi
while true; do
  echo "websocket: bad handshake"
  sleep 0.05
done
`)

	t.Setenv("NEXTTRACE_POWPROVIDER", "")
	mod := &Module{}
	var logBuf bytes.Buffer

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	_, err := mod.runGoECSBenchmark(ctx, fakeBin, RunOptions{
		Preset:      "custom",
		NT3:         true,
		NT3Location: "GZ",
		NT3Type:     "ipv4",
	}, t.TempDir(), &logBuf, func(int) {})
	if err == nil || !strings.Contains(err.Error(), "websocket: bad handshake") {
		t.Fatalf("expected actionable bad handshake error when only NT3 selected, got: %v", err)
	}
}
