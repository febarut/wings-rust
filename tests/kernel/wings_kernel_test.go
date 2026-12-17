package docker

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

const (
	v2BurstGroup      = "/sys/fs/cgroup/wings-test"
	v1BurstGroup      = "/sys/fs/cgroup/cpu/wings-test"
	expectedRelCgroup = "/wings-test"
	defaultPeriodUs   = int64(100_000)
)

type cgroupMode int

const (
	cgroupModeV2 cgroupMode = iota
	cgroupModeV1
)

func (m cgroupMode) String() string {
	if m == cgroupModeV2 {
		return "cgroup-v2"
	}
	return "cgroup-v1"
}

func (m cgroupMode) quotaPath(groupDir string) string {
	if m == cgroupModeV2 {
		return filepath.Join(groupDir, "cpu.max")
	}
	return filepath.Join(groupDir, "cpu.cfs_quota_us")
}

func (m cgroupMode) burstPath(groupDir string) string {
	if m == cgroupModeV2 {
		return filepath.Join(groupDir, "cpu.max.burst")
	}
	return filepath.Join(groupDir, "cpu.cfs_burst_us")
}

func validateBurstGroup(t *testing.T, raw string) (cgroupMode, string) {
	t.Helper()
	switch raw {
	case v2BurstGroup:
		return cgroupModeV2, v2BurstGroup
	case v1BurstGroup:
		return cgroupModeV1, v1BurstGroup
	default:
		t.Fatalf("refusing WINGS_BURST_GROUP=%q; must be exact %q or %q", raw, v2BurstGroup, v1BurstGroup)
		return 0, ""
	}
}

func confirmSelfCgroupMembership(t *testing.T, mode cgroupMode, groupDir string) string {
	t.Helper()

	procBytes, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		t.Fatalf("failed to read /proc/self/cgroup before cgroup writes: %v", err)
	}
	procCgroup := string(procBytes)

	_, v2Err := os.Stat("/sys/fs/cgroup/cgroup.controllers")
	v2ControllersPresent := v2Err == nil
	switch mode {
	case cgroupModeV2:
		if !v2ControllersPresent {
			t.Fatalf("WINGS_BURST_GROUP=%s requires cgroup v2 (/sys/fs/cgroup/cgroup.controllers missing)", v2BurstGroup)
		}
		if !cgroupV2() {
			t.Fatalf("production cgroupV2() reported false for %s", v2BurstGroup)
		}
	case cgroupModeV1:
		if v2ControllersPresent {
			t.Fatalf("WINGS_BURST_GROUP=%s requires cgroup v1 (/sys/fs/cgroup/cgroup.controllers is present)", v1BurstGroup)
		}
		if cgroupV2() {
			t.Fatalf("production cgroupV2() reported true for %s", v1BurstGroup)
		}
	}

	inGroup := false
	for _, rawLine := range strings.Split(procCgroup, "\n") {
		line := strings.TrimRight(rawLine, "\r")
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 {
			continue
		}
		hierarchy, controllers, cgPath := parts[0], parts[1], parts[2]
		switch mode {
		case cgroupModeV2:
			if hierarchy == "0" && controllers == "" && cgPath == expectedRelCgroup {
				inGroup = true
			}
		case cgroupModeV1:
			for _, ctrl := range strings.Split(controllers, ",") {
				if ctrl == "cpu" && cgPath == expectedRelCgroup {
					inGroup = true
					break
				}
			}
		}
	}
	if !inGroup {
		t.Fatalf("current process is not a member of %s for %s in /proc/self/cgroup:\n%s", expectedRelCgroup, mode, procCgroup)
	}

	resolved, err := resolveCgroupCpuFile(procCgroup, mode == cgroupModeV2)
	if err != nil {
		t.Fatalf("resolveCgroupCpuFile failed for /proc/self/cgroup: %v", err)
	}
	expectedBurstPath := mode.burstPath(groupDir)
	if resolved != expectedBurstPath {
		t.Fatalf("resolveCgroupCpuFile returned %q, expected %q", resolved, expectedBurstPath)
	}

	return procCgroup
}

func readQuotaAndPeriod(t *testing.T, mode cgroupMode, groupDir string) (quota int64, unlimited bool, period int64) {
	t.Helper()
	quotaPath := mode.quotaPath(groupDir)
	rawBytes, err := os.ReadFile(quotaPath)
	if err != nil {
		t.Fatalf("failed to read %s: %v", quotaPath, err)
	}
	raw := string(rawBytes)

	switch mode {
	case cgroupModeV2:
		fields := strings.Fields(raw)
		if len(fields) == 0 {
			t.Fatalf("missing quota token in %s: %q", quotaPath, raw)
		}
		period = defaultPeriodUs
		if len(fields) > 1 {
			if p, perr := strconv.ParseInt(fields[1], 10, 64); perr == nil {
				period = p
			}
		}
		if fields[0] == "max" {
			return 0, true, period
		}
		q, qerr := strconv.ParseInt(fields[0], 10, 64)
		if qerr != nil {
			t.Fatalf("invalid v2 quota %q in %s: %v", fields[0], quotaPath, qerr)
		}
		return q, false, period
	case cgroupModeV1:
		q, qerr := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
		if qerr != nil {
			t.Fatalf("invalid v1 quota %q in %s: %v", raw, quotaPath, qerr)
		}
		period = defaultPeriodUs
		periodPath := filepath.Join(groupDir, "cpu.cfs_period_us")
		if pBytes, perr := os.ReadFile(periodPath); perr == nil {
			if p, parseErr := strconv.ParseInt(strings.TrimSpace(string(pBytes)), 10, 64); parseErr == nil {
				period = p
			}
		}
		if q < 0 {
			return 0, true, period
		}
		return q, false, period
	default:
		t.Fatalf("unsupported cgroup mode: %v", mode)
		return 0, false, 0
	}
}

func writeQuota(t *testing.T, mode cgroupMode, groupDir string, quotaUs int64, periodUs int64) {
	t.Helper()
	quotaPath := mode.quotaPath(groupDir)
	var payload string
	if mode == cgroupModeV2 {
		payload = strconv.FormatInt(quotaUs, 10) + " " + strconv.FormatInt(periodUs, 10)
	} else {
		payload = strconv.FormatInt(quotaUs, 10)
	}
	if err := os.WriteFile(quotaPath, []byte(payload), 0o644); err != nil {
		t.Fatalf("failed to write quota %q to %s: %v", payload, quotaPath, err)
	}
}

func readBurst(t *testing.T, mode cgroupMode, groupDir string) int64 {
	t.Helper()
	burstPath := mode.burstPath(groupDir)
	rawBytes, err := os.ReadFile(burstPath)
	if err != nil {
		t.Fatalf("failed to read %s: %v", burstPath, err)
	}
	raw := strings.TrimSpace(string(rawBytes))
	val, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		t.Fatalf("invalid burst value %q in %s: %v", raw, burstPath, err)
	}
	return val
}

func TestWingsKernelParity(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires Linux kernel cgroup v1/v2 CPU controller")
	}

	rawGroup := os.Getenv("WINGS_BURST_GROUP")
	if rawGroup == "" {
		t.Skip("WINGS_BURST_GROUP not set; skipping real kernel cgroup parity test")
	}

	mode, groupDir := validateBurstGroup(t, rawGroup)
	procCgroup := confirmSelfCgroupMembership(t, mode, groupDir)

	info, err := os.Stat(groupDir)
	if err != nil || !info.IsDir() {
		t.Fatalf("cgroup directory %s does not exist or is not a directory: %v", groupDir, err)
	}

	pid := os.Getpid()
	quotaPath := mode.quotaPath(groupDir)
	burstPath := mode.burstPath(groupDir)

	t.Logf("[evidence] pid=%d mode=%s group=%s quota_file=%s burst_file=%s", pid, mode, groupDir, quotaPath, burstPath)
	t.Logf("[evidence] /proc/self/cgroup:\n%s", strings.TrimRight(procCgroup, "\r\n"))

	t.Cleanup(func() {
		_ = writeBurstFile(pid, 0)
	})

	// Starts in the same test group after Rust with quota and burst both 200000;
	// log initial state and reset burst to 0 before lowering quota.
	initQuota, initUnlimited, periodUs := readQuotaAndPeriod(t, mode, groupDir)
	initBurst := readBurst(t, mode, groupDir)
	t.Logf("[evidence] pre-reset quota=%d unlimited=%v period=%d burst=%d", initQuota, initUnlimited, periodUs, initBurst)

	if err := writeBurstFile(pid, 0); err != nil {
		t.Fatalf("writeBurstFile(%d, 0) failed during initial reset: %v", pid, err)
	}
	resetBurst := readBurst(t, mode, groupDir)
	t.Logf("[evidence] initial burst reset=0 readback=%d", resetBurst)
	if resetBurst != 0 {
		t.Fatalf("expected burst 0 after initial reset in %s, got %d", burstPath, resetBurst)
	}

	// Phase 1: Quota/burst reset lifecycle (parity with kernel_burst_reset).
	writeQuota(t, mode, groupDir, 100_000, periodUs)
	q100k, u100k, periodUs := readQuotaAndPeriod(t, mode, groupDir)
	t.Logf("[evidence] quota=100000 readback=%d unlimited=%v period=%d", q100k, u100k, periodUs)
	if u100k || q100k != 100_000 {
		t.Fatalf("expected quota 100000 in %s, got %d (unlimited=%v)", quotaPath, q100k, u100k)
	}

	burst80k := cpuBurstMicroseconds(100_000, 80)
	if burst80k != 80_000 {
		t.Fatalf("cpuBurstMicroseconds(100000, 80) = %d, expected 80000", burst80k)
	}
	if err := writeBurstFile(pid, burst80k); err != nil {
		t.Fatalf("writeBurstFile(%d, %d) failed: %v", pid, burst80k, err)
	}
	read80k := readBurst(t, mode, groupDir)
	t.Logf("[evidence] burst applied=80000 readback=%d", read80k)
	if read80k != 80_000 {
		t.Fatalf("expected burst 80000 in %s, got %d", burstPath, read80k)
	}

	if err := writeBurstFile(pid, 0); err != nil {
		t.Fatalf("writeBurstFile(%d, 0) failed before quota reduction: %v", pid, err)
	}
	readZero := readBurst(t, mode, groupDir)
	t.Logf("[evidence] burst cleared=0 readback=%d", readZero)
	if readZero != 0 {
		t.Fatalf("expected burst 0 in %s after clear, got %d", burstPath, readZero)
	}

	// Kernel rejects lowering quota below current burst; succeeds because burst was reset to 0.
	writeQuota(t, mode, groupDir, 40_000, periodUs)
	q40k, u40k, _ := readQuotaAndPeriod(t, mode, groupDir)
	t.Logf("[evidence] lowered quota=40000 readback=%d unlimited=%v", q40k, u40k)
	if u40k || q40k != 40_000 {
		t.Fatalf("expected lowered quota 40000 in %s, got %d (unlimited=%v)", quotaPath, q40k, u40k)
	}

	burst20k := cpuBurstMicroseconds(40_000, 50)
	if burst20k != 20_000 {
		t.Fatalf("cpuBurstMicroseconds(40000, 50) = %d, expected 20000", burst20k)
	}
	if err := writeBurstFile(pid, burst20k); err != nil {
		t.Fatalf("writeBurstFile(%d, %d) failed: %v", pid, burst20k, err)
	}
	read20k := readBurst(t, mode, groupDir)
	t.Logf("[evidence] burst reapplied=20000 readback=%d", read20k)
	if read20k != 20_000 {
		t.Fatalf("expected burst 20000 in %s after reapply, got %d", burstPath, read20k)
	}

	// Phase 2: Disabled and clamp semantics at quota=200000.
	if err := writeBurstFile(pid, 0); err != nil {
		t.Fatalf("writeBurstFile(%d, 0) failed before 200000 quota phase: %v", pid, err)
	}
	writeQuota(t, mode, groupDir, 200_000, periodUs)
	q200k, u200k, _ := readQuotaAndPeriod(t, mode, groupDir)
	t.Logf("[evidence] quota=200000 readback=%d unlimited=%v", q200k, u200k)
	if u200k || q200k != 200_000 {
		t.Fatalf("expected quota 200000 in %s, got %d (unlimited=%v)", quotaPath, q200k, u200k)
	}

	// Disabled semantics: zero/negative percent or non-positive quota yields 0.
	disabledCases := []struct {
		name    string
		quota   int64
		percent int64
	}{
		{name: "zero_percent", quota: 200_000, percent: 0},
		{name: "negative_percent", quota: 200_000, percent: -50},
		{name: "zero_quota", quota: 0, percent: 100},
		{name: "negative_quota", quota: -1, percent: 100},
	}
	for _, tc := range disabledCases {
		got := cpuBurstMicroseconds(tc.quota, tc.percent)
		if got != 0 {
			t.Fatalf("%s: cpuBurstMicroseconds(%d, %d) = %d, expected 0", tc.name, tc.quota, tc.percent, got)
		}
	}

	// Apply non-zero burst (50% = 100000), then disable (0%) and verify kernel reads back 0.
	burst100k := cpuBurstMicroseconds(200_000, 50)
	if burst100k != 100_000 {
		t.Fatalf("cpuBurstMicroseconds(200000, 50) = %d, expected 100000", burst100k)
	}
	if err := writeBurstFile(pid, burst100k); err != nil {
		t.Fatalf("writeBurstFile(%d, %d) failed: %v", pid, burst100k, err)
	}
	read100k := readBurst(t, mode, groupDir)
	t.Logf("[evidence] pre-disable burst=100000 readback=%d", read100k)
	if read100k != 100_000 {
		t.Fatalf("expected burst 100000 in %s, got %d", burstPath, read100k)
	}

	disabledBurst := cpuBurstMicroseconds(200_000, 0)
	if err := writeBurstFile(pid, disabledBurst); err != nil {
		t.Fatalf("writeBurstFile(%d, %d) failed for disabled burst: %v", pid, disabledBurst, err)
	}
	readDisabled := readBurst(t, mode, groupDir)
	t.Logf("[evidence] disabled burst=0 readback=%d", readDisabled)
	if readDisabled != 0 {
		t.Fatalf("expected burst 0 in %s when disabled, got %d", burstPath, readDisabled)
	}

	// Clamp semantics: percent > 100 clamps to 100% of quota (200000) and kernel accepts it.
	clampedBurst := cpuBurstMicroseconds(200_000, 150)
	if clampedBurst != 200_000 {
		t.Fatalf("cpuBurstMicroseconds(200000, 150) = %d, expected 200000", clampedBurst)
	}
	if err := writeBurstFile(pid, clampedBurst); err != nil {
		t.Fatalf("writeBurstFile(%d, %d) failed for clamped burst: %v", pid, clampedBurst, err)
	}
	readClamped := readBurst(t, mode, groupDir)
	t.Logf("[evidence] clamped burst=200000 (from 150%%) readback=%d", readClamped)
	if readClamped != 200_000 {
		t.Fatalf("expected clamped burst 200000 in %s, got %d", burstPath, readClamped)
	}
}
