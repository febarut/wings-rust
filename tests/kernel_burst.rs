#![cfg(target_os = "linux")]

use std::fs;
use std::path::{Path, PathBuf};

use wings::environment::docker::{
    clear_cpu_burst_pid, cpu_burst_microseconds, write_cpu_burst_for_pid,
};

const V2_BURST_GROUP: &str = "/sys/fs/cgroup/wings-test";
const V1_BURST_GROUP: &str = "/sys/fs/cgroup/cpu/wings-test";
const EXPECTED_REL_CGROUP: &str = "/wings-test";
const DEFAULT_PERIOD_US: i64 = 100_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CgroupMode {
    V2,
    V1,
}

impl CgroupMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::V2 => "cgroup-v2",
            Self::V1 => "cgroup-v1",
        }
    }

    fn quota_path(self, group_dir: &Path) -> PathBuf {
        match self {
            Self::V2 => group_dir.join("cpu.max"),
            Self::V1 => group_dir.join("cpu.cfs_quota_us"),
        }
    }

    fn burst_path(self, group_dir: &Path) -> PathBuf {
        match self {
            Self::V2 => group_dir.join("cpu.max.burst"),
            Self::V1 => group_dir.join("cpu.cfs_burst_us"),
        }
    }
}

fn validate_burst_group(raw: &str) -> (CgroupMode, PathBuf) {
    match raw {
        V2_BURST_GROUP => (CgroupMode::V2, PathBuf::from(V2_BURST_GROUP)),
        V1_BURST_GROUP => (CgroupMode::V1, PathBuf::from(V1_BURST_GROUP)),
        other => panic!(
            "refusing WINGS_BURST_GROUP={other:?}; must be exact {V2_BURST_GROUP:?} or {V1_BURST_GROUP:?}"
        ),
    }
}

fn confirm_self_cgroup_membership(mode: CgroupMode) -> String {
    let proc_self_cgroup = fs::read_to_string("/proc/self/cgroup")
        .expect("failed to read /proc/self/cgroup before cgroup writes");

    let v2_controllers_present = Path::new("/sys/fs/cgroup/cgroup.controllers").exists();
    match mode {
        CgroupMode::V2 => assert!(
            v2_controllers_present,
            "WINGS_BURST_GROUP={V2_BURST_GROUP} requires cgroup v2 (/sys/fs/cgroup/cgroup.controllers missing)"
        ),
        CgroupMode::V1 => assert!(
            !v2_controllers_present,
            "WINGS_BURST_GROUP={V1_BURST_GROUP} requires cgroup v1 (/sys/fs/cgroup/cgroup.controllers is present)"
        ),
    }

    let in_group = proc_self_cgroup.lines().any(|raw_line| {
        let line = raw_line.trim_end_matches('\r');
        let mut parts = line.splitn(3, ':');
        let (Some(hierarchy), Some(controllers), Some(cgroup_path)) =
            (parts.next(), parts.next(), parts.next())
        else {
            return false;
        };
        match mode {
            CgroupMode::V2 => {
                hierarchy == "0" && controllers.is_empty() && cgroup_path == EXPECTED_REL_CGROUP
            }
            CgroupMode::V1 => {
                controllers.split(',').any(|c| c == "cpu") && cgroup_path == EXPECTED_REL_CGROUP
            }
        }
    });

    assert!(
        in_group,
        "current process is not a member of {EXPECTED_REL_CGROUP} for {} in /proc/self/cgroup:\n{proc_self_cgroup}",
        mode.as_str()
    );

    proc_self_cgroup
}

fn read_quota_and_period(mode: CgroupMode, group_dir: &Path) -> (Option<i64>, i64) {
    let quota_path = mode.quota_path(group_dir);
    let raw = fs::read_to_string(&quota_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", quota_path.display()));
    match mode {
        CgroupMode::V2 => {
            let mut parts = raw.split_whitespace();
            let quota_str = parts.next().unwrap_or_else(|| {
                panic!("missing quota token in {}: {raw:?}", quota_path.display())
            });
            let period = parts
                .next()
                .and_then(|p| p.parse::<i64>().ok())
                .unwrap_or(DEFAULT_PERIOD_US);
            let quota = if quota_str == "max" {
                None
            } else {
                Some(quota_str.parse::<i64>().unwrap_or_else(|e| {
                    panic!("invalid v2 quota {quota_str:?} in {}: {e}", quota_path.display())
                }))
            };
            (quota, period)
        }
        CgroupMode::V1 => {
            let quota_val = raw.trim().parse::<i64>().unwrap_or_else(|e| {
                panic!("invalid v1 quota {raw:?} in {}: {e}", quota_path.display())
            });
            let period_path = group_dir.join("cpu.cfs_period_us");
            let period = fs::read_to_string(&period_path)
                .ok()
                .and_then(|s| s.trim().parse::<i64>().ok())
                .unwrap_or(DEFAULT_PERIOD_US);
            let quota = if quota_val < 0 { None } else { Some(quota_val) };
            (quota, period)
        }
    }
}

fn try_write_quota(
    mode: CgroupMode,
    group_dir: &Path,
    quota_us: i64,
    period_us: i64,
) -> std::io::Result<()> {
    let quota_path = mode.quota_path(group_dir);
    let payload = match mode {
        CgroupMode::V2 => format!("{quota_us} {period_us}"),
        CgroupMode::V1 => quota_us.to_string(),
    };
    fs::write(&quota_path, &payload)
}

fn write_quota(mode: CgroupMode, group_dir: &Path, quota_us: i64, period_us: i64) {
    try_write_quota(mode, group_dir, quota_us, period_us).unwrap_or_else(|e| {
        panic!(
            "failed to write quota {quota_us} (period {period_us}) to {}: {e}",
            mode.quota_path(group_dir).display()
        )
    });
}

fn read_burst(mode: CgroupMode, group_dir: &Path) -> i64 {
    let burst_path = mode.burst_path(group_dir);
    let raw = fs::read_to_string(&burst_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", burst_path.display()));
    raw.trim().parse::<i64>().unwrap_or_else(|e| {
        panic!("invalid burst value {raw:?} in {}: {e}", burst_path.display())
    })
}

#[test]
#[ignore = "requires Linux VM with real cgroup v1/v2 CPU controller and WINGS_BURST_GROUP"]
fn kernel_burst_reset() {
    let raw_group = std::env::var("WINGS_BURST_GROUP")
        .expect("WINGS_BURST_GROUP must be set to /sys/fs/cgroup/wings-test or /sys/fs/cgroup/cpu/wings-test");
    let (mode, group_dir) = validate_burst_group(&raw_group);

    let proc_self_cgroup = confirm_self_cgroup_membership(mode);
    assert!(
        group_dir.is_dir(),
        "cgroup directory {} does not exist",
        group_dir.display()
    );

    let pid = std::process::id() as i64;
    let container_id = "wings-kernel-burst-test";
    let quota_path = mode.quota_path(&group_dir);
    let burst_path = mode.burst_path(&group_dir);

    println!(
        "[evidence] pid={pid} mode={} group={} quota_file={} burst_file={}",
        mode.as_str(),
        group_dir.display(),
        quota_path.display(),
        burst_path.display()
    );
    println!("[evidence] /proc/self/cgroup:\n{}", proc_self_cgroup.trim_end());

    // Ensure initial quota is 100000 us and read it back.
    let (existing_quota, period_us) = read_quota_and_period(mode, &group_dir);
    if existing_quota != Some(100_000) {
        write_quota(mode, &group_dir, 100_000, period_us);
    }
    let (initial_quota, period_us) = read_quota_and_period(mode, &group_dir);
    assert_eq!(
        initial_quota,
        Some(100_000),
        "expected initial quota 100000 in {}",
        quota_path.display()
    );
    println!("[evidence] initial quota readback={initial_quota:?} period={period_us}");

    // Apply 80% burst (80000 us) using production Wings helper for real PID.
    let burst_80k = cpu_burst_microseconds(100_000, 80);
    assert_eq!(burst_80k, 80_000);
    write_cpu_burst_for_pid(container_id, pid, burst_80k);
    let read_80k = read_burst(mode, &group_dir);
    assert_eq!(
        read_80k,
        80_000,
        "expected burst 80000 in {} after write_cpu_burst_for_pid",
        burst_path.display()
    );
    println!("[evidence] burst applied=80000 readback={read_80k}");

    // Verify the kernel rejects lowering quota below the active 80000 us burst.
    let reject_err = try_write_quota(mode, &group_dir, 40_000, period_us)
        .expect_err("expected kernel to reject lowering quota to 40000 while burst is 80000");
    let (quota_after_reject, period_after_reject) = read_quota_and_period(mode, &group_dir);
    assert_eq!(
        quota_after_reject,
        Some(100_000),
        "expected quota to remain 100000 in {} after rejected write",
        quota_path.display()
    );
    assert_eq!(
        period_after_reject,
        period_us,
        "expected period to remain {period_us} in {} after rejected write",
        quota_path.display()
    );
    let burst_after_reject = read_burst(mode, &group_dir);
    assert_eq!(
        burst_after_reject,
        80_000,
        "expected burst to remain 80000 in {} after rejected quota write",
        burst_path.display()
    );
    println!(
        "[evidence] rejected quota=40000 while burst=80000 err={reject_err} quota_readback={quota_after_reject:?} burst_readback={burst_after_reject}"
    );

    // Reset burst to 0 before lowering quota below 80000 us.
    clear_cpu_burst_pid(container_id, pid);
    let read_zero = read_burst(mode, &group_dir);
    assert_eq!(
        read_zero,
        0,
        "expected burst 0 in {} after clear_cpu_burst_pid",
        burst_path.display()
    );
    println!("[evidence] burst cleared readback={read_zero}");

    // Lower quota to 40000 us (kernel rejects this if burst was not reset to 0).
    write_quota(mode, &group_dir, 40_000, period_us);
    let (lowered_quota, _) = read_quota_and_period(mode, &group_dir);
    assert_eq!(
        lowered_quota,
        Some(40_000),
        "expected lowered quota 40000 in {}",
        quota_path.display()
    );
    println!("[evidence] lowered quota readback={lowered_quota:?}");

    // Reapply 50% burst of 40000 us (20000 us) using production Wings helper.
    let burst_20k = cpu_burst_microseconds(40_000, 50);
    assert_eq!(burst_20k, 20_000);
    write_cpu_burst_for_pid(container_id, pid, burst_20k);
    let read_20k = read_burst(mode, &group_dir);
    assert_eq!(
        read_20k,
        20_000,
        "expected burst 20000 in {} after reapply",
        burst_path.display()
    );
    println!("[evidence] burst reapplied=20000 readback={read_20k}");
}
