#![cfg(target_os = "linux")]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tempfile::TempDir;
use uuid::Uuid;

use wings::config::CpuBurstConfig;
use wings::events::EventBus;
use wings::server::configuration::ServerConfiguration;
use wings::server::installer::{
    InstallationScript, InstallerConfig, InstallerOptions,
    build_installer_container_config_with_options, write_cgroup_cpu_burst,
};
use wings::server::manager::Server;

const V2_GROUP: &str = "/sys/fs/cgroup/wings-test";
const V1_GROUP: &str = "/sys/fs/cgroup/cpu/wings-test";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CgroupVersion {
    V1,
    V2,
}

fn verify_proc_self_cgroup(proc_self_cgroup: &str, version: CgroupVersion) {
    let matched = proc_self_cgroup.lines().any(|raw_line| {
        let line = raw_line.trim_end_matches('\r');
        let mut parts = line.splitn(3, ':');
        let (Some(hier), Some(controllers), Some(path)) =
            (parts.next(), parts.next(), parts.next())
        else {
            return false;
        };
        match version {
            CgroupVersion::V2 => hier == "0" && controllers.is_empty() && path == "/wings-test",
            CgroupVersion::V1 => {
                controllers.split(',').any(|c| c == "cpu") && path == "/wings-test"
            }
        }
    });

    assert!(
        matched,
        "process /proc/self/cgroup is not in /wings-test for {version:?}:\n{proc_self_cgroup}"
    );
}

fn read_i64_trimmed(path: &Path) -> i64 {
    let raw = fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    raw.trim()
        .parse::<i64>()
        .unwrap_or_else(|e| panic!("failed to parse {} ({raw:?}) as i64: {e}", path.display()))
}

#[test]
#[ignore = "requires disposable Linux QEMU VM in /wings-test cgroup with WINGS_BURST_GROUP set"]
fn kernel_installer_burst() {
    let burst_group = std::env::var("WINGS_BURST_GROUP").expect(
        "WINGS_BURST_GROUP must be set to /sys/fs/cgroup/wings-test or /sys/fs/cgroup/cpu/wings-test",
    );
    let version = match burst_group.as_str() {
        V2_GROUP => CgroupVersion::V2,
        V1_GROUP => CgroupVersion::V1,
        other => panic!(
            "WINGS_BURST_GROUP must be exactly {V2_GROUP} or {V1_GROUP}, got {other:?}"
        ),
    };

    let group_dir = PathBuf::from(&burst_group);
    assert!(
        group_dir.is_dir(),
        "cgroup test directory does not exist: {}",
        group_dir.display()
    );

    let proc_self_cgroup =
        fs::read_to_string("/proc/self/cgroup").expect("failed to read /proc/self/cgroup");
    eprintln!("[kernel_installer_burst] version={version:?} WINGS_BURST_GROUP={burst_group}");
    eprintln!("[kernel_installer_burst] /proc/self/cgroup:\n{proc_self_cgroup}");

    verify_proc_self_cgroup(&proc_self_cgroup, version);

    let burst_file = match version {
        CgroupVersion::V2 => group_dir.join("cpu.max.burst"),
        CgroupVersion::V1 => group_dir.join("cpu.cfs_burst_us"),
    };
    assert!(
        burst_file.exists(),
        "expected kernel burst file does not exist: {}",
        burst_file.display()
    );

    let tmp = TempDir::new().expect("failed to create temp dir");
    let bus = EventBus::new(16);
    let mut srv_cfg = ServerConfiguration::default();
    srv_cfg.uuid = Uuid::new_v4().hyphenated().to_string();
    srv_cfg.build.memory_limit = 512;
    srv_cfg.build.cpu_limit = 200;
    let srv = Arc::new(
        Server::new(srv_cfg, tmp.path().join("data"), bus).expect("failed to create Server"),
    );

    let script = InstallationScript {
        container_image: "ghcr.io/pterodactyl/installers:alpine".to_string(),
        entrypoint: "ash".to_string(),
        script: "#!/bin/ash\necho test\n".to_string(),
    };
    let inst_cfg = InstallerConfig::default();
    let install_dir = tmp.path().join("install");
    let opts = InstallerOptions::default();

    let (_container_cfg, host_cfg) = build_installer_container_config_with_options(
        &srv,
        &script,
        &inst_cfg,
        &install_dir,
        &opts,
    );
    let cpu_quota = host_cfg
        .cpu_quota
        .expect("installer builder must produce cpu_quota when cpu_limit > 0");
    let cpu_period = host_cfg
        .cpu_period
        .expect("installer builder must produce cpu_period when cpu_limit > 0");
    assert_eq!(cpu_period, 100_000);
    assert_eq!(cpu_quota, 200_000);
    eprintln!(
        "[kernel_installer_burst] builder cpu_quota={cpu_quota} cpu_period={cpu_period}"
    );

    match version {
        CgroupVersion::V2 => {
            let cpu_max_path = group_dir.join("cpu.max");
            let initial_max = fs::read_to_string(&cpu_max_path)
                .unwrap_or_else(|e| panic!("failed to read {}: {e}", cpu_max_path.display()));
            let initial_burst = read_i64_trimmed(&burst_file);
            eprintln!(
                "[kernel_installer_burst] initial cpu.max={:?} cpu.max.burst={initial_burst}",
                initial_max.trim()
            );

            let quota_spec = format!("{cpu_quota} {cpu_period}");
            fs::write(&cpu_max_path, &quota_spec)
                .unwrap_or_else(|e| panic!("failed to write {}: {e}", cpu_max_path.display()));
            let read_max = fs::read_to_string(&cpu_max_path)
                .unwrap_or_else(|e| panic!("failed to read {}: {e}", cpu_max_path.display()));
            eprintln!(
                "[kernel_installer_burst] set cpu.max={:?}",
                read_max.trim()
            );
            assert_eq!(read_max.trim(), quota_spec);
        }
        CgroupVersion::V1 => {
            let period_path = group_dir.join("cpu.cfs_period_us");
            let quota_path = group_dir.join("cpu.cfs_quota_us");
            let initial_period = read_i64_trimmed(&period_path);
            let initial_quota = read_i64_trimmed(&quota_path);
            let initial_burst = read_i64_trimmed(&burst_file);
            eprintln!(
                "[kernel_installer_burst] initial period={initial_period} quota={initial_quota} burst={initial_burst}"
            );

            fs::write(&period_path, cpu_period.to_string())
                .unwrap_or_else(|e| panic!("failed to write {}: {e}", period_path.display()));
            fs::write(&quota_path, cpu_quota.to_string())
                .unwrap_or_else(|e| panic!("failed to write {}: {e}", quota_path.display()));

            let read_period = read_i64_trimmed(&period_path);
            let read_quota = read_i64_trimmed(&quota_path);
            eprintln!(
                "[kernel_installer_burst] set period={read_period} quota={read_quota}"
            );
            assert_eq!(read_period, cpu_period);
            assert_eq!(read_quota, cpu_quota);
        }
    }

    let cgroup_root = Path::new("/sys/fs/cgroup");

    // 1. Configured percent (50% of 200_000 = 100_000 us).
    let cfg_50 = CpuBurstConfig {
        enabled: true,
        percent: 50,
    };
    let written = write_cgroup_cpu_burst(cgroup_root, &proc_self_cgroup, cpu_quota, &cfg_50);
    assert_eq!(written.as_deref(), Some(burst_file.as_path()));
    let burst_50 = read_i64_trimmed(&burst_file);
    eprintln!("[kernel_installer_burst] percent=50 -> kernel burst={burst_50}");
    assert_eq!(burst_50, 100_000);

    // 2. Disabled behavior: enabled=false leaves kernel burst untouched and returns None.
    let cfg_disabled = CpuBurstConfig {
        enabled: false,
        percent: 50,
    };
    let written_disabled =
        write_cgroup_cpu_burst(cgroup_root, &proc_self_cgroup, cpu_quota, &cfg_disabled);
    assert_eq!(written_disabled, None);
    let burst_after_disabled = read_i64_trimmed(&burst_file);
    eprintln!(
        "[kernel_installer_burst] enabled=false -> kernel burst={burst_after_disabled} (unchanged)"
    );
    assert_eq!(burst_after_disabled, burst_50);

    // Clearing behavior: enabled=true with percent=0 writes 0 to clear previous burst.
    let cfg_zero = CpuBurstConfig {
        enabled: true,
        percent: 0,
    };
    let written_zero =
        write_cgroup_cpu_burst(cgroup_root, &proc_self_cgroup, cpu_quota, &cfg_zero);
    assert_eq!(written_zero.as_deref(), Some(burst_file.as_path()));
    let burst_after_zero = read_i64_trimmed(&burst_file);
    eprintln!(
        "[kernel_installer_burst] percent=0 -> kernel burst={burst_after_zero} (cleared)"
    );
    assert_eq!(burst_after_zero, 0);

    // Disabled behavior: unlimited installer CPU (installer_limits.cpu=0 -> cpu_quota=None).
    let mut unlimited_opts = InstallerOptions::default();
    unlimited_opts.installer_limits.cpu = 0;
    let (_container_unlimited, host_unlimited) = build_installer_container_config_with_options(
        &srv,
        &script,
        &inst_cfg,
        &install_dir,
        &unlimited_opts,
    );
    assert_eq!(host_unlimited.cpu_quota, None);
    assert_eq!(host_unlimited.cpu_period, None);
    let written_unlimited = write_cgroup_cpu_burst(
        cgroup_root,
        &proc_self_cgroup,
        host_unlimited.cpu_quota.unwrap_or(0),
        &cfg_50,
    );
    assert_eq!(written_unlimited, None);
    let burst_after_unlimited = read_i64_trimmed(&burst_file);
    eprintln!(
        "[kernel_installer_burst] unlimited cpu_quota=0 -> kernel burst={burst_after_unlimited} (unchanged)"
    );
    assert_eq!(burst_after_unlimited, burst_after_zero);

    // 3. Clamp behavior: percent > 100 clamps to 100% of cpu_quota (200_000 us).
    let cfg_clamped = CpuBurstConfig {
        enabled: true,
        percent: 150,
    };
    let written_clamped =
        write_cgroup_cpu_burst(cgroup_root, &proc_self_cgroup, cpu_quota, &cfg_clamped);
    assert_eq!(written_clamped.as_deref(), Some(burst_file.as_path()));
    let burst_clamped = read_i64_trimmed(&burst_file);
    eprintln!("[kernel_installer_burst] percent=150 (clamped) -> kernel burst={burst_clamped}");
    assert_eq!(burst_clamped, cpu_quota);
}
