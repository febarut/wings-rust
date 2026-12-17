#![cfg(target_os = "linux")]

use std::collections::HashMap;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bollard::Docker;
use bollard::container::{CreateContainerOptions, RemoveContainerOptions, StartContainerOptions};
use bollard::errors::Error as BollardError;
use futures_util::FutureExt;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;
use wings::config::{Configuration, CpuBurstConfig, DockerLogConfig};
use wings::environment::ProcessState;
use wings::events::{EventBus, ServerEvent};
use wings::server::Server;
use wings::server::configuration::ServerConfiguration;
use wings::server::installer::{
    INSTALLER_PID_LIMIT, InstallationScript, Installer, InstallerConfig, InstallerOptions,
    build_installer_container_config_with_options, write_cgroup_cpu_burst, write_install_script,
};

#[tokio::test]
#[ignore = "requires a local Docker daemon and alpine:3.21"]
async fn installer_container_applies_resource_pid_and_logging_limits() {
    let tmp = tempfile::tempdir().expect("create tempdir");
    let data_dir = tmp.path().join("data");
    let install_tmp = tmp.path().join("install");
    std::fs::create_dir_all(&data_dir).expect("create data dir");

    let mut app_cfg = Configuration::default();
    app_cfg.docker.installer_limits.memory = 512;
    app_cfg.docker.installer_limits.cpu = 150;
    app_cfg.docker.container_pid_limit = 512;
    app_cfg.docker.cpu_period = 100_000;
    app_cfg.docker.cpu_shares = 512;
    app_cfg.docker.log_config = DockerLogConfig::default();

    let mut server_cfg = ServerConfiguration::default();
    server_cfg.uuid = Uuid::new_v4().to_string();
    server_cfg.build.memory_limit = 256; // below installer_limits.memory (512), so raised to 512 MiB
    server_cfg.build.cpu_limit = 50; // below installer_limits.cpu (150), so raised to 150%
    server_cfg.build.swap = 128;
    server_cfg.build.oom_disabled = false;

    let server = Server::new(server_cfg, &data_dir, EventBus::default()).expect("create server");

    let script = InstallationScript {
        container_image: "alpine:3.21".to_string(),
        entrypoint: "/bin/sh".to_string(),
        script: "sleep 30".to_string(),
    };
    write_install_script(&install_tmp, &script.script).expect("write install script");

    let inst_cfg = InstallerConfig {
        docker_socket: String::new(),
        tmp_directory: install_tmp.clone(),
        log_directory: tmp.path().join("logs"),
        network_mode: "none".to_string(),
        dns: Vec::new(),
        tmpfs_size_mb: 16,
        userns_mode: String::new(),
        timezone: "UTC".to_string(),
        registry_auth: None,
    };

    let opts = InstallerOptions::from_config(&app_cfg, CancellationToken::new());
    let (container_cfg, expected_host_cfg) = build_installer_container_config_with_options(
        &server,
        &script,
        &inst_cfg,
        &install_tmp,
        &opts,
    );
    assert_eq!(expected_host_cfg.oom_kill_disable, Some(false));

    let docker = Docker::connect_with_local_defaults().expect("connect to local docker");
    let container_name = format!("wings-installer-limits-{}", Uuid::new_v4());

    let outcome = AssertUnwindSafe(async {
        let created = docker
            .create_container(
                Some(CreateContainerOptions {
                    name: container_name.as_str(),
                    platform: None,
                }),
                container_cfg,
            )
            .await
            .expect("create disposable installer container from cached alpine:3.21");

        docker
            .start_container(&created.id, None::<StartContainerOptions<String>>)
            .await
            .expect("start disposable installer container");

        let inspected = docker
            .inspect_container(&created.id, None)
            .await
            .expect("inspect running installer container");

        assert_eq!(
            inspected.state.as_ref().and_then(|s| s.running),
            Some(true),
            "installer container should be running during inspection"
        );

        let host_cfg = inspected
            .host_config
            .as_ref()
            .expect("inspected container must include host_config");

        // Security: never privileged.
        assert_ne!(host_cfg.privileged, Some(true));

        // CPU: 150% of 100_000 us period = 150_000 us quota; cpu_shares = 512.
        assert_eq!(host_cfg.cpu_period, Some(100_000));
        assert_eq!(host_cfg.cpu_quota, Some(150_000));
        assert_eq!(host_cfg.cpu_shares, Some(512));

        // RAM: 512 MiB * 1.15 default overhead = 617_401_549 B; + 128 MiB swap = 751_619_277 B.
        let expected_reservation: i64 = 512 * 1024 * 1024;
        let expected_memory: i64 = ((512.0_f64 * 1.15 * 1024.0 * 1024.0).round()) as i64;
        let expected_swap: i64 = 128 * 1024 * 1024 + expected_memory;
        assert_eq!(host_cfg.memory_reservation, Some(expected_reservation));
        assert_eq!(host_cfg.memory, Some(expected_memory));
        assert_eq!(host_cfg.memory_swap, Some(expected_swap));
        // Docker inspect omits oom_kill_disable when false (e.g. cgroup v2), returning None.
        assert_eq!(host_cfg.oom_kill_disable.unwrap_or(false), false);

        // PID: container_pid_limit (512) clamped up to INSTALLER_PID_LIMIT (4096).
        assert_eq!(host_cfg.pids_limit, Some(INSTALLER_PID_LIMIT));

        // Logging: default local driver and options.
        let log_cfg = host_cfg
            .log_config
            .as_ref()
            .expect("inspected host_config must include log_config");
        assert_eq!(log_cfg.typ.as_deref(), Some("local"));
        let expected_log_opts: HashMap<String, String> = [
            ("max-size".to_string(), "5m".to_string()),
            ("max-file".to_string(), "1".to_string()),
            ("compress".to_string(), "false".to_string()),
            ("mode".to_string(), "non-blocking".to_string()),
        ]
        .into_iter()
        .collect();
        assert_eq!(log_cfg.config.as_ref(), Some(&expected_log_opts));
    })
    .catch_unwind()
    .await;

    let _ = docker
        .remove_container(
            &container_name,
            Some(RemoveContainerOptions {
                v: true,
                link: false,
                force: true,
            }),
        )
        .await;

    if let Err(payload) = outcome {
        std::panic::resume_unwind(payload);
    }
}

#[tokio::test]
#[ignore = "requires a local Docker daemon and alpine:3.21"]
async fn installer_executes_full_production_flow_and_cleans_up() {
    let tmp = tempfile::tempdir().expect("create tempdir");
    let data_dir = tmp.path().join("data");
    let install_tmp = tmp.path().join("install-tmp");
    let log_dir = tmp.path().join("logs");

    let mut app_cfg = Configuration::default();
    app_cfg.docker.installer_limits.memory = 512;
    app_cfg.docker.installer_limits.cpu = 150;
    app_cfg.docker.container_pid_limit = 512;
    app_cfg.docker.cpu_period = 100_000;
    app_cfg.docker.log_config = DockerLogConfig::default();

    let mut server_cfg = ServerConfiguration::default();
    server_cfg.uuid = Uuid::new_v4().hyphenated().to_string();
    server_cfg.build.memory_limit = 256;
    server_cfg.build.cpu_limit = 50;

    let bus = EventBus::new(64);
    let mut rx = bus.subscribe();
    let server = Arc::new(Server::new(server_cfg, &data_dir, bus).expect("create server"));
    let container_name = format!("{}_installer", server.id());

    let script = InstallationScript {
        container_image: "alpine:3.21".to_string(),
        entrypoint: "/bin/sh".to_string(),
        script: "#!/bin/sh\nset -eu\necho 'installer-stdout-line'\necho 'installer-stderr-line' >&2\nprintf 'installed-ok\\n' > /mnt/server/installed.txt\n".to_string(),
    };

    let inst_cfg = InstallerConfig {
        docker_socket: String::new(),
        tmp_directory: install_tmp.clone(),
        log_directory: log_dir.clone(),
        network_mode: "none".to_string(),
        dns: Vec::new(),
        tmpfs_size_mb: 16,
        userns_mode: String::new(),
        timezone: "UTC".to_string(),
        registry_auth: None,
    };

    let mut opts = InstallerOptions::from_config(&app_cfg, CancellationToken::new());
    // Never write to host cgroups or perform external image pulls during the test.
    opts.cpu_burst.enabled = false;
    opts.pull_timeout = Duration::ZERO;

    let notified_while_installing = Arc::new(AtomicBool::new(false));
    let notified_flag = Arc::clone(&notified_while_installing);
    let srv_for_notify = Arc::clone(&server);

    let docker = Docker::connect_with_local_defaults().expect("connect to local docker");

    let outcome = AssertUnwindSafe(async {
        let installer = Installer::new(Arc::clone(&server), false);
        installer
            .execute_in_docker_with_options(&script, &inst_cfg, opts, move |ok| {
                let notified_flag = Arc::clone(&notified_flag);
                let srv_for_notify = Arc::clone(&srv_for_notify);
                async move {
                    assert!(ok, "installer should report success to on_before_complete");
                    notified_flag.store(srv_for_notify.is_installing(), Ordering::SeqCst);
                }
            })
            .await
            .expect("full production installer execution should succeed");

        assert!(
            notified_while_installing.load(Ordering::SeqCst),
            "on_before_complete must run while server.is_installing() is still true"
        );
        assert!(!server.is_installing(), "server must unlock after install");
        assert_eq!(server.state(), ProcessState::Offline);

        // Verify script outcome on /mnt/server.
        let marker = std::fs::read_to_string(data_dir.join("installed.txt"))
            .expect("script should write /mnt/server/installed.txt");
        assert_eq!(marker.trim(), "installed-ok");

        // Verify saved install log.
        let log_path = log_dir.join("install").join(format!("{}.log", server.id()));
        let saved_log = std::fs::read_to_string(&log_path).expect("install log should be saved");
        assert!(saved_log.contains("Pterodactyl Server Installation Log"));
        assert!(saved_log.contains("Container Image:      alpine:3.21"));
        assert!(saved_log.contains("installer-stdout-line"));

        // Verify streamed events.
        let mut saw_started = false;
        let mut saw_completed = false;
        let mut outputs = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            match ev {
                ServerEvent::InstallStarted(_) => saw_started = true,
                ServerEvent::InstallOutput(line) => outputs.push(line),
                ServerEvent::InstallCompleted(_) => saw_completed = true,
                _ => {}
            }
        }
        assert!(saw_started, "expected InstallStarted event");
        assert!(saw_completed, "expected InstallCompleted event");
        assert!(
            outputs.iter().any(|l| l.contains("installer-stdout-line")),
            "expected stdout line in InstallOutput, got {outputs:?}"
        );
        assert!(
            outputs.iter().any(|l| l.contains("installer-stderr-line")),
            "expected stderr line in InstallOutput, got {outputs:?}"
        );

        // Verify cleanup of temp script directory and disposable container.
        assert!(
            !install_tmp.join(server.id()).exists(),
            "temporary install script directory should be removed"
        );
        let inspect_res = docker.inspect_container(&container_name, None).await;
        assert!(
            matches!(
                inspect_res,
                Err(BollardError::DockerResponseServerError {
                    status_code: 404,
                    ..
                })
            ),
            "disposable installer container {container_name} should be removed, got {inspect_res:?}"
        );
    })
    .catch_unwind()
    .await;

    let _ = docker
        .remove_container(
            &container_name,
            Some(RemoveContainerOptions {
                v: true,
                link: false,
                force: true,
            }),
        )
        .await;

    if let Err(payload) = outcome {
        std::panic::resume_unwind(payload);
    }
}

#[test]
fn write_cgroup_cpu_burst_writes_v2_and_v1_files_in_tempdir() {
    let tmp = tempfile::tempdir().expect("create tempdir");

    // cgroup v2: 0::/system.slice/docker-test.scope -> <root>/system.slice/docker-test.scope/cpu.max.burst
    let v2_dir = tmp.path().join("system.slice/docker-test.scope");
    std::fs::create_dir_all(&v2_dir).expect("create v2 cgroup dir");
    let v2_file = v2_dir.join("cpu.max.burst");
    std::fs::write(&v2_file, "").expect("seed v2 burst file");

    let written_v2 = write_cgroup_cpu_burst(
        tmp.path(),
        "0::/system.slice/docker-test.scope\n",
        200_000,
        &CpuBurstConfig {
            enabled: true,
            percent: 50,
        },
    );
    assert_eq!(written_v2.as_deref(), Some(v2_file.as_path()));
    assert_eq!(std::fs::read_to_string(&v2_file).unwrap(), "100000");

    // cgroup v1: 5:cpu,cpuacct:/docker/abc -> <root>/cpu/docker/abc/cpu.cfs_burst_us (clamped to 100%)
    let v1_dir = tmp.path().join("cpu/docker/abc");
    std::fs::create_dir_all(&v1_dir).expect("create v1 cgroup dir");
    let v1_file = v1_dir.join("cpu.cfs_burst_us");
    std::fs::write(&v1_file, "").expect("seed v1 burst file");

    let written_v1 = write_cgroup_cpu_burst(
        tmp.path(),
        "5:cpu,cpuacct:/docker/abc\n",
        150_000,
        &CpuBurstConfig {
            enabled: true,
            percent: 150,
        },
    );
    assert_eq!(written_v1.as_deref(), Some(v1_file.as_path()));
    assert_eq!(std::fs::read_to_string(&v1_file).unwrap(), "150000");

    // Disabled / zero quota / missing target must not write.
    assert_eq!(
        write_cgroup_cpu_burst(
            tmp.path(),
            "0::/system.slice/docker-test.scope\n",
            200_000,
            &CpuBurstConfig {
                enabled: false,
                percent: 50,
            },
        ),
        None
    );
    assert_eq!(std::fs::read_to_string(&v2_file).unwrap(), "100000");
    assert_eq!(
        write_cgroup_cpu_burst(
            tmp.path(),
            "0::/system.slice/docker-test.scope\n",
            0,
            &CpuBurstConfig {
                enabled: true,
                percent: 50,
            },
        ),
        None
    );
    assert_eq!(std::fs::read_to_string(&v2_file).unwrap(), "100000");
    assert_eq!(
        write_cgroup_cpu_burst(
            tmp.path(),
            "0::/system.slice/does-not-exist\n",
            200_000,
            &CpuBurstConfig {
                enabled: true,
                percent: 50,
            },
        ),
        None
    );

    // Enabled with positive quota and percent=0 writes "0" to clear previous non-zero burst.
    let cleared_v2 = write_cgroup_cpu_burst(
        tmp.path(),
        "0::/system.slice/docker-test.scope\n",
        200_000,
        &CpuBurstConfig {
            enabled: true,
            percent: 0,
        },
    );
    assert_eq!(cleared_v2.as_deref(), Some(v2_file.as_path()));
    assert_eq!(std::fs::read_to_string(&v2_file).unwrap(), "0");

    // Enabled with positive quota and rounded-to-zero burst writes "0" to clear previous non-zero burst.
    let cleared_v1 = write_cgroup_cpu_burst(
        tmp.path(),
        "5:cpu,cpuacct:/docker/abc\n",
        50,
        &CpuBurstConfig {
            enabled: true,
            percent: 1,
        },
    );
    assert_eq!(cleared_v1.as_deref(), Some(v1_file.as_path()));
    assert_eq!(std::fs::read_to_string(&v1_file).unwrap(), "0");
}
