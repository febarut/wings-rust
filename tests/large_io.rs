#![cfg(target_os = "linux")]

use std::fs::{self, File};
use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use axum::body::Body;
use axum::extract::{Path as AxumPath, Query, State as AxumState};
use axum::http::{StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use bytes::Bytes;
use futures_util::StreamExt;
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::sync::RwLock;
use uuid::Uuid;
use walkdir::WalkDir;

use wings::config::{ApiConfig, Configuration, DockerConfig, SftpConfig, SystemConfig};
use wings::environment::{
    DockerMetadata, EnvironmentConfiguration, EnvironmentEventBus, LogCallback, ProcessEnvironment,
    ProcessState,
};
use wings::events::EventBus;
use wings::panel::PanelClient;
use wings::router::backend::WingsServerBackend;
use wings::router::build_router_with_state;
use wings::router::state::{RouterState, ServerBackend};
use wings::router::tokens::{TransferPayload, UploadPayload, boot_time_secs, sign_token};
use wings::server::backup::{BackupOptions, S3Backup};
use wings::server::configuration::ServerConfiguration;
use wings::server::filesystem::Filesystem;
use wings::server::transfer::{Transfer, archive_and_send, build_transfer_http_client};
use wings::server::{Server, ServerManager};
use wings::system::WingsError;

const CHILD_ENV: &str = "WINGS_LARGE_IO_CHILD";
const TMPDIR_ENV: &str = "WINGS_LARGE_IO_TMPDIR";

const UPLOAD_BYTES: usize = 48 * 1024 * 1024; // 48 MiB (within 32-64 MiB)
const ARCHIVE_SOURCE_BYTES: usize = 36 * 1024 * 1024; // 36 MiB (within 32-64 MiB)
const S3_PART_SIZE: u64 = 8 * 1024 * 1024; // 8 MiB per part -> 5 parts for 36 MiB
const CHUNK_SIZE: usize = 64 * 1024;

#[derive(Debug, Clone, Copy)]
struct Metrics {
    peak_rss_vmhwm_bytes: u64,
    peak_rss_sampled_bytes: u64,
    ru_maxrss_bytes: u64,
    peak_temp_disk_bytes: u64,
    final_temp_disk_bytes: u64,
}

fn read_proc_status_rss_bytes() -> (u64, u64) {
    let Ok(status) = fs::read_to_string("/proc/self/status") else {
        return (0, 0);
    };
    let mut vm_rss = 0u64;
    let mut vm_hwm = 0u64;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            vm_rss = parse_kb_field(rest);
        } else if let Some(rest) = line.strip_prefix("VmHWM:") {
            vm_hwm = parse_kb_field(rest);
        }
    }
    (vm_rss, vm_hwm)
}

fn parse_kb_field(raw: &str) -> u64 {
    raw.split_whitespace()
        .next()
        .and_then(|num| num.parse::<u64>().ok())
        .unwrap_or(0)
        .saturating_mul(1024)
}

fn read_ru_maxrss_bytes() -> u64 {
    let mut ru = std::mem::MaybeUninit::<libc::rusage>::zeroed();
    // SAFETY: `getrusage` initializes `ru` when `RUSAGE_SELF` succeeds.
    let rc = unsafe { libc::getrusage(libc::RUSAGE_SELF, ru.as_mut_ptr()) };
    if rc != 0 {
        return 0;
    }
    // SAFETY: `getrusage` returned 0.
    let ru = unsafe { ru.assume_init() };
    (ru.ru_maxrss.max(0) as u64).saturating_mul(1024)
}

fn dir_files_bytes(paths: &[PathBuf]) -> u64 {
    let mut total = 0u64;
    for root in paths {
        if !root.exists() {
            continue;
        }
        for entry in WalkDir::new(root).into_iter().flatten() {
            if entry.file_type().is_file()
                && let Ok(meta) = entry.metadata()
            {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

struct ResourceSampler {
    stop: Arc<AtomicBool>,
    peak_rss_sampled: Arc<AtomicU64>,
    peak_rss_vmhwm: Arc<AtomicU64>,
    peak_temp_disk: Arc<AtomicU64>,
    temp_paths: Vec<PathBuf>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl ResourceSampler {
    fn start(temp_paths: Vec<PathBuf>) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let peak_rss_sampled = Arc::new(AtomicU64::new(0));
        let peak_rss_vmhwm = Arc::new(AtomicU64::new(0));
        let peak_temp_disk = Arc::new(AtomicU64::new(0));

        let stop_bg = Arc::clone(&stop);
        let rss_bg = Arc::clone(&peak_rss_sampled);
        let hwm_bg = Arc::clone(&peak_rss_vmhwm);
        let disk_bg = Arc::clone(&peak_temp_disk);
        let paths_bg = temp_paths.clone();

        let handle = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                let (rss, hwm) = read_proc_status_rss_bytes();
                rss_bg.fetch_max(rss, Ordering::AcqRel);
                hwm_bg.fetch_max(hwm, Ordering::AcqRel);

                let disk = dir_files_bytes(&paths_bg);
                disk_bg.fetch_max(disk, Ordering::AcqRel);

                std::thread::sleep(Duration::from_millis(10));
            }
        });

        Self {
            stop,
            peak_rss_sampled,
            peak_rss_vmhwm,
            peak_temp_disk,
            temp_paths,
            handle: Some(handle),
        }
    }

    fn finish(mut self) -> Metrics {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        let (rss, hwm) = read_proc_status_rss_bytes();
        let peak_rss_sampled_bytes = self.peak_rss_sampled.load(Ordering::Acquire).max(rss);
        let peak_rss_vmhwm_bytes = self.peak_rss_vmhwm.load(Ordering::Acquire).max(hwm);
        let final_temp_disk_bytes = dir_files_bytes(&self.temp_paths);
        let peak_temp_disk_bytes = self
            .peak_temp_disk
            .load(Ordering::Acquire)
            .max(final_temp_disk_bytes);
        let ru_maxrss_bytes = read_ru_maxrss_bytes();

        Metrics {
            peak_rss_vmhwm_bytes,
            peak_rss_sampled_bytes,
            ru_maxrss_bytes,
            peak_temp_disk_bytes,
            final_temp_disk_bytes,
        }
    }
}

fn to_mib(bytes: u64) -> f64 {
    bytes as f64 / (1024.0 * 1024.0)
}

fn print_metrics(label: &str, payload_bytes: u64, m: Metrics) {
    println!(
        "[large_io::{label}] payload_bytes={payload_bytes} ({:.2} MiB)",
        to_mib(payload_bytes)
    );
    println!(
        "[large_io::{label}] peak_rss_vmhwm_bytes={} ({:.2} MiB) peak_rss_sampled_bytes={} ({:.2} MiB) ru_maxrss_bytes={} ({:.2} MiB)",
        m.peak_rss_vmhwm_bytes,
        to_mib(m.peak_rss_vmhwm_bytes),
        m.peak_rss_sampled_bytes,
        to_mib(m.peak_rss_sampled_bytes),
        m.ru_maxrss_bytes,
        to_mib(m.ru_maxrss_bytes),
    );
    println!(
        "[large_io::{label}] peak_temp_disk_bytes={} ({:.2} MiB) final_temp_disk_bytes={} ({:.2} MiB)",
        m.peak_temp_disk_bytes,
        to_mib(m.peak_temp_disk_bytes),
        m.final_temp_disk_bytes,
        to_mib(m.final_temp_disk_bytes),
    );
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn next_xorshift64(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

fn fill_deterministic_chunk(buf: &mut [u8], state: &mut u64) {
    let mut i = 0;
    while i + 8 <= buf.len() {
        let v = next_xorshift64(state).to_le_bytes();
        buf[i..i + 8].copy_from_slice(&v);
        i += 8;
    }
    if i < buf.len() {
        let v = next_xorshift64(state).to_le_bytes();
        let rem = buf.len() - i;
        buf[i..].copy_from_slice(&v[..rem]);
    }
}

fn write_deterministic_file(path: &Path, total_bytes: usize, seed: u64) -> [u8; 32] {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    let mut file = File::create(path).expect("create data file");
    let mut hasher = Sha256::new();
    let mut state = seed;
    let mut buf = vec![0u8; CHUNK_SIZE];
    let mut remaining = total_bytes;
    while remaining > 0 {
        let n = remaining.min(CHUNK_SIZE);
        fill_deterministic_chunk(&mut buf[..n], &mut state);
        file.write_all(&buf[..n]).expect("write data chunk");
        hasher.update(&buf[..n]);
        remaining -= n;
    }
    file.flush().expect("flush data file");
    hasher.finalize().into()
}

fn sha256_file(path: &Path) -> (u64, [u8; 32]) {
    let file = File::open(path).expect("open file for sha256");
    let mut reader = BufReader::with_capacity(CHUNK_SIZE, file);
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; CHUNK_SIZE];
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut buf).expect("read file for sha256");
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    (total, hasher.finalize().into())
}

fn run_isolated_in_subprocess(test_name: &str, child_fn: fn(&Path)) {
    if std::env::var_os(CHILD_ENV).is_some() {
        let base = std::env::var_os(TMPDIR_ENV)
            .map(PathBuf::from)
            .expect("child process missing WINGS_LARGE_IO_TMPDIR");
        child_fn(&base);
        return;
    }

    let tmp = TempDir::new().expect("create isolated TempDir");
    let os_tmp = tmp.path().join("os_tmp");
    fs::create_dir_all(&os_tmp).expect("create isolated os_tmp");

    let exe = std::env::current_exe().expect("resolve current test binary");
    let output = Command::new(exe)
        .args(["--exact", test_name, "--ignored", "--nocapture"])
        .env(CHILD_ENV, "1")
        .env(TMPDIR_ENV, tmp.path())
        .env("TMPDIR", &os_tmp)
        .output()
        .expect("spawn isolated test subprocess");

    print!("{}", String::from_utf8_lossy(&output.stdout));
    eprint!("{}", String::from_utf8_lossy(&output.stderr));
    assert!(
        output.status.success(),
        "isolated subprocess for {test_name} failed with status {:?}",
        output.status
    );
}

fn build_test_config(base: &Path, remote_url: &str, token: &str) -> Configuration {
    let mut cfg = Configuration {
        token_id: "test-id".to_string(),
        token: token.to_string(),
        api: ApiConfig {
            host: "127.0.0.1".to_string(),
            port: 8080,
            upload_limit: 100,
            ..Default::default()
        },
        system: SystemConfig {
            root_directory: base.to_path_buf(),
            log_directory: base.join("logs"),
            data: base.join("volumes"),
            archive_directory: base.join("archives"),
            backup_directory: base.join("backups"),
            sftp: SftpConfig::default(),
            ..Default::default()
        },
        docker: DockerConfig::default(),
        remote: remote_url.to_string(),
        ..Default::default()
    };
    cfg.system.machine_id.directory = base.join("machine-id");
    cfg.system.machine_id.enable = false;
    fs::create_dir_all(&cfg.system.data).expect("create volumes dir");
    fs::create_dir_all(&cfg.system.backup_directory).expect("create backup dir");
    fs::create_dir_all(&cfg.system.archive_directory).expect("create archive dir");
    cfg
}

struct NoopProcessEnv {
    cfg: EnvironmentConfiguration,
    events: EnvironmentEventBus,
    state: std::sync::Mutex<ProcessState>,
}

impl NoopProcessEnv {
    fn new() -> Self {
        Self {
            cfg: EnvironmentConfiguration::default(),
            events: EnvironmentEventBus::new(16),
            state: std::sync::Mutex::new(ProcessState::Offline),
        }
    }
}

#[async_trait]
impl ProcessEnvironment for NoopProcessEnv {
    fn env_type(&self) -> &str {
        "noop"
    }

    fn config(&self) -> &EnvironmentConfiguration {
        &self.cfg
    }

    fn update_metadata(&self, _metadata: DockerMetadata) {}

    fn events(&self) -> &EnvironmentEventBus {
        &self.events
    }

    async fn exists(&self) -> Result<bool, WingsError> {
        Ok(true)
    }

    async fn is_running(&self) -> Result<bool, WingsError> {
        Ok(false)
    }

    async fn in_situ_update(&self) -> Result<(), WingsError> {
        Ok(())
    }

    async fn on_before_start(&self) -> Result<(), WingsError> {
        Ok(())
    }

    async fn start(&self) -> Result<(), WingsError> {
        Ok(())
    }

    async fn stop(&self) -> Result<(), WingsError> {
        Ok(())
    }

    async fn wait_for_stop(&self, _duration: Duration, _terminate: bool) -> Result<(), WingsError> {
        Ok(())
    }

    async fn terminate(&self, _signal: &str) -> Result<(), WingsError> {
        Ok(())
    }

    async fn destroy(&self) -> Result<(), WingsError> {
        Ok(())
    }

    async fn exit_state(&self) -> Result<(u32, bool), WingsError> {
        Ok((0, false))
    }

    async fn create(&self) -> Result<(), WingsError> {
        Ok(())
    }

    async fn attach(&self) -> Result<(), WingsError> {
        Ok(())
    }

    async fn send_command(&self, _cmd: &str) -> Result<(), WingsError> {
        Ok(())
    }

    async fn read_log(&self, _lines: usize) -> Result<Vec<String>, WingsError> {
        Ok(Vec::new())
    }

    fn state(&self) -> ProcessState {
        *self.state.lock().expect("state lock")
    }

    fn set_state(&self, state: ProcessState) {
        *self.state.lock().expect("state lock") = state;
    }

    async fn uptime(&self) -> Result<i64, WingsError> {
        Ok(0)
    }

    fn set_log_callback(&self, _cb: Option<LogCallback>) {}
}

#[test]
#[ignore = "opt-in Linux large I/O measurement (run with --ignored --nocapture)"]
fn large_io_http_upload() {
    run_isolated_in_subprocess("large_io_http_upload", run_http_upload_child);
}

fn run_http_upload_child(base: &Path) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("build tokio runtime");

    rt.block_on(async move {
        let os_tmp = base.join("os_tmp");
        let token_secret = "large-io-upload-secret";
        let cfg = build_test_config(base, "http://127.0.0.1:1", token_secret);
        let srv_uuid = Uuid::new_v4().to_string();
        let srv_root = cfg.system.data.join(&srv_uuid);

        let mut scfg = ServerConfiguration::default();
        scfg.uuid = srv_uuid.clone();
        scfg.build.disk_space = 512;

        let manager = Arc::new(ServerManager::new(EventBus::new(64)));
        let server = Arc::new(Server::new(scfg, &srv_root, EventBus::new(64)).expect("new server"));
        assert!(manager.add_if_missing(server).await);

        let cfg_lock = Arc::new(RwLock::new(cfg.clone()));
        let backend = Arc::new(WingsServerBackend::new(
            Arc::clone(&manager),
            cfg_lock,
            PanelClient::new("http://127.0.0.1:1", "test-id", token_secret),
            None,
        ));
        let state = RouterState::new(cfg, backend);
        let app = build_router_with_state(state);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local_addr");
        tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve router");
        });

        let now = now_secs();
        let iat = boot_time_secs().max(now + 2);
        let payload = UploadPayload {
            jti: Uuid::new_v4().to_string(),
            iat: Some(iat),
            exp: Some(iat + 600),
            scope: "file-upload".to_string(),
            server_uuid: srv_uuid.clone(),
            user_uuid: Uuid::new_v4().to_string(),
            unique_id: Uuid::new_v4().to_string(),
        };
        let jwt = sign_token(&payload, token_secret).expect("sign upload jwt");

        let boundary = format!("----wings-large-io-{}", Uuid::new_v4().simple());
        let header_part = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"files\"; filename=\"upload.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n"
        );
        let footer_part = format!("\r\n--{boundary}--\r\n");

        // Compute expected SHA-256 of the streamed payload without buffering 48 MiB in RAM.
        let seed = 0x9E37_79B9_7F4A_7C15_u64;
        let expected_sha: [u8; 32] = {
            let mut hasher = Sha256::new();
            let mut state = seed;
            let mut buf = vec![0u8; CHUNK_SIZE];
            let mut rem = UPLOAD_BYTES;
            while rem > 0 {
                let n = rem.min(CHUNK_SIZE);
                fill_deterministic_chunk(&mut buf[..n], &mut state);
                hasher.update(&buf[..n]);
                rem -= n;
            }
            hasher.finalize().into()
        };

        let sampler = ResourceSampler::start(vec![os_tmp.clone()]);

        enum StreamPhase {
            Header,
            Body { remaining: usize, prng: u64 },
            Footer,
            Done,
        }

        let body_stream = futures_util::stream::unfold(
            StreamPhase::Header,
            move |phase| {
                let header_part = header_part.clone();
                let footer_part = footer_part.clone();
                async move {
                    match phase {
                        StreamPhase::Header => Some((
                            Ok::<Bytes, std::io::Error>(Bytes::from(header_part)),
                            StreamPhase::Body {
                                remaining: UPLOAD_BYTES,
                                prng: seed,
                            },
                        )),
                        StreamPhase::Body {
                            remaining,
                            mut prng,
                        } => {
                            if remaining == 0 {
                                Some((
                                    Ok(Bytes::from(footer_part)),
                                    StreamPhase::Done,
                                ))
                            } else {
                                let n = remaining.min(CHUNK_SIZE);
                                let mut buf = vec![0u8; n];
                                fill_deterministic_chunk(&mut buf, &mut prng);
                                let next_rem = remaining - n;
                                let next_phase = if next_rem == 0 {
                                    StreamPhase::Footer
                                } else {
                                    StreamPhase::Body {
                                        remaining: next_rem,
                                        prng,
                                    }
                                };
                                Some((Ok(Bytes::from(buf)), next_phase))
                            }
                        }
                        StreamPhase::Footer => {
                            Some((Ok(Bytes::from(footer_part)), StreamPhase::Done))
                        }
                        StreamPhase::Done => None,
                    }
                }
            },
        );

        let client = reqwest::Client::new();
        let url = format!("http://{addr}/upload/file?token={jwt}&directory=/");
        let resp = client
            .post(url)
            .header(
                reqwest::header::CONTENT_TYPE,
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(reqwest::Body::wrap_stream(body_stream))
            .send()
            .await
            .expect("send upload request");
        assert_eq!(resp.status(), StatusCode::OK);

        let metrics = sampler.finish();
        print_metrics("http_upload", UPLOAD_BYTES as u64, metrics);

        let uploaded_path = srv_root.join("upload.bin");
        let (actual_len, actual_sha) = sha256_file(&uploaded_path);
        assert_eq!(actual_len, UPLOAD_BYTES as u64, "uploaded byte size mismatch");
        assert_eq!(actual_sha, expected_sha, "uploaded SHA-256 mismatch");
    });
}

#[derive(Deserialize)]
struct BackupUrlsQuery {
    size: u64,
}

#[derive(Clone)]
struct MockS3State {
    received_parts: Arc<Mutex<Vec<(usize, u64)>>>,
}

#[test]
#[ignore = "opt-in Linux large I/O measurement (run with --ignored --nocapture)"]
fn large_io_s3_multipart() {
    run_isolated_in_subprocess("large_io_s3_multipart", run_s3_multipart_child);
}

fn run_s3_multipart_child(base: &Path) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("build tokio runtime");

    rt.block_on(async move {
        let os_tmp = base.join("os_tmp");
        let backup_dir = base.join("backups");
        let srv_root = base.join("volumes").join("s3-src");
        fs::create_dir_all(&backup_dir).expect("create backup_dir");
        fs::create_dir_all(&srv_root).expect("create srv_root");

        let source_file = srv_root.join("world/region.bin");
        let _source_sha = write_deterministic_file(&source_file, ARCHIVE_SOURCE_BYTES, 0xA1B2_C3D4_E5F6_0718);

        let s3_state = MockS3State {
            received_parts: Arc::new(Mutex::new(Vec::new())),
        };
        let s3_app = Router::new()
            .route(
                "/s3/part/{part_num}",
                put(
                    |AxumState(st): AxumState<MockS3State>,
                     AxumPath(part_num): AxumPath<usize>,
                     body: Body| async move {
                        let mut stream = body.into_data_stream();
                        let mut bytes_seen = 0u64;
                        while let Some(chunk) = stream.next().await {
                            let chunk = chunk.expect("read s3 part chunk");
                            bytes_seen += chunk.len() as u64;
                        }
                        st.received_parts.lock().expect("parts lock").push((part_num, bytes_seen));
                        (
                            StatusCode::OK,
                            [(header::ETAG, format!("\"etag-{part_num}\""))],
                        )
                            .into_response()
                    },
                ),
            )
            .with_state(s3_state.clone());

        let s3_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind s3 mock");
        let s3_addr = s3_listener.local_addr().expect("s3 local_addr");
        tokio::spawn(async move {
            axum::serve(s3_listener, s3_app).await.expect("serve s3 mock");
        });

        let panel_app = Router::new().route(
            "/api/remote/backups/{backup_uuid}",
            get(move |Query(q): Query<BackupUrlsQuery>| async move {
                let num_parts = q.size.div_ceil(S3_PART_SIZE).max(1) as usize;
                let parts: Vec<String> = (1..=num_parts)
                    .map(|n| format!("http://{s3_addr}/s3/part/{n}"))
                    .collect();
                Json(json!({
                    "parts": parts,
                    "part_size": S3_PART_SIZE as i64,
                }))
            }),
        );

        let panel_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind panel mock");
        let panel_addr = panel_listener.local_addr().expect("panel local_addr");
        tokio::spawn(async move {
            axum::serve(panel_listener, panel_app)
                .await
                .expect("serve panel mock");
        });

        let fs_view = Arc::new(Filesystem::new(&srv_root, 512 * 1024 * 1024, &[]).expect("fs"));
        let panel = PanelClient::new(format!("http://{panel_addr}"), "id", "secret");
        let backup_uuid = Uuid::new_v4().to_string();
        let s3 = S3Backup::new(&backup_uuid, "", &backup_dir);
        let opts = BackupOptions {
            write_limit_bytes_per_sec: 0,
            compression_level: "best_speed".to_string(),
            cancel: None,
        };

        let sampler = ResourceSampler::start(vec![os_tmp.clone(), backup_dir.clone()]);
        let details = s3
            .generate_with_options(fs_view, &panel, None, "", opts)
            .await
            .expect("s3 multipart backup");
        let metrics = sampler.finish();

        print_metrics("s3_multipart", details.size, metrics);

        assert!(
            details.size >= 32 * 1024 * 1024 && details.size <= 64 * 1024 * 1024,
            "archive size {} not in 32-64 MiB range",
            details.size
        );
        assert!(
            details.parts.len() >= 4,
            "expected multipart upload (>= 4 parts), got {}",
            details.parts.len()
        );
        let received = s3_state.received_parts.lock().expect("parts lock");
        let total_received: u64 = received.iter().map(|(_, n)| *n).sum();
        assert_eq!(total_received, details.size, "S3 received bytes mismatch");
        assert_eq!(
            metrics.final_temp_disk_bytes, 0,
            "temporary archive must be removed after S3 upload"
        );
        assert!(
            metrics.peak_temp_disk_bytes >= details.size,
            "expected peak_temp_disk_bytes ({}) >= archive size ({})",
            metrics.peak_temp_disk_bytes,
            details.size
        );
    });
}

#[test]
#[ignore = "opt-in Linux large I/O measurement (run with --ignored --nocapture)"]
fn large_io_transfer_streaming() {
    run_isolated_in_subprocess("large_io_transfer_streaming", run_transfer_streaming_child);
}

fn run_transfer_streaming_child(base: &Path) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("build tokio runtime");

    rt.block_on(async move {
        let os_tmp = base.join("os_tmp");
        let src_dir = base.join("src");
        let dst_dir = base.join("dst");
        fs::create_dir_all(&src_dir).expect("create src dir");
        fs::create_dir_all(&dst_dir).expect("create dst dir");

        let src_uuid = Uuid::new_v4().to_string();
        let dst_uuid = Uuid::new_v4().to_string();
        let src_root = src_dir.join(&src_uuid);

        let mut src_scfg = ServerConfiguration::default();
        src_scfg.uuid = src_uuid.clone();
        src_scfg.build.disk_space = 512;
        let src_bus = EventBus::new(64);
        let src_server = Server::new(src_scfg, &src_root, src_bus.clone()).expect("src server");

        let expected_sha = write_deterministic_file(
            &src_root.join("world/region.bin"),
            ARCHIVE_SOURCE_BYTES,
            0x0F1E_2D3C_4B5A_6978,
        );

        let transfer_reports: Arc<Mutex<Vec<(String, bool)>>> = Arc::new(Mutex::new(Vec::new()));
        let reports_ok = Arc::clone(&transfer_reports);
        let reports_fail = Arc::clone(&transfer_reports);

        let panel_app = Router::new()
            .route(
                "/api/remote/servers/{id}",
                get(|AxumPath(id): AxumPath<String>| async move {
                    Json(json!({
                        "settings": { "uuid": id, "build": { "disk_space": 512 } },
                        "process_configuration": { "startup": { "done": [] } }
                    }))
                }),
            )
            .route(
                "/api/remote/servers/{id}/transfer/success",
                post(move |AxumPath(id): AxumPath<String>| {
                    let reports_ok = Arc::clone(&reports_ok);
                    async move {
                        reports_ok.lock().expect("reports lock").push((id, true));
                        StatusCode::NO_CONTENT
                    }
                }),
            )
            .route(
                "/api/remote/servers/{id}/transfer/failure",
                post(move |AxumPath(id): AxumPath<String>| {
                    let reports_fail = Arc::clone(&reports_fail);
                    async move {
                        reports_fail.lock().expect("reports lock").push((id, false));
                        StatusCode::NO_CONTENT
                    }
                }),
            );

        let panel_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind panel mock");
        let panel_addr = panel_listener.local_addr().expect("panel local_addr");
        tokio::spawn(async move {
            axum::serve(panel_listener, panel_app)
                .await
                .expect("serve panel mock");
        });

        let token_secret = "large-io-transfer-secret";
        let dst_cfg = build_test_config(&dst_dir, &format!("http://{panel_addr}"), token_secret);
        let dst_manager = Arc::new(ServerManager::new(EventBus::new(64)));
        let dst_backend = Arc::new(WingsServerBackend::new(
            dst_manager,
            Arc::new(RwLock::new(dst_cfg.clone())),
            PanelClient::new(format!("http://{panel_addr}"), "test-id", token_secret),
            None,
        ));
        dst_backend
            .register_environment(&dst_uuid, Arc::new(NoopProcessEnv::new()))
            .await;

        let dst_state = RouterState::new(dst_cfg.clone(), dst_backend.clone());
        let dst_app = build_router_with_state(dst_state);

        let dst_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind dst router");
        let dst_addr = dst_listener.local_addr().expect("dst local_addr");
        tokio::spawn(async move {
            axum::serve(dst_listener, dst_app)
                .await
                .expect("serve dst router");
        });

        let now = now_secs();
        let iat = boot_time_secs().max(now + 2);
        let jwt = sign_token(
            &TransferPayload {
                sub: dst_uuid.clone(),
                iat: Some(iat),
                exp: Some(iat + 600),
                scope: "transfer".to_string(),
            },
            token_secret,
        )
        .expect("sign transfer jwt");

        let transfer = Transfer::new(&src_uuid, src_bus);
        let http = build_transfer_http_client();
        let target_url = format!("http://{dst_addr}/api/transfers");

        // Sample OS TMPDIR to verify zero-/tmp streaming during transfer.
        let sampler = ResourceSampler::start(vec![os_tmp.clone()]);
        archive_and_send(
            &src_server,
            &target_url,
            &format!("Bearer {jwt}"),
            &http,
            &transfer,
        )
        .await
        .expect("archive_and_send transfer");
        let metrics = sampler.finish();

        print_metrics("transfer_streaming", ARCHIVE_SOURCE_BYTES as u64, metrics);

        assert!(
            dst_backend.server_exists(&dst_uuid).await,
            "destination server must exist after transfer"
        );
        let dst_file = dst_cfg.system.data.join(&dst_uuid).join("world/region.bin");
        let (dst_len, dst_sha) = sha256_file(&dst_file);
        assert_eq!(
            dst_len, ARCHIVE_SOURCE_BYTES as u64,
            "transferred byte size mismatch"
        );
        assert_eq!(dst_sha, expected_sha, "transferred SHA-256 mismatch");
        assert_eq!(
            metrics.peak_temp_disk_bytes, 0,
            "transfer streaming should not write to OS TMPDIR"
        );
        let reports = transfer_reports.lock().expect("reports lock");
        assert_eq!(reports.as_slice(), &[(dst_uuid, true)]);
    });
}
