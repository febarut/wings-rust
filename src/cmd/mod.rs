//! CLI entrypoint, subcommands, logging, boot/shutdown lifecycle, and activity crons
//! (mirrors Pterodactyl Wings `cmd/` and `internal/cron/`).

use std::collections::HashMap;
use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, Read, Seek, SeekFrom, Write as _};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{Datelike, Utc};
use clap::{Args, Parser, Subcommand};
use serde::Deserialize;
use tokio::sync::{RwLock as AsyncRwLock, Semaphore};
use tokio_util::sync::CancellationToken;
use tracing_subscriber::fmt::writer::{MakeWriter, MakeWriterExt};
use tracing_subscriber::EnvFilter;

use crate::config::{self, Configuration};
use crate::database::{
    self, Activity, Database, MAX_STORED_ACTIVITY_GLOBAL, MAX_STORED_ACTIVITY_PER_SERVER,
};
use crate::events::EventBus;
use crate::panel::{self, PanelClient};
use crate::router;
use crate::router::backend::WingsServerBackend;
use crate::router::state::{RouterState, ServerBackend};
use crate::router::websocket::{self, WsActivityEvent};
use crate::server::configuration::{ProcessConfiguration, ServerConfiguration};
use crate::server::{Server, ServerManager};
use crate::sftp::auth::PanelSftpAuthProvider;
use crate::sftp::server::SftpServer;
use crate::system::{self, WingsError};

#[cfg(target_os = "linux")]
mod profiling;

#[cfg(target_os = "linux")]
pub use profiling::record_thread_start;

#[cfg(target_os = "linux")]
pub(crate) use profiling::measure_wait;

#[cfg(not(target_os = "linux"))]
pub(crate) fn measure_wait<F: std::future::Future>(_: &'static str, future: F) -> F {
    future
}

pub const DEFAULT_HASTEBIN_URL: &str = "https://ptero.co";
pub const DEFAULT_LOG_LINES: usize = 200;

/// Largest configuration response read from the Panel during `wings configure` (1 MiB).
pub const MAX_CONFIGURATION_RESPONSE_SIZE: usize = 1 << 20;

/// Largest response read from Hastebin during `wings diagnostics` upload (1 MiB).
pub const MAX_HASTEBIN_RESPONSE_SIZE: usize = 1 << 20;

/// Maximum batches delivered per activity or SFTP cron run (matching Go `maxBatchesPerRun`).
pub const MAX_BATCHES_PER_RUN: usize = 50;

/// Maximum files merged into a single SFTP activity event (matching Go `maxFilesPerEvent`).
pub const MAX_FILES_PER_SFTP_EVENT: usize = 500;

/// Approximate maximum bytes per SFTP activity delivery request (4 MiB, matching Go `maxRequestBytes`).
pub const MAX_SFTP_REQUEST_BYTES: usize = 4 << 20;

#[derive(Debug, Parser)]
#[command(
    name = "wings",
    version = system::VERSION,
    about = "Runs the API server allowing programmatic control of game servers for Pterodactyl Panel."
)]
pub struct Cli {
    /// Path to configuration YAML file.
    #[arg(long, global = true, default_value = config::DEFAULT_CONFIG_PATH)]
    pub config: PathBuf,

    /// Enable debug logging.
    #[arg(long, global = true, default_value_t = false)]
    pub debug: bool,

    /// Automatically generate and manage TLS certificates via Let's Encrypt.
    #[arg(long, default_value_t = false)]
    pub auto_tls: bool,

    /// FQDN for the generated SSL certificate when --auto-tls is set.
    #[arg(long, default_value = "")]
    pub tls_hostname: String,

    /// Ignore TLS certificate verification errors when executing Panel API calls.
    #[arg(long, default_value_t = false)]
    pub ignore_certificate_errors: bool,

    /// Serve CPU profiles on the loopback interface.
    #[cfg(target_os = "linux")]
    #[arg(long)]
    pub pprof: bool,

    #[cfg(target_os = "linux")]
    #[arg(long, default_value_t = 6060)]
    pub pprof_port: u16,

    /// Sample async lock contention per N nanoseconds of waiting (0 disables sampling).
    #[cfg(target_os = "linux")]
    #[arg(long, default_value_t = 0)]
    pub pprof_block_rate: u64,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Prints the current executable version and exits.
    Version,
    /// Use a token to configure wings automatically.
    Configure(ConfigureArgs),
    /// Collect and report information about this Wings instance to assist in debugging.
    Diagnostics(DiagnosticsArgs),
}

#[derive(Debug, Clone, Args)]
pub struct ConfigureArgs {
    /// The base URL for this daemon's panel.
    #[arg(short = 'p', long = "panel-url", default_value = "")]
    pub panel_url: String,

    /// The API key to use for fetching node information.
    #[arg(short = 't', long = "token", default_value = "")]
    pub token: String,

    /// The ID of the node which will be connected to this daemon.
    #[arg(short = 'n', long = "node", default_value = "")]
    pub node: String,

    /// The path where the configuration file should be made.
    #[arg(short = 'c', long = "config-path")]
    pub config_path: Option<PathBuf>,

    /// Set to true to override an existing configuration for this node.
    #[arg(long = "override", default_value_t = false)]
    pub r#override: bool,

    /// Set to true to disable certificate checking.
    #[arg(long = "allow-insecure", default_value_t = false)]
    pub allow_insecure: bool,
}

#[derive(Debug, Clone, Args)]
pub struct DiagnosticsArgs {
    /// The URL of the hastebin instance to use.
    #[arg(long = "hastebin-url", default_value = DEFAULT_HASTEBIN_URL)]
    pub hastebin_url: String,

    /// The number of log lines to include in the report.
    #[arg(long = "log-lines", default_value_t = DEFAULT_LOG_LINES)]
    pub log_lines: usize,

    /// Include endpoints (Panel URL, bind host, SSL paths) without redaction.
    #[arg(long = "include-endpoints", default_value_t = false)]
    pub include_endpoints: bool,

    /// Include the latest Wings logs in the report.
    #[arg(long = "include-logs", default_value_t = false)]
    pub include_logs: bool,

    /// Upload the generated report to hastebin.
    #[arg(long = "upload", default_value_t = false)]
    pub upload: bool,
}

/// Parse CLI arguments and run the selected command or daemon server.
pub async fn execute() -> anyhow::Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Some(Commands::Version) => {
            println!("{}", format_version());
            Ok(())
        }
        Some(Commands::Configure(args)) => {
            let _ = init_logging(cli.debug, None);
            run_configure(args, &cli.config).await
        }
        Some(Commands::Diagnostics(args)) => {
            let _ = init_logging(cli.debug, None);
            run_diagnostics(args, &cli.config).await
        }
        None => {
            // Validate --auto-tls only on the root daemon command (matching Go rootCommand.PreRun).
            if cli.auto_tls && cli.tls_hostname.trim().is_empty() {
                anyhow::bail!(
                    "A TLS hostname must be provided when running wings with automatic TLS, e.g.:\n\n    ./wings --auto-tls --tls-hostname my.example.com"
                );
            }
            #[cfg(target_os = "linux")]
            if cli.pprof {
                profiling::serve(cli.pprof_port, cli.pprof_block_rate).await?;
            }
            run_daemon(
                cli.config,
                cli.debug,
                cli.ignore_certificate_errors,
                cli.auto_tls,
                cli.tls_hostname,
            )
            .await
        }
    }
}

pub fn format_version() -> String {
    format!(
        "wings v{}\nCopyright © 2018 - {} Dane Everitt & Contributors",
        system::VERSION,
        Utc::now().year()
    )
}

/// Reopenable literal file writer for `<log_directory>/wings.log` supporting Unix `SIGHUP`
/// logrotate rotation (matching Go `NYTimes/logrotate`).
#[derive(Clone)]
pub struct ReopenableLogFile {
    path: PathBuf,
    file: Arc<Mutex<File>>,
}

impl ReopenableLogFile {
    pub fn open(log_dir: &Path) -> io::Result<Self> {
        create_dir_mode(log_dir, 0o700)?;
        create_dir_mode(&log_dir.join("install"), 0o700)?;
        let path = log_dir.join("wings.log");
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        Ok(Self {
            path,
            file: Arc::new(Mutex::new(file)),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Reopen the underlying `<log_directory>/wings.log` file (called on Unix `SIGHUP`).
    pub fn reopen(&self) -> io::Result<()> {
        let new_file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        let mut guard = self
            .file
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = new_file;
        Ok(())
    }
}

pub struct ReopenableLogGuard {
    file: Arc<Mutex<File>>,
}

impl io::Write for ReopenableLogGuard {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut guard = self
            .file
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        let mut guard = self
            .file
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.flush()
    }
}

impl<'a> MakeWriter<'a> for ReopenableLogFile {
    type Writer = ReopenableLogGuard;

    fn make_writer(&'a self) -> Self::Writer {
        ReopenableLogGuard {
            file: Arc::clone(&self.file),
        }
    }
}

fn create_dir_mode(path: &Path, _mode: u32) -> io::Result<()> {
    std::fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(_mode));
    }
    Ok(())
}

/// Initialize tracing subscriber. Writes CLI output to `stderr` (matching Go `loggers/cli/cli.go:19`)
/// and, when `log_dir` is provided, always writes simultaneously to literal `<log_dir>/wings.log`
/// while creating `<log_dir>/install`.
fn init_logging(debug: bool, log_dir: Option<&Path>) -> Option<ReopenableLogFile> {
    let filter = if debug { "debug" } else { "info" };
    let env_filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(filter));
    if let Some(dir) = log_dir {
        match ReopenableLogFile::open(dir) {
            Ok(log_file) => {
                let writer = io::stderr.and(log_file.clone());
                let _ = tracing_subscriber::fmt()
                    .with_env_filter(env_filter)
                    .with_writer(writer)
                    .with_ansi(false)
                    .try_init();
                tracing::info!(path = %log_file.path().display(), "writing log files to disk");
                return Some(log_file);
            }
            Err(err) => {
                eprintln!(
                    "cmd/root: failed to create wings log in {}: {err}",
                    dir.display()
                );
            }
        }
    }
    let _ = tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_writer(io::stderr)
        .try_init();
    None
}

fn print_missing_config_notice() {
    eprintln!(
        "\nError: Configuration File Not Found\n\n\
         Wings was not able to locate your configuration file, and therefore is not\n\
         able to complete its boot process. Please ensure you have copied your instance\n\
         configuration file into the default location below.\n\n\
         Default Location: {}\n\n\
         This is not a bug with this software. Please do not make a bug report\n\
         for this issue, it will be closed.\n",
        config::DEFAULT_CONFIG_PATH
    );
}

async fn run_daemon(
    config_path: PathBuf,
    debug: bool,
    ignore_certificate_errors: bool,
    auto_tls: bool,
    tls_hostname: String,
) -> anyhow::Result<()> {
    router::tokens::boot_time_secs();

    let resolved_path = if config_path.is_absolute() {
        config_path
    } else {
        std::env::current_dir()?.join(&config_path)
    };

    if !resolved_path.exists() {
        print_missing_config_notice();
        anyhow::bail!("configuration file not found: {}", resolved_path.display());
    }

    let mut cfg = Configuration::from_file(&resolved_path)?;
    if debug && !cfg.debug {
        cfg.debug = true;
        cfg.debug_via_flag = true;
        config::set_debug_via_flag(true);
    }
    cfg.auto_tls = auto_tls;
    cfg.tls_hostname = tls_hostname;

    // Always log to literal <log_directory>/wings.log (matching Go cmd/root.go:484-500).
    let log_file = init_logging(cfg.debug, Some(cfg.system.log_directory.as_path()));

    tracing::info!(config_file = %resolved_path.display(), "loading configuration from file");
    if ignore_certificate_errors {
        tracing::warn!(
            "running with --ignore-certificate-errors: TLS certificate host chains and name will not be verified"
        );
    }

    // Timezone detection & validation (matching Go cmd/root.go:109-113).
    cfg.configure_timezone()?;
    tracing::info!(timezone = %cfg.system.timezone, "configured wings with system timezone");

    // Ensure system directories, system user, container passwd, and logrotate config.
    cfg.ensure_data_directories()?;
    #[cfg(target_os = "linux")]
    cfg.system.ensure_server_user()?;
    cfg.configure_passwd()?;
    tracing::info!(
        username = %cfg.system.username,
        uid = cfg.system.user.uid,
        gid = cfg.system.user.gid,
        "configured system user successfully"
    );
    cfg.enable_log_rotation()?;

    let shutdown = CancellationToken::new();

    // Spawn Unix SIGHUP listener to reopen wings.log on logrotate rotation.
    #[cfg(unix)]
    if let Some(reopenable) = log_file.clone() {
        let hup_shutdown = shutdown.clone();
        tokio::spawn(async move {
            use tokio::signal::unix::{signal, SignalKind};
            if let Ok(mut sighup) = signal(SignalKind::hangup()) {
                loop {
                    tokio::select! {
                        _ = hup_shutdown.cancelled() => break,
                        _ = sighup.recv() => {
                            if let Err(err) = reopenable.reopen() {
                                tracing::warn!(%err, "failed to reopen wings.log after SIGHUP");
                            }
                        }
                    }
                }
            }
        });
    }
    #[cfg(not(unix))]
    let _ = &log_file;

    let db = Arc::new(Database::open(cfg.system.database_path())?);

    let panel = PanelClient::with_options(
        &cfg.remote,
        cfg.effective_token_id(),
        cfg.effective_token(),
        Duration::from_secs(cfg.remote_query.timeout.max(1)),
        ignore_certificate_errors,
    )
    .with_cancel_token(shutdown.clone());

    // Fetch servers from Panel BEFORE configuring Docker; fatal on error (matching Go cmd/root.go:158-162).
    let events = EventBus::new(256);
    let manager = Arc::new(ServerManager::new(events.clone()));
    if !cfg.remote.trim().is_empty() {
        sync_servers_from_panel(&panel, &manager, &cfg).await?;
    }

    // Configure Docker network and write normalized config back to disk (matching Go cmd/root.go:164-175).
    let mut runtime = crate::environment::DockerRuntimeConfig::from(&cfg);
    let docker = crate::environment::docker::connect_docker(runtime.socket.as_deref())?;
    crate::environment::docker::configure_docker_network(&docker, &mut runtime.network).await?;
    cfg.docker.network.interface = runtime.network.interface;
    cfg.docker.network.driver = runtime.network.driver;
    cfg.docker.network.ispn = runtime.network.ispn;

    config::set_global(cfg.clone());
    if let Err(err) = cfg.write_to_disk() {
        let is_rofs = matches!(&err, WingsError::Io(io_err) if io_err.raw_os_error() == Some(30));
        if is_rofs {
            tracing::debug!(%err, "failed to write configuration to disk (read-only filesystem)");
        } else {
            tracing::error!(%err, "failed to write configuration to disk");
        }
    }

    for s in manager.all().await {
        tracing::info!(server = %s.id(), "finished loading configuration for server");
    }

    let shared_cfg = Arc::new(AsyncRwLock::new(cfg.clone()));
    let backend = Arc::new(WingsServerBackend::new(
        Arc::clone(&manager),
        Arc::clone(&shared_cfg),
        panel.clone(),
        Some(Arc::clone(&db)),
    ));

    // Wire WebSocket activity recording callback to SQLite database.
    {
        let ws_db = Arc::clone(&db);
        websocket::set_activity_callback(Some(Arc::new(move |ev: WsActivityEvent| {
            let activity = database::NewActivity::new(&ev.server_id, &ev.event)
                .with_user(if ev.user_uuid.is_empty() {
                    None
                } else {
                    Some(ev.user_uuid.clone())
                })
                .with_ip(&ev.client_ip)
                .with_metadata(ev.metadata.unwrap_or_else(|| serde_json::json!({})));
            if let Err(err) = ws_db.insert_activity(&activity) {
                tracing::warn!(server = %ev.server_id, %err, "failed to persist websocket activity");
            }
        })));
    }

    // Recover servers in parallel (4 workers, 30s timeout each, sync running/starting servers).
    recover_servers_parallel(Arc::clone(&backend), Arc::clone(&manager), &cfg).await;

    // Reset installing/restoring server states on Panel AFTER recovery (matching Go cmd/root.go:314-321).
    if !cfg.remote.trim().is_empty() {
        let reset_panel = panel.clone();
        tokio::spawn(async move {
            tracing::info!(
                "updating server states on Panel: marking installing/restoring servers as normal"
            );
            if let Err(err) = reset_panel.reset_servers_state().await {
                tracing::error!(
                    %err,
                    "failed to reset server states on Panel: some instances may be stuck in an installing/restoring state unexpectedly"
                );
            }
        });
    }

    let (http_connections, sftp_connections) = system::compute_connection_limits();
    tracing::info!(
        http = http_connections,
        sftp = sftp_connections,
        "limiting the number of open connections, raise the open file limit for Wings to allow more"
    );

    let sftp_auth = Arc::new(PanelSftpAuthProvider::new(
        panel.clone(),
        cfg.system.data.clone(),
    ));
    let mut sftp_server = SftpServer::new(sftp_auth, cfg.system.sftp.read_only)
        .with_limits(&cfg.system.sftp)
        .with_host_key_path(cfg.system.data.join(".sftp").join("id_ed25519"))
        .with_server_manager(Arc::clone(&manager))
        .with_database(Arc::clone(&db));
    sftp_server.set_max_connections(sftp_connections);
    let sftp_canceller = sftp_server.canceller();
    let sftp_addr: SocketAddr = format!(
        "{}:{}",
        cfg.system.sftp.bind_address, cfg.system.sftp.bind_port
    )
    .parse()?;

    // Bind SFTP listener synchronously so bind failures are fatal (matching Go cmd/root.go:309).
    let sftp_listener = tokio::net::TcpListener::bind(sftp_addr).await.map_err(|err| {
        tracing::error!(%err, %sftp_addr, "failed to initialize the sftp server");
        err
    })?;

    let mut state = RouterState::new(cfg.clone(), backend).with_sftp_canceller(sftp_canceller);
    state.config = Arc::clone(&shared_cfg);

    let sftp_shutdown = shutdown.clone();
    let sftp_handle = tokio::spawn(async move {
        tokio::select! {
            res = sftp_server.run_on_listener(sftp_listener) => {
                if let Err(err) = res {
                    tracing::error!(%err, "SFTP server exited with error");
                }
            }
            _ = sftp_shutdown.cancelled() => {
                tracing::info!("shutting down SFTP server");
            }
        }
    });

    // Background scheduler: periodic state persistence + dual Activity & SFTP Coalescing crons.
    let bg_shutdown = shutdown.clone();
    let bg_db = Arc::clone(&db);
    let bg_panel = panel.clone();
    let bg_manager = Arc::clone(&manager);
    let bg_cfg = cfg.clone();
    let bg_handle = tokio::spawn(async move {
        let activity_secs = bg_cfg.system.activity_send_interval.max(1);
        tracing::info!(subsystem = "cron", interval_secs = activity_secs, "starting cron processes");
        let mut activity_tick = tokio::time::interval(Duration::from_secs(activity_secs));
        let mut state_tick = tokio::time::interval(Duration::from_secs(60));
        // Skip immediate zero-delay ticks so crons run on the configured cadence.
        activity_tick.tick().await;
        state_tick.tick().await;

        let activity_busy = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let sftp_busy = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let batch_size = bg_cfg.system.activity_send_count;

        loop {
            tokio::select! {
                _ = bg_shutdown.cancelled() => break,
                _ = activity_tick.tick() => {
                    if !bg_cfg.remote.trim().is_empty() {
                        if activity_busy.compare_exchange(
                            false,
                            true,
                            std::sync::atomic::Ordering::AcqRel,
                            std::sync::atomic::Ordering::Acquire,
                        ).is_ok() {
                            let db_c = Arc::clone(&bg_db);
                            let panel_c = bg_panel.clone();
                            let busy_c = Arc::clone(&activity_busy);
                            tokio::spawn(async move {
                                tracing::debug!(subsystem = "cron", cron = "activity", "sending internal activity events to Panel");
                                if let Err(err) = run_activity_cron(&db_c, &panel_c, batch_size).await {
                                    tracing::error!(subsystem = "cron", cron = "activity", %err, "activity process failed to execute");
                                }
                                busy_c.store(false, std::sync::atomic::Ordering::Release);
                            });
                        } else {
                            tracing::warn!(subsystem = "cron", cron = "activity", "activity process is already running, skipping...");
                        }

                        if sftp_busy.compare_exchange(
                            false,
                            true,
                            std::sync::atomic::Ordering::AcqRel,
                            std::sync::atomic::Ordering::Acquire,
                        ).is_ok() {
                            let db_c = Arc::clone(&bg_db);
                            let panel_c = bg_panel.clone();
                            let busy_c = Arc::clone(&sftp_busy);
                            tokio::spawn(async move {
                                tracing::debug!(subsystem = "cron", cron = "sftp", "sending sftp events to Panel");
                                if let Err(err) = run_sftp_cron(&db_c, &panel_c, batch_size).await {
                                    tracing::error!(subsystem = "cron", cron = "sftp", %err, "sftp events process failed to execute");
                                }
                                busy_c.store(false, std::sync::atomic::Ordering::Release);
                            });
                        } else {
                            tracing::warn!(subsystem = "cron", cron = "sftp", "sftp events process already running, skipping...");
                        }
                    }
                }
                _ = state_tick.tick() => {
                    if let Err(err) = bg_manager.persist_states(bg_cfg.system.states_path()).await {
                        tracing::warn!(%err, "failed to persist server states to disk");
                    }
                }
            }
        }
    });

    // Persist server states BEFORE stopping HTTP/SFTP when a shutdown signal arrives
    // (matching Go cmd/root.go:360-364, 427-437).
    let sig_manager = Arc::clone(&manager);
    let sig_states_path = cfg.system.states_path();
    let sig_shutdown = shutdown.clone();
    let sig_handle = tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        tracing::info!("received shutdown signal, persisting server states and shutting down");
        if let Err(err) = sig_manager.persist_states(&sig_states_path).await {
            tracing::warn!(%err, "failed to persist server states to disk");
        }
        sig_shutdown.cancel();
    });

    // Run HTTP/TLS/auto-TLS server (which enforces 10s graceful shutdown timeout internally).
    let serve_res = router::serve_with_state(state).await;

    shutdown.cancel();
    sig_handle.abort();
    let _ = tokio::time::timeout(Duration::from_secs(10), sftp_handle).await;
    let _ = tokio::time::timeout(Duration::from_secs(10), bg_handle).await;

    // Final state persist & cancel per-server contexts on exit (matching Go cmd/root.go:285-291).
    if let Err(err) = manager.persist_states(cfg.system.states_path()).await {
        tracing::warn!(%err, "failed to persist server states on shutdown");
    }
    for s in manager.all().await {
        s.cleanup_for_destroy();
    }

    serve_res
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut terminate) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = terminate.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

/// Fetch all servers from Panel and register them in `ServerManager`.
/// Returns an error on Panel communication failure (fatal at boot, matching Go `server.NewManager`).
async fn sync_servers_from_panel(
    panel: &PanelClient,
    manager: &ServerManager,
    cfg: &Configuration,
) -> anyhow::Result<()> {
    let raw_servers = panel
        .get_servers(cfg.remote_query.boot_servers_per_page.max(1))
        .await
        .map_err(|err| anyhow::anyhow!("failed to load server configurations from Panel: {err}"))?;

    let sem = Arc::new(Semaphore::new(8));
    let mut handles = Vec::with_capacity(raw_servers.len());
    for raw in raw_servers {
        let sem = Arc::clone(&sem);
        let data_dir = cfg.system.data.clone();
        handles.push(tokio::spawn(async move {
            let _permit = sem.acquire_owned().await.ok()?;
            if uuid::Uuid::parse_str(&raw.uuid).is_err() {
                tracing::warn!(uuid = %raw.uuid, "Panel returned an invalid server UUID");
                return None;
            }
            let mut server_cfg = match serde_json::from_value::<ServerConfiguration>(raw.settings) {
                Ok(c) => c,
                Err(err) => {
                    tracing::warn!(uuid = %raw.uuid, %err, "failed to parse server configuration from Panel");
                    return None;
                }
            };
            server_cfg.uuid = raw.uuid.clone();
            let proc_cfg = match serde_json::from_value::<ProcessConfiguration>(
                raw.process_configuration,
            ) {
                Ok(pc) => pc,
                Err(err) => {
                    tracing::warn!(uuid = %raw.uuid, %err, "failed to parse process configuration from Panel");
                    return None;
                }
            };
            let data_root = data_dir.join(&server_cfg.uuid);
            match Server::new(server_cfg, data_root, EventBus::new(256)) {
                Ok(server) => {
                    server.set_process_configuration(proc_cfg);
                    Some(Arc::new(server))
                }
                Err(err) => {
                    tracing::warn!(uuid = %raw.uuid, %err, "failed to initialize server");
                    None
                }
            }
        }));
    }

    for h in handles {
        if let Ok(Some(server)) = h.await {
            manager.add_if_missing(server).await;
        }
    }
    tracing::info!(count = manager.count().await, "synced servers from Panel");
    Ok(())
}

/// Recover servers concurrently with up to 4 workers, a 30s timeout per server,
/// and re-sync configuration for running/starting servers (matching Go `cmd/root.go:205-284`).
async fn recover_servers_parallel(
    backend: Arc<WingsServerBackend>,
    manager: Arc<ServerManager>,
    cfg: &Configuration,
) {
    let states = manager
        .read_states(cfg.system.states_path())
        .await
        .unwrap_or_else(|err| {
            tracing::error!(
                %err,
                "failed to retrieve locally cached server states from disk, assuming all servers in offline state"
            );
            HashMap::new()
        });

    let servers = manager.all().await;
    if servers.is_empty() {
        return;
    }

    // Delegate actual container attachment/restarting to backend, with a bounded timeout,
    // then sync running/starting servers in parallel (4 workers, 30s timeout each).
    let _ = tokio::time::timeout(
        Duration::from_secs(30u64.saturating_mul((servers.len() as u64).div_ceil(4).max(1))),
        backend.recover_servers(),
    )
    .await;

    let sem = Arc::new(Semaphore::new(4));
    let mut handles = Vec::new();
    for server in servers {
        let state = server.state();
        let was_active = matches!(
            states.get(&server.id()),
            Some(
                crate::environment::ProcessState::Running
                    | crate::environment::ProcessState::Starting
            )
        );
        if matches!(
            state,
            crate::environment::ProcessState::Running | crate::environment::ProcessState::Starting
        ) || (was_active && state != crate::environment::ProcessState::Offline)
        {
            let sem = Arc::clone(&sem);
            let backend = Arc::clone(&backend);
            let id = server.id();
            handles.push(tokio::spawn(async move {
                let Ok(_permit) = sem.acquire_owned().await else {
                    return;
                };
                tracing::debug!(server = %id, "re-syncing server configuration for already running server");
                match tokio::time::timeout(Duration::from_secs(30), backend.sync_server(&id)).await
                {
                    Ok(Ok(())) => {}
                    Ok(Err(err)) => {
                        tracing::error!(server = %id, %err, "failed to re-sync server configuration");
                    }
                    Err(_) => {
                        tracing::warn!(server = %id, "timed out re-syncing server configuration");
                    }
                }
            }));
        }
    }
    for h in handles {
        let _ = h.await;
    }
}

// ============================================================================
// Dual Activity & SFTP Coalescing Crons (matching Go `internal/cron/*`)
// ============================================================================

/// A single outgoing activity item paired with all SQLite row IDs merged into it.
#[derive(Debug, Clone)]
pub struct BatchItem {
    pub activity: Activity,
    pub ids: Vec<i64>,
}

/// Abstract delivery target so cron delivery & poison-pill bisection can be tested cleanly.
pub trait ActivityDeliverer: Send + Sync {
    fn send_activity<'a>(
        &'a self,
        activities: &'a [Activity],
    ) -> Pin<Box<dyn std::future::Future<Output = Result<(), WingsError>> + Send + 'a>>;
}

impl ActivityDeliverer for PanelClient {
    fn send_activity<'a>(
        &'a self,
        activities: &'a [Activity],
    ) -> Pin<Box<dyn std::future::Future<Output = Result<(), WingsError>> + Send + 'a>> {
        Box::pin(async move { self.send_activity_logs(activities).await })
    }
}

/// Deliver a batch of activities to the Panel. If the Panel refuses the batch with
/// HTTP 400, 413, or 422, bisect recursively to isolate and drop only the refused
/// poison-pill event(s) so valid events are never blocked (matching Go `internal/cron/delivery.go`).
pub fn deliver_with_bisection<'a, D: ActivityDeliverer + ?Sized>(
    deliverer: &'a D,
    items: &'a [BatchItem],
) -> Pin<Box<dyn std::future::Future<Output = (Vec<i64>, Option<WingsError>)> + Send + 'a>> {
    Box::pin(async move {
        if items.is_empty() {
            return (Vec::new(), None);
        }
        let activities: Vec<Activity> = items.iter().map(|i| i.activity.clone()).collect();
        match deliverer.send_activity(&activities).await {
            Ok(()) => {
                let ids = items.iter().flat_map(|i| i.ids.iter().copied()).collect();
                (ids, None)
            }
            Err(err) => {
                if !panel::is_refused_error(&err) {
                    return (Vec::new(), Some(err));
                }
                if items.len() == 1 {
                    tracing::warn!(
                        subsystem = "cron",
                        event = %items[0].activity.event,
                        server = %items[0].activity.server,
                        %err,
                        "dropping activity event refused by the Panel"
                    );
                    return (items[0].ids.clone(), None);
                }
                let mid = items.len() / 2;
                let (mut done, left_err) = deliver_with_bisection(deliverer, &items[..mid]).await;
                if left_err.is_some() {
                    return (done, left_err);
                }
                let (rest, right_err) = deliver_with_bisection(deliverer, &items[mid..]).await;
                done.extend(rest);
                (done, right_err)
            }
        }
    })
}

/// Execute the non-SFTP activity delivery cron (matching Go `internal/cron/activity_cron.go`).
pub async fn run_activity_cron<D: ActivityDeliverer + ?Sized>(
    db: &Database,
    deliverer: &D,
    configured_batch_size: usize,
) -> Result<(), WingsError> {
    let batch_size = if configured_batch_size == 0 {
        100
    } else {
        configured_batch_size
    };

    let pruned =
        db.prune_activity_with_limits(MAX_STORED_ACTIVITY_PER_SERVER, MAX_STORED_ACTIVITY_GLOBAL)?;
    if pruned > 0 {
        tracing::warn!(
            subsystem = "cron",
            deleted = pruned,
            "deleted the oldest stored activity events because too many are waiting to be sent"
        );
    }

    for _ in 0..MAX_BATCHES_PER_RUN {
        let rows = db.fetch_pending_non_sftp_activities(batch_size)?;
        let fetched = rows.len();
        if fetched == 0 {
            break;
        }

        let mut invalid_ids = Vec::new();
        let mut items = Vec::with_capacity(fetched);
        for row in rows {
            if !database::is_valid_ip(&row.ip) {
                invalid_ids.push(row.id);
                continue;
            }
            let id = row.id;
            items.push(BatchItem {
                activity: row,
                ids: vec![id],
            });
        }

        let (done_ids, send_err) = deliver_with_bisection(deliverer, &items).await;
        invalid_ids.extend(done_ids);
        if !invalid_ids.is_empty() {
            db.delete_activities_by_ids(&invalid_ids)?;
        }
        if let Some(err) = send_err {
            return Err(err);
        }
        if fetched < batch_size {
            break;
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SftpGroupKey {
    user: String,
    server: String,
    ip: String,
    event: String,
    minute: String,
    part: usize,
}

struct SftpEventGroup {
    activity: Activity,
    ids: Vec<i64>,
    files: Vec<serde_json::Value>,
}

/// Coalesces SFTP activity rows by `(user, server, ip, event, UTC minute)`, capping
/// each merged event at `MAX_FILES_PER_SFTP_EVENT` (500) files and each request at
/// `MAX_SFTP_REQUEST_BYTES` (4 MiB) and `max_events` groups (matching Go `sftp_cron.go`).
pub struct SftpEventMap {
    max_events: usize,
    bytes: usize,
    groups: HashMap<SftpGroupKey, SftpEventGroup>,
    order: Vec<SftpGroupKey>,
}

impl SftpEventMap {
    pub fn new(max_events: usize) -> Self {
        Self {
            max_events: if max_events == 0 { 100 } else { max_events },
            bytes: 0,
            groups: HashMap::new(),
            order: Vec::new(),
        }
    }

    pub fn push(&mut self, a: Activity) -> bool {
        let size = estimate_activity_size(&a);
        if self.bytes > 0 && self.bytes.saturating_add(size) > MAX_SFTP_REQUEST_BYTES {
            return false;
        }

        let mut key = SftpGroupKey {
            user: a.user.clone().unwrap_or_default(),
            server: a.server.clone(),
            ip: a.ip.clone(),
            event: a.event.clone(),
            minute: a.timestamp.format("%Y-%m-%d_%H:%M").to_string(),
            part: 0,
        };

        let target_key = loop {
            match self.groups.get(&key) {
                Some(g) if g.files.len() < MAX_FILES_PER_SFTP_EVENT => break key,
                Some(_) => key.part += 1,
                None => {
                    if self.groups.len() >= self.max_events {
                        return false;
                    }
                    let mut initial = a.clone();
                    initial.metadata = serde_json::json!({ "files": [] });
                    self.groups.insert(
                        key.clone(),
                        SftpEventGroup {
                            activity: initial,
                            ids: Vec::new(),
                            files: Vec::new(),
                        },
                    );
                    self.order.push(key.clone());
                    break key;
                }
            }
        };

        self.bytes = self.bytes.saturating_add(size);
        let group = self.groups.get_mut(&target_key).expect("group inserted");
        group.ids.push(a.id);
        if a.timestamp < group.activity.timestamp {
            group.activity.timestamp = a.timestamp;
        }
        if let Some(arr) = a.metadata.get("files").and_then(|v| v.as_array()) {
            for item in arr {
                group.files.push(item.clone());
            }
        }
        true
    }

    pub fn into_items(mut self) -> Vec<BatchItem> {
        let mut out = Vec::with_capacity(self.order.len());
        for key in self.order {
            if let Some(mut g) = self.groups.remove(&key) {
                g.activity.metadata = serde_json::json!({ "files": g.files });
                out.push(BatchItem {
                    activity: g.activity,
                    ids: g.ids,
                });
            }
        }
        out
    }
}

fn estimate_activity_size(a: &Activity) -> usize {
    serde_json::to_vec(&a.metadata)
        .map(|b| b.len())
        .unwrap_or(0)
        .saturating_add(256)
}

/// Execute the SFTP coalescing activity cron (matching Go `internal/cron/sftp_cron.go`).
pub async fn run_sftp_cron<D: ActivityDeliverer + ?Sized>(
    db: &Database,
    deliverer: &D,
    configured_batch_size: usize,
) -> Result<(), WingsError> {
    let max_events = if configured_batch_size == 0 {
        100
    } else {
        configured_batch_size
    };

    for _ in 0..MAX_BATCHES_PER_RUN {
        let mut map = SftpEventMap::new(max_events);
        let mut invalid_ids = Vec::new();
        let mut full = false;
        let mut offset = 0usize;

        loop {
            let rows = db.fetch_pending_sftp_activities_offset(offset, max_events)?;
            if rows.is_empty() {
                break;
            }
            offset += rows.len();

            let mut added = false;
            for row in rows {
                if !database::is_valid_ip(&row.ip) {
                    invalid_ids.push(row.id);
                    continue;
                }
                if map.push(row) {
                    added = true;
                } else {
                    full = true;
                }
            }
            if !added {
                break;
            }
        }

        let items = map.into_items();
        let (done_ids, send_err) = deliver_with_bisection(deliverer, &items).await;
        let delivered_any = !done_ids.is_empty();
        invalid_ids.extend(done_ids);
        if !invalid_ids.is_empty() {
            db.delete_activities_by_ids(&invalid_ids)?;
        }
        if let Some(err) = send_err {
            return Err(err);
        }
        if !(full && delivered_any) {
            break;
        }
    }
    Ok(())
}

// ============================================================================
// `wings configure` subcommand
// ============================================================================

fn prompt_line(prompt: &str) -> io::Result<String> {
    print!("{prompt}");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    Ok(line.trim().to_string())
}

pub fn build_configure_request_url(panel_url: &str, node: &str) -> Result<String, WingsError> {
    let mut url = url::Url::parse(panel_url.trim())
        .map_err(|e| WingsError::Config(format!("invalid panel URL '{panel_url}': {e}")))?;
    let trimmed_node = node.trim();
    if trimmed_node.is_empty() || !trimmed_node.chars().all(|c| c.is_ascii_digit()) {
        return Err(WingsError::Config(format!(
            "invalid node ID '{node}': expected numeric ID"
        )));
    }
    let base_path = url.path().trim_end_matches('/');
    url.set_path(&format!(
        "{base_path}/api/application/nodes/{trimmed_node}/configuration"
    ));
    Ok(url.to_string())
}

/// Apply the node configuration JSON returned by the Panel to `target_path`,
/// merging only Panel-allowed fields and preserving any existing fields omitted by Panel
/// (matching Go `cmd/configure.go:writePanelConfiguration`).
pub fn write_panel_configuration(
    target_path: &Path,
    panel_url: &str,
    body: &[u8],
) -> Result<(), WingsError> {
    let mut cfg = match Configuration::load(target_path) {
        Ok(c) => c,
        Err(WingsError::Config(_)) if !target_path.exists() => {
            let mut c = Configuration::default();
            c.path = Some(target_path.to_path_buf());
            c
        }
        Err(e) => return Err(e),
    };

    let raw: serde_json::Value = serde_json::from_slice(body).map_err(|e| {
        WingsError::Config(format!("failed to parse panel configuration JSON: {e}"))
    })?;
    cfg.apply_panel_configuration_json(&raw)?;

    #[derive(Deserialize)]
    struct HostMounts {
        allowed_mounts: Option<Vec<String>>,
    }
    if let Ok(mounts) = serde_json::from_value::<HostMounts>(raw) {
        if let Some(allowed) = mounts.allowed_mounts {
            cfg.allowed_mounts = allowed;
        }
    }

    cfg.remote = panel_url.trim().to_string();
    cfg.resolve_token(true)?;
    cfg.write_to_disk()
}

async fn read_bounded_reqwest_body(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> anyhow::Result<Vec<u8>> {
    if let Some(len) = resp.content_length() {
        if len as usize > max_bytes {
            anyhow::bail!("response body exceeds maximum allowed size ({max_bytes} bytes)");
        }
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        let remaining = max_bytes.saturating_sub(out.len());
        if remaining == 0 {
            break;
        }
        let take = chunk.len().min(remaining);
        out.extend_from_slice(&chunk[..take]);
        if take < chunk.len() {
            break;
        }
    }
    Ok(out)
}

async fn run_configure(mut args: ConfigureArgs, global_config: &Path) -> anyhow::Result<()> {
    let target = args
        .config_path
        .clone()
        .unwrap_or_else(|| global_config.to_path_buf());

    if target.exists() && !args.r#override {
        let answer = prompt_line("Override existing configuration file? [y/N]: ")?;
        if !matches!(answer.to_ascii_lowercase().as_str(), "y" | "yes") {
            anyhow::bail!("Aborting process; a configuration file already exists for this node.");
        }
    }

    if args.panel_url.trim().is_empty() {
        args.panel_url = prompt_line("Panel URL: ")?;
    }
    if args.token.trim().is_empty() {
        args.token = prompt_line("API Token: ")?;
    }
    if args.token.trim().is_empty() {
        anyhow::bail!("please provide a valid authentication token");
    }
    if args.node.trim().is_empty() {
        args.node = prompt_line("Node ID: ")?;
    }

    let req_url = build_configure_request_url(&args.panel_url, &args.node)?;
    println!("{req_url}");

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .danger_accept_invalid_certs(args.allow_insecure)
        .build()?;

    let resp = client
        .get(&req_url)
        .header("Accept", "application/vnd.pterodactyl.v1+json")
        .header("Content-Type", "application/json")
        .header("Authorization", format!("Bearer {}", args.token.trim()))
        .send()
        .await?;

    let status = resp.status();
    if status == reqwest::StatusCode::FORBIDDEN || status == reqwest::StatusCode::UNAUTHORIZED {
        anyhow::bail!("The authentication credentials provided were not valid.");
    }
    let body = read_bounded_reqwest_body(resp, MAX_CONFIGURATION_RESPONSE_SIZE).await?;
    if status != reqwest::StatusCode::OK {
        anyhow::bail!(
            "An error occurred while processing this request (HTTP {}): {}",
            status,
            String::from_utf8_lossy(&body)
        );
    }

    write_panel_configuration(&target, &args.panel_url, &body)?;
    println!("Successfully configured wings.");
    Ok(())
}

// ============================================================================
// `wings diagnostics` subcommand
// ============================================================================

/// Read the last `max_lines` lines of `path` by scanning backwards from EOF in chunks
/// so large log files are never loaded entirely into RAM.
pub fn read_tail_lines(path: &Path, max_lines: usize) -> io::Result<Vec<String>> {
    if max_lines == 0 {
        return Ok(Vec::new());
    }
    let mut file = File::open(path)?;
    let file_len = file.metadata()?.len();
    if file_len == 0 {
        return Ok(Vec::new());
    }

    const CHUNK_SIZE: u64 = 8192;
    let mut pos = file_len;
    let mut newline_count = 0usize;
    let mut chunks: Vec<Vec<u8>> = Vec::new();
    let mut first_chunk = true;

    while pos > 0 && newline_count <= max_lines {
        let to_read = pos.min(CHUNK_SIZE);
        pos -= to_read;
        file.seek(SeekFrom::Start(pos))?;
        let mut buf = vec![0u8; to_read as usize];
        file.read_exact(&mut buf)?;

        let slice = if first_chunk && buf.last() == Some(&b'\n') {
            &buf[..buf.len() - 1]
        } else {
            &buf[..]
        };
        first_chunk = false;
        newline_count += slice.iter().filter(|&&b| b == b'\n').count();
        chunks.push(buf);
    }

    chunks.reverse();
    let total_len: usize = chunks.iter().map(|c| c.len()).sum();
    let mut combined = Vec::with_capacity(total_len);
    for c in chunks {
        combined.extend_from_slice(&c);
    }
    let text = String::from_utf8_lossy(&combined);
    let lines: Vec<String> = text.lines().map(str::to_string).collect();
    let start = lines.len().saturating_sub(max_lines);
    Ok(lines[start..].to_vec())
}

fn print_section_header(out: &mut String, title: &str) {
    let _ = writeln!(out, "\n|\n| {title}");
    let _ = writeln!(out, "| ------------------------------");
}

fn redact_field(s: &str, include_endpoints: bool) -> &str {
    if !include_endpoints {
        "{redacted}"
    } else {
        s
    }
}

/// Collect a diagnostics report string for the current node (matching Go `cmd/diagnostics.go`).
pub async fn collect_diagnostics_report(
    config_path: &Path,
    include_endpoints: bool,
    include_logs: bool,
    log_lines: usize,
) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Pterodactyl Wings - Diagnostics Report");
    print_section_header(&mut out, "Versions");
    let _ = writeln!(out, "               Wings: {}", system::VERSION);

    let cfg = Configuration::from_file(config_path).ok();
    let docker_socket = cfg.as_ref().map(|c| c.docker.socket.as_str());

    let sys_info = system::get_system_information(docker_socket).await.ok();
    let raw_docker = fetch_raw_docker_diagnostics(docker_socket).await;

    if let Ok((ref ver, _)) = raw_docker {
        if let Some(v) = ver.version.as_deref() {
            let _ = writeln!(out, "              Docker: {v}");
        }
    } else if let Some(ref info) = sys_info {
        if !info.docker.version.is_empty() {
            let _ = writeln!(out, "              Docker: {}", info.docker.version);
        }
    }
    if let Some(ref info) = sys_info {
        let _ = writeln!(out, "              Kernel: {}", info.system.kernel_version);
        let _ = writeln!(out, "                  OS: {}", info.system.os);
    }

    print_section_header(&mut out, "Wings Configuration");
    if let Some(ref c) = cfg {
        let _ = writeln!(
            out,
            "      Panel Location: {}",
            redact_field(&c.remote, include_endpoints)
        );
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "  Internal Webserver: {} : {}",
            redact_field(&c.api.host, include_endpoints),
            c.api.port
        );
        let _ = writeln!(out, "         SSL Enabled: {}", c.api.ssl.enabled);
        let _ = writeln!(
            out,
            "     SSL Certificate: {}",
            redact_field(&c.api.ssl.cert, include_endpoints)
        );
        let _ = writeln!(
            out,
            "             SSL Key: {}",
            redact_field(&c.api.ssl.key, include_endpoints)
        );
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "         SFTP Server: {} : {}",
            redact_field(&c.system.sftp.bind_address, include_endpoints),
            c.system.sftp.bind_port
        );
        let _ = writeln!(out, "      SFTP Read-Only: {}", c.system.sftp.read_only);
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "      Root Directory: {}",
            c.system.root_directory.display()
        );
        let _ = writeln!(
            out,
            "      Logs Directory: {}",
            c.system.log_directory.display()
        );
        let _ = writeln!(out, "      Data Directory: {}", c.system.data.display());
        let _ = writeln!(
            out,
            "   Archive Directory: {}",
            c.system.archive_directory.display()
        );
        let _ = writeln!(
            out,
            "    Backup Directory: {}",
            c.system.backup_directory.display()
        );
        let _ = writeln!(out);
        let _ = writeln!(out, "            Username: {}", c.system.username);
        let _ = writeln!(out, "         Server Time: {}", Utc::now().to_rfc2822());
        let _ = writeln!(out, "          Debug Mode: {}", c.debug);
    } else {
        let _ = writeln!(
            out,
            "Failed to load configuration from {}",
            config_path.display()
        );
    }

    print_section_header(&mut out, "Docker: Info");
    match raw_docker {
        Ok((_, info)) => {
            let _ = writeln!(
                out,
                "Server Version: {}",
                info.server_version.as_deref().unwrap_or_default()
            );
            let _ = writeln!(
                out,
                "Storage Driver: {}",
                info.driver.as_deref().unwrap_or_default()
            );
            if let Some(status) = info.driver_status {
                for pair in status {
                    if pair.len() >= 2 {
                        let _ = writeln!(out, "  {}: {}", pair[0], pair[1]);
                    }
                }
            }
            let _ = writeln!(
                out,
                "LoggingDriver: {}",
                info.logging_driver.as_deref().unwrap_or_default()
            );
            let _ = writeln!(
                out,
                " CgroupDriver: {}",
                info.cgroup_driver
                    .map(|d| d.to_string())
                    .unwrap_or_default()
            );
            if let Some(warnings) = info.warnings {
                for w in warnings {
                    let _ = writeln!(out, "{w}");
                }
            }
        }
        Err(err) => {
            let _ = writeln!(out, "{err}");
        }
    }

    print_section_header(&mut out, "Docker: Running Containers");
    match std::process::Command::new("docker").arg("ps").output() {
        Ok(output) if output.status.success() => {
            out.push_str(&String::from_utf8_lossy(&output.stdout));
        }
        Ok(output) => {
            let _ = writeln!(
                out,
                "Couldn't list containers: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        Err(err) => {
            let _ = writeln!(out, "Couldn't list containers: {err}");
        }
    }

    print_section_header(&mut out, "Latest Wings Logs");
    if include_logs {
        let log_file = cfg
            .as_ref()
            .map(|c| c.system.log_directory.join("wings.log"))
            .unwrap_or_else(|| PathBuf::from("/var/log/pterodactyl/wings.log"));
        match read_tail_lines(&log_file, log_lines) {
            Ok(lines) => {
                for line in lines {
                    let _ = writeln!(out, "{line}");
                }
            }
            Err(_) => {
                let _ = writeln!(out, "No logs found or an error occurred.");
            }
        }
    } else {
        let _ = writeln!(out, "Logs redacted.");
    }

    if !include_endpoints {
        if let Some(ref c) = cfg {
            for secret in [
                c.remote.as_str(),
                c.api.host.as_str(),
                c.api.ssl.cert.as_str(),
                c.api.ssl.key.as_str(),
                c.system.sftp.bind_address.as_str(),
            ] {
                if !secret.is_empty() {
                    out = out.replace(secret, "{redacted}");
                }
            }
        }
    }

    out
}

async fn fetch_raw_docker_diagnostics(
    docker_socket: Option<&str>,
) -> Result<(bollard::system::Version, bollard::secret::SystemInfo), WingsError> {
    let client = crate::environment::docker::connect_docker(docker_socket)?;
    let version = client
        .version()
        .await
        .map_err(|e| WingsError::Environment(format!("failed to query docker version: {e}")))?;
    let info = client
        .info()
        .await
        .map_err(|e| WingsError::Environment(format!("failed to query docker info: {e}")))?;
    Ok((version, info))
}

async fn run_diagnostics(args: DiagnosticsArgs, global_config: &Path) -> anyhow::Result<()> {
    let report = collect_diagnostics_report(
        global_config,
        args.include_endpoints,
        args.include_logs,
        args.log_lines,
    )
    .await;

    println!("\n---------------  generated report  ---------------");
    println!("{report}");
    println!("---------------   end of report    ---------------\n");

    if args.upload {
        let url = upload_to_hastebin(&args.hastebin_url, &report).await?;
        println!("Your report is available here: {url}");
    }
    Ok(())
}

pub async fn upload_to_hastebin(base_url: &str, content: &str) -> anyhow::Result<String> {
    let mut u = url::Url::parse(base_url)?;
    let base_path = u.path().trim_end_matches('/');
    u.set_path(&format!("{base_path}/documents"));

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()?;
    let resp = client
        .post(u.as_str())
        .header("Content-Type", "text/plain")
        .body(content.to_string())
        .send()
        .await?;

    let status = resp.status();
    if !status.is_success() {
        anyhow::bail!("unexpected response status from {}: {}", u, status);
    }

    let body = read_bounded_reqwest_body(resp, MAX_HASTEBIN_RESPONSE_SIZE).await?;

    #[derive(Deserialize)]
    struct HastebinResp {
        key: Option<String>,
    }
    let parsed: HastebinResp = serde_json::from_slice(&body)?;
    let key = parsed
        .key
        .filter(|k| !k.is_empty())
        .ok_or_else(|| anyhow::anyhow!("failed to find key in hastebin response"))?;

    let mut result_url = url::Url::parse(base_url)?;
    let base_path = result_url.path().trim_end_matches('/');
    result_url.set_path(&format!("{base_path}/{key}"));
    Ok(result_url.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct MockDeliverer {
        fail_on_event: Option<String>,
        fail_status: u16,
        sent_batches: Mutex<Vec<Vec<Activity>>>,
        calls: AtomicUsize,
    }

    impl MockDeliverer {
        fn new(fail_on_event: Option<&str>, fail_status: u16) -> Self {
            Self {
                fail_on_event: fail_on_event.map(str::to_string),
                fail_status,
                sent_batches: Mutex::new(Vec::new()),
                calls: AtomicUsize::new(0),
            }
        }
    }

    impl ActivityDeliverer for MockDeliverer {
        fn send_activity<'a>(
            &'a self,
            activities: &'a [Activity],
        ) -> Pin<Box<dyn std::future::Future<Output = Result<(), WingsError>> + Send + 'a>> {
            Box::pin(async move {
                self.calls.fetch_add(1, Ordering::SeqCst);
                if let Some(ref bad) = self.fail_on_event {
                    if activities.iter().any(|a| &a.event == bad) {
                        return Err(WingsError::PanelRequest {
                            status: self.fail_status,
                            code: "ValidationException".into(),
                            detail: "bad event".into(),
                        });
                    }
                }
                self.sent_batches.lock().unwrap().push(activities.to_vec());
                Ok(())
            })
        }
    }

    #[test]
    fn build_configure_request_url_validates_node_id() {
        let url = build_configure_request_url("https://panel.example.com/", "42")
            .expect("valid url");
        assert_eq!(
            url,
            "https://panel.example.com/api/application/nodes/42/configuration"
        );

        assert!(build_configure_request_url("https://panel.example.com", "abc").is_err());
        assert!(build_configure_request_url("not-a-url", "1").is_err());
    }

    #[test]
    fn write_panel_configuration_creates_and_partially_merges_existing_config() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg_path = dir.path().join("config.yml");

        // Pre-populate existing config with custom values
        let mut existing = Configuration::default();
        existing.path = Some(cfg_path.clone());
        existing.uuid = "existing-uuid".into();
        existing.api.host = "10.0.0.2".into();
        existing.api.port = 8443;
        existing.api.ssl.enabled = true;
        existing.api.ssl.cert = "/custom/cert.pem".into();
        existing.api.ssl.key = "/custom/key.pem".into();
        existing.api.upload_limit = 250;
        existing.system.sftp.bind_port = 2023;
        existing.write_to_disk().unwrap();

        // Partial Panel payload omits api.port, api.ssl, and sftp.bind_port
        let panel_json = serde_json::json!({
            "token_id": "tid-1",
            "token": "tok-1",
            "api": {
                "upload_limit": 512
            },
            "allowed_mounts": ["/mnt/games"]
        });

        write_panel_configuration(
            &cfg_path,
            "https://panel.example.com",
            panel_json.to_string().as_bytes(),
        )
        .expect("write config");

        let loaded = Configuration::from_file(&cfg_path).expect("reload config");
        assert_eq!(loaded.uuid, "existing-uuid");
        assert_eq!(loaded.remote, "https://panel.example.com");
        assert_eq!(loaded.api.host, "10.0.0.2");
        assert_eq!(loaded.api.port, 8443);
        assert_eq!(loaded.api.upload_limit, 512);
        assert_eq!(loaded.api.ssl.cert, "/custom/cert.pem");
        assert_eq!(loaded.system.sftp.bind_port, 2023);
        assert_eq!(loaded.allowed_mounts, vec!["/mnt/games"]);
        assert!(loaded.api.ssl.enabled);
    }

    #[tokio::test]
    async fn diagnostics_report_respects_include_endpoints_and_reads_tail_logs() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log_dir = dir.path().join("logs");
        std::fs::create_dir_all(&log_dir).unwrap();
        std::fs::write(log_dir.join("wings.log"), "line1\nline2\nline3\n").unwrap();

        let mut cfg = Configuration::default();
        cfg.path = Some(dir.path().join("config.yml"));
        cfg.remote = "https://secret-panel.example.com".to_string();
        cfg.api.host = "10.20.30.40".to_string();
        cfg.system.log_directory = log_dir;
        cfg.write_to_disk().unwrap();

        // With include_endpoints = false: redacted
        let redacted_report =
            collect_diagnostics_report(cfg.path.as_ref().unwrap(), false, true, 2).await;
        assert!(redacted_report.contains("Pterodactyl Wings - Diagnostics Report"));
        assert!(!redacted_report.contains("secret-panel.example.com"));
        assert!(!redacted_report.contains("10.20.30.40"));
        assert!(redacted_report.contains("{redacted}"));
        assert!(redacted_report.contains("line2"));
        assert!(redacted_report.contains("line3"));
        assert!(!redacted_report.contains("line1"));
        assert!(redacted_report.contains("Archive Directory:"));
        assert!(redacted_report.contains("Backup Directory:"));
        assert!(redacted_report.contains("Username:"));
        assert!(redacted_report.contains("Server Time:"));
        assert!(redacted_report.contains("Docker: Running Containers"));

        // With include_endpoints = true: NOT redacted
        let full_report =
            collect_diagnostics_report(cfg.path.as_ref().unwrap(), true, false, 2).await;
        assert!(full_report.contains("https://secret-panel.example.com"));
        assert!(full_report.contains("10.20.30.40"));
        assert!(!full_report.contains("{redacted}"));
        assert!(full_report.contains("Logs redacted."));
    }

    #[test]
    fn reopenable_log_file_writes_literal_wings_log_and_creates_install_dir() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log_dir = dir.path().join("logs");
        let log_file = ReopenableLogFile::open(&log_dir).expect("open log file");
        assert!(log_dir.join("install").is_dir());
        assert_eq!(log_file.path(), log_dir.join("wings.log"));

        {
            let mut w = log_file.make_writer();
            writeln!(w, "first entry").unwrap();
            w.flush().unwrap();
        }
        // Simulate logrotate moving wings.log -> wings.log.1 and sending SIGHUP
        std::fs::rename(log_dir.join("wings.log"), log_dir.join("wings.log.1")).unwrap();
        log_file.reopen().expect("reopen after rotation");
        {
            let mut w = log_file.make_writer();
            writeln!(w, "second entry").unwrap();
            w.flush().unwrap();
        }

        let rotated = std::fs::read_to_string(log_dir.join("wings.log.1")).unwrap();
        let current = std::fs::read_to_string(log_dir.join("wings.log")).unwrap();
        assert!(rotated.contains("first entry"));
        assert!(current.contains("second entry"));
        assert!(!current.contains("first entry"));
    }

    #[tokio::test]
    async fn activity_cron_bisects_poison_pill_and_filters_invalid_ips() {
        let db = Database::open_in_memory().expect("db");
        // 1 invalid IP row + 3 valid rows where middle one is refused by Panel (422)
        db.insert_activity(
            &database::NewActivity::new("srv-1", "server:power.start").with_ip("bad-ip"),
        )
        .unwrap();
        db.insert_activity(
            &database::NewActivity::new("srv-1", "server:power.start").with_ip("192.0.2.1"),
        )
        .unwrap();
        db.insert_activity(
            &database::NewActivity::new("srv-1", "server:poison.event").with_ip("192.0.2.1"),
        )
        .unwrap();
        db.insert_activity(
            &database::NewActivity::new("srv-1", "server:power.stop").with_ip("192.0.2.1"),
        )
        .unwrap();

        let deliverer = MockDeliverer::new(Some("server:poison.event"), 422);
        run_activity_cron(&db, &deliverer, 10)
            .await
            .expect("cron succeeds after dropping poison pill");

        // All 4 rows deleted (1 invalid IP, 1 refused poison pill, 2 delivered)
        assert!(db.fetch_pending_activities(10).unwrap().is_empty());

        let delivered_events: Vec<String> = deliverer
            .sent_batches
            .lock()
            .unwrap()
            .iter()
            .flatten()
            .map(|a| a.event.clone())
            .collect();
        assert_eq!(
            delivered_events,
            vec!["server:power.start", "server:power.stop"]
        );
    }

    #[tokio::test]
    async fn activity_cron_retains_rows_on_transient_500_error() {
        let db = Database::open_in_memory().expect("db");
        db.insert_activity(
            &database::NewActivity::new("srv-1", "server:power.start").with_ip("192.0.2.1"),
        )
        .unwrap();

        let deliverer = MockDeliverer::new(Some("server:power.start"), 500);
        let err = run_activity_cron(&db, &deliverer, 10)
            .await
            .expect_err("500 must return error");
        assert_eq!(err.panel_status_code(), Some(500));
        // Row kept for retry on next tick
        assert_eq!(db.fetch_pending_activities(10).unwrap().len(), 1);
    }

    #[tokio::test]
    async fn sftp_cron_merges_by_minute_keeps_earliest_timestamp_and_splits_at_500() {
        let db = Database::open_in_memory().expect("db");
        let t_later = Utc.with_ymd_and_hms(2026, 1, 1, 12, 5, 45).unwrap();
        let t_earlier = Utc.with_ymd_and_hms(2026, 1, 1, 12, 5, 10).unwrap();
        let t_next_min = Utc.with_ymd_and_hms(2026, 1, 1, 12, 6, 5).unwrap();

        let mk = |ts, file: &str| database::NewActivity {
            user: Some("usr-1".into()),
            server: "srv-1".into(),
            event: "server:sftp.write".into(),
            metadata: serde_json::json!({ "files": [file] }),
            ip: "198.51.100.5".into(),
            timestamp: Some(ts),
        };

        db.insert_activity(&mk(t_later, "/a.txt")).unwrap();
        db.insert_activity(&mk(t_earlier, "/b.txt")).unwrap();
        db.insert_activity(&mk(t_next_min, "/c.txt")).unwrap();

        let deliverer = MockDeliverer::new(None, 200);
        run_sftp_cron(&db, &deliverer, 100)
            .await
            .expect("sftp cron succeeds");

        assert!(db.fetch_pending_sftp_activities(10).unwrap().is_empty());

        let batches = deliverer.sent_batches.lock().unwrap();
        let merged: Vec<&Activity> = batches.iter().flatten().collect();
        assert_eq!(merged.len(), 2, "two distinct minutes -> two merged events");

        let min5 = merged
            .iter()
            .find(|a| a.timestamp == t_earlier)
            .expect("minute 12:05 event keeps earliest timestamp");
        let files5 = min5.metadata["files"].as_array().unwrap();
        assert_eq!(files5.len(), 2);

        // Verify 500-file split creates a second part
        let mut map = SftpEventMap::new(10);
        for i in 0..505 {
            assert!(map.push(Activity {
                id: i + 1,
                user: Some("u".into()),
                server: "s".into(),
                event: "server:sftp.delete".into(),
                metadata: serde_json::json!({ "files": [format!("/f{i}")] }),
                ip: "198.51.100.5".into(),
                timestamp: t_earlier,
            }));
        }
        let items = map.into_items();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].activity.metadata["files"].as_array().unwrap().len(), 500);
        assert_eq!(items[1].activity.metadata["files"].as_array().unwrap().len(), 5);
    }

    #[tokio::test]
    async fn upload_to_hastebin_rejects_non_2xx_and_extracts_key() {
        use axum::{http::StatusCode, routing::post, Json, Router};
        let app = Router::new()
            .route(
                "/ok/documents",
                post(|| async { Json(serde_json::json!({ "key": "abc123" })) }),
            )
            .route(
                "/fail/documents",
                post(|| async { (StatusCode::BAD_GATEWAY, "upstream error") }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let ok_url = upload_to_hastebin(&format!("http://{addr}/ok"), "hello")
            .await
            .expect("upload ok");
        assert_eq!(ok_url, format!("http://{addr}/ok/abc123"));

        let err = upload_to_hastebin(&format!("http://{addr}/fail"), "hello")
            .await
            .expect_err("502 must fail");
        assert!(err.to_string().contains("502"));
    }
}
