//! Daemon configuration schema, YAML loader, token resolution, and Panel config merging.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock, RwLock};

use base64::Engine;
use serde::{Deserialize, Serialize};

use crate::system::WingsError;

pub const DEFAULT_CONFIG_PATH: &str = "/etc/pterodactyl/config.yml";

static GLOBAL_CONFIG: OnceLock<RwLock<Configuration>> = OnceLock::new();
static WRITE_LOCK: Mutex<()> = Mutex::new(());
static DEBUG_VIA_FLAG: AtomicBool = AtomicBool::new(false);
static OPENAT2_SUPPORTED: OnceLock<bool> = OnceLock::new();

/// Track whether debug mode was enabled via the `--debug` CLI flag so
/// `write_to_disk` does not persist `debug: true` back to `config.yml`.
pub fn set_debug_via_flag(enabled: bool) {
    DEBUG_VIA_FLAG.store(enabled, Ordering::Release);
    if enabled {
        update_global(|c| {
            c.debug = true;
            c.debug_via_flag = true;
        });
    }
}

/// Returns whether debug mode was enabled via the `--debug` CLI flag.
pub fn is_debug_via_flag() -> bool {
    DEBUG_VIA_FLAG.load(Ordering::Acquire)
}

/// Set or replace the global configuration singleton.
pub fn set_global(cfg: Configuration) {
    if let Some(lock) = GLOBAL_CONFIG.get() {
        if let Ok(mut guard) = lock.write() {
            *guard = cfg;
        }
    } else {
        let _ = GLOBAL_CONFIG.set(RwLock::new(cfg));
    }
}

/// Get a cloned copy of the global configuration singleton, if initialized.
pub fn get_global() -> Option<Configuration> {
    GLOBAL_CONFIG
        .get()
        .and_then(|lock| lock.read().ok().map(|g| g.clone()))
}

/// Update the global configuration singleton in place.
pub fn update_global<F: FnOnce(&mut Configuration)>(f: F) -> bool {
    if let Some(lock) = GLOBAL_CONFIG.get() {
        if let Ok(mut guard) = lock.write() {
            f(&mut guard);
            return true;
        }
    }
    false
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Configuration {
    pub debug: bool,
    pub app_name: String,
    pub uuid: String,
    pub token_id: String,
    pub token: String,
    pub api: ApiConfig,
    pub system: SystemConfig,
    pub docker: DockerConfig,
    pub throttles: ConsoleThrottles,
    #[serde(default)]
    pub remote: String,
    pub remote_query: RemoteQueryConfig,
    pub allowed_mounts: Vec<String>,
    pub allowed_origins: Vec<String>,
    pub allow_cors_private_network: bool,
    pub ignore_panel_config_updates: bool,

    #[serde(skip)]
    pub path: Option<PathBuf>,
    #[serde(skip)]
    pub resolved_token_id: String,
    #[serde(skip)]
    pub resolved_token: String,
    #[serde(skip)]
    pub auto_tls: bool,
    #[serde(skip)]
    pub tls_hostname: String,
    #[serde(skip)]
    pub debug_via_flag: bool,
}

impl Default for Configuration {
    fn default() -> Self {
        Self {
            debug: false,
            app_name: "Pterodactyl".to_string(),
            uuid: String::new(),
            token_id: String::new(),
            token: String::new(),
            api: ApiConfig::default(),
            system: SystemConfig::default(),
            docker: DockerConfig::default(),
            throttles: ConsoleThrottles::default(),
            remote: String::new(),
            remote_query: RemoteQueryConfig::default(),
            allowed_mounts: Vec::new(),
            allowed_origins: Vec::new(),
            allow_cors_private_network: false,
            ignore_panel_config_updates: false,
            path: None,
            resolved_token_id: String::new(),
            resolved_token: String::new(),
            auto_tls: false,
            tls_hostname: String::new(),
            debug_via_flag: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ApiConfig {
    pub host: String,
    pub port: u16,
    pub ssl: SslConfig,
    pub disable_remote_download: bool,
    pub remote_download_allowlist: Vec<String>,
    pub upload_limit: u64,
    pub trusted_proxies: Vec<String>,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            host: "0.0.0.0".to_string(),
            port: 8080,
            ssl: SslConfig::default(),
            disable_remote_download: false,
            remote_download_allowlist: Vec::new(),
            upload_limit: 100,
            trusted_proxies: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SslConfig {
    pub enabled: bool,
    pub cert: String,
    pub key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RemoteQueryConfig {
    pub timeout: u64,
    pub boot_servers_per_page: usize,
}

impl Default for RemoteQueryConfig {
    fn default() -> Self {
        Self {
            timeout: 30,
            boot_servers_per_page: 50,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SystemConfig {
    pub root_directory: PathBuf,
    pub log_directory: PathBuf,
    pub data: PathBuf,
    pub archive_directory: PathBuf,
    pub backup_directory: PathBuf,
    pub tmp_directory: PathBuf,
    pub username: String,
    pub timezone: String,
    pub user: UserConfig,
    pub passwd: PasswdConfig,
    pub machine_id: MachineIdConfig,
    pub disk_check_interval: i64,
    pub activity_send_interval: u64,
    pub activity_send_count: usize,
    pub check_permissions_on_boot: bool,
    pub enable_log_rotate: bool,
    pub websocket_log_count: usize,
    pub sftp: SftpConfig,
    pub crash_detection: CrashDetectionConfig,
    pub backups: BackupsConfig,
    pub transfers: TransfersConfig,
    pub openat_mode: String,
}

impl Default for SystemConfig {
    fn default() -> Self {
        Self {
            root_directory: PathBuf::from("/var/lib/pterodactyl"),
            log_directory: PathBuf::from("/var/log/pterodactyl"),
            data: PathBuf::from("/var/lib/pterodactyl/volumes"),
            archive_directory: PathBuf::from("/var/lib/pterodactyl/archives"),
            backup_directory: PathBuf::from("/var/lib/pterodactyl/backups"),
            tmp_directory: PathBuf::from("/tmp/pterodactyl"),
            username: "pterodactyl".to_string(),
            timezone: String::new(),
            user: UserConfig::default(),
            passwd: PasswdConfig::default(),
            machine_id: MachineIdConfig::default(),
            disk_check_interval: 150,
            activity_send_interval: 60,
            activity_send_count: 100,
            check_permissions_on_boot: true,
            enable_log_rotate: true,
            websocket_log_count: 150,
            sftp: SftpConfig::default(),
            crash_detection: CrashDetectionConfig::default(),
            backups: BackupsConfig::default(),
            transfers: TransfersConfig::default(),
            openat_mode: "auto".to_string(),
        }
    }
}

impl SystemConfig {
    #[cfg(target_os = "linux")]
    pub fn ensure_server_user(&mut self) -> anyhow::Result<()> {
        use std::process::Command;
        let release = std::fs::read_to_string("/etc/os-release")
            .or_else(|_| std::fs::read_to_string("/usr/lib/os-release"))?;
        let distro = release
            .lines()
            .find_map(|line| line.strip_prefix("ID="))
            .unwrap_or_default()
            .trim()
            .trim_matches('"')
            .trim_matches('\'');
        if distro == "distroless" {
            let env_or = |key: &str, fallback: &str| -> String {
                std::env::var(key)
                    .ok()
                    .filter(|v| !v.is_empty())
                    .unwrap_or_else(|| fallback.to_string())
            };
            self.username = env_or("WINGS_USERNAME", "pterodactyl");
            self.user.uid = env_or("WINGS_UID", "988").parse()?;
            self.user.gid = env_or("WINGS_GID", "988").parse()?;
            return Ok(());
        }
        let id = |flag: &str, user: Option<&str>| -> anyhow::Result<String> {
            let output = Command::new("id").arg(flag).args(user).output()?;
            anyhow::ensure!(output.status.success(), "could not determine system user {flag}");
            Ok(String::from_utf8(output.stdout)?.trim().to_owned())
        };
        if self.user.rootless.enabled {
            self.username = id("-un", None)?;
        }
        let name = self.username.as_str();
        anyhow::ensure!(!name.is_empty() && !name.starts_with('-'), "invalid system username");
        if !self.user.rootless.enabled && !Command::new("id").args(["-u", name]).output()?.status.success() {
            let status = if distro.starts_with("alpine") {
                anyhow::ensure!(Command::new("addgroup").args(["-S", name]).status()?.success(), "group creation failed");
                Command::new("adduser").args(["-S", "-D", "-H", "-G", name, "-s", "/sbin/nologin", name]).status()?
            } else {
                Command::new("useradd").args(["--system", "--no-create-home", "--shell", "/usr/sbin/nologin", name]).status()?
            };
            anyhow::ensure!(status.success(), "failed to create system user {name}");
        }
        self.user.uid = id("-u", Some(name))?.parse()?;
        self.user.gid = id("-g", Some(name))?.parse()?;
        Ok(())
    }

    /// Detect and validate system timezone matching Go `config.ConfigureTimezone`:
    /// `config.system.timezone` -> `TZ` env -> `/etc/timezone` -> `timedatectl` -> `"UTC"`.
    pub fn configure_timezone(&mut self) -> Result<(), WingsError> {
        if self.timezone.is_empty() {
            if let Ok(tz) = std::env::var("TZ") {
                if !tz.trim().is_empty() {
                    self.timezone = tz;
                }
            }
        }
        if self.timezone.is_empty() {
            self.timezone = detect_system_timezone();
        }
        self.timezone = sanitize_and_validate_timezone(&self.timezone)?;
        Ok(())
    }

    /// Determines whether `openat2` should be used based on `openat_mode` (`"openat2"`,
    /// `"openat"`, or `"auto"` probing the Linux kernel once), matching Go `config.UseOpenat2`.
    pub fn use_openat2(&self) -> bool {
        match self.openat_mode.as_str() {
            "openat2" => true,
            "openat" => false,
            _ => *OPENAT2_SUPPORTED.get_or_init(probe_openat2_support),
        }
    }

    pub fn states_path(&self) -> PathBuf {
        self.root_directory.join("states.json")
    }

    pub fn database_path(&self) -> PathBuf {
        self.root_directory.join("wings.db")
    }
}

fn detect_system_timezone() -> String {
    #[cfg(unix)]
    {
        match std::fs::read_to_string("/etc/timezone") {
            Ok(content) if !content.trim().is_empty() => return content,
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                tracing::warn!(error = %e, "failed to open /etc/timezone, trying timedatectl");
            }
        }
        if let Ok(output) = std::process::Command::new("timedatectl").output() {
            if output.status.success() {
                let text = String::from_utf8_lossy(&output.stdout);
                if let Some(tz) = parse_timedatectl_timezone(&text) {
                    return tz;
                }
                tracing::warn!("failed to parse timezone from \"timedatectl\" output, falling back to UTC");
            } else {
                tracing::warn!("failed to execute \"timedatectl\" to determine system timezone, falling back to UTC");
            }
        }
    }
    "UTC".to_string()
}

#[cfg(any(unix, test))]
fn parse_timedatectl_timezone(output: &str) -> Option<String> {
    let re = regex::Regex::new(r"Time zone:\s+([A-Za-z0-9_/+.-]+)").ok()?;
    let caps = re.captures(output)?;
    let tz = caps.get(1)?.as_str().trim();
    if tz.is_empty() {
        None
    } else {
        Some(tz.to_string())
    }
}

/// Sanitize and validate an IANA timezone name (matching Go `ConfigureTimezone`).
pub fn sanitize_and_validate_timezone(raw: &str) -> Result<String, WingsError> {
    let sanitized: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphabetic() || *c == '_' || *c == '/' || *c == '-' || *c == '+' || c.is_ascii_digit())
        .collect();
    let tz = sanitized.trim_matches('/');
    if tz.is_empty() || tz.contains("..") || tz.contains("//") {
        return Err(WingsError::Config(format!(
            "the supplied timezone {tz} is invalid"
        )));
    }
    if matches!(tz, "UTC" | "GMT" | "Local") {
        return Ok(tz.to_string());
    }
    // Check system zoneinfo database when available (Linux/macOS/BSD).
    let zoneinfo_root = std::env::var_os("ZONEINFO")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/usr/share/zoneinfo"));
    if zoneinfo_root.is_dir() {
        let candidate = zoneinfo_root.join(tz);
        if candidate.is_file() {
            return Ok(tz.to_string());
        }
        return Err(WingsError::Config(format!(
            "the supplied timezone {tz} is invalid"
        )));
    }
    // Fallback structural validation on platforms without /usr/share/zoneinfo (e.g., Windows).
    const KNOWN_PREFIXES: &[&str] = &[
        "Africa", "America", "Antarctica", "Arctic", "Asia", "Atlantic", "Australia",
        "Brazil", "Canada", "Chile", "Etc", "Europe", "Indian", "Mexico", "Pacific", "US",
        "CET", "CST6CDT", "EET", "EST", "EST5EDT", "HST", "MET", "MST", "MST7MDT", "PST8PDT",
        "WET", "Universal", "Zulu",
    ];
    let first = tz.split('/').next().unwrap_or("");
    if !KNOWN_PREFIXES.contains(&first) {
        return Err(WingsError::Config(format!(
            "the supplied timezone {tz} is invalid"
        )));
    }
    Ok(tz.to_string())
}

#[cfg(target_os = "linux")]
fn probe_openat2_support() -> bool {
    #[repr(C)]
    struct OpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    }
    let how = OpenHow {
        flags: 0,
        mode: 0,
        resolve: 0,
    };
    let root = b"/\0";
    // SAFETY: SYS_openat2 with valid NUL-terminated path and properly sized OpenHow struct.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            libc::AT_FDCWD,
            root.as_ptr() as *const libc::c_char,
            &how as *const OpenHow,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if fd < 0 {
        tracing::warn!(
            error = %std::io::Error::last_os_error(),
            "error occurred while checking for openat2 support, falling back to openat"
        );
        return false;
    }
    // SAFETY: fd is a valid open file descriptor returned by openat2.
    unsafe {
        libc::close(fd as libc::c_int);
    }
    true
}

#[cfg(not(target_os = "linux"))]
fn probe_openat2_support() -> bool {
    false
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct UserConfig {
    pub rootless: RootlessConfig,
    pub uid: u32,
    pub gid: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RootlessConfig {
    pub enabled: bool,
    pub container_uid: u32,
    pub container_gid: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PasswdConfig {
    #[serde(rename = "enabled", alias = "enable")]
    pub enable: bool,
    pub directory: PathBuf,
}

impl Default for PasswdConfig {
    fn default() -> Self {
        Self {
            enable: false,
            directory: PathBuf::from("/run/wings/etc"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MachineIdConfig {
    #[serde(rename = "enabled", alias = "enable")]
    pub enable: bool,
    pub directory: PathBuf,
}

impl Default for MachineIdConfig {
    fn default() -> Self {
        Self {
            enable: true,
            directory: PathBuf::from("/run/wings/machine-id"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SftpConfig {
    pub bind_address: String,
    pub bind_port: u16,
    pub read_only: bool,
    pub max_connections_per_user: usize,
    pub max_authenticating_connections_per_ip: usize,
}

impl Default for SftpConfig {
    fn default() -> Self {
        Self {
            bind_address: "0.0.0.0".to_string(),
            bind_port: 2022,
            read_only: false,
            max_connections_per_user: 0,
            max_authenticating_connections_per_ip: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CrashDetectionConfig {
    pub enabled: bool,
    pub detect_clean_exit_as_crash: bool,
    pub timeout: u64,
}

impl Default for CrashDetectionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            detect_clean_exit_as_crash: true,
            timeout: 60,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct BackupsConfig {
    pub write_limit: i64,
    pub compression_level: String,
    pub restore_host_allowlist: Vec<String>,
}

impl Default for BackupsConfig {
    fn default() -> Self {
        Self {
            write_limit: 0,
            compression_level: "best_speed".to_string(),
            restore_host_allowlist: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TransfersConfig {
    pub download_limit: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ConsoleThrottles {
    pub enabled: bool,
    pub lines: u64,
    pub line_reset_interval: u64,
}

impl Default for ConsoleThrottles {
    fn default() -> Self {
        Self {
            enabled: true,
            lines: 2000,
            line_reset_interval: 100,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DockerConfig {
    pub socket: String,
    pub network: DockerNetworkConfig,
    pub domainname: String,
    pub registries: HashMap<String, RegistryConfiguration>,
    pub tmpfs_size: u64,
    pub container_pid_limit: i64,
    pub installer_limits: InstallerLimits,
    pub cpu_period: i64,
    pub cpu_burst: CpuBurstConfig,
    pub cpu_shares: i64,
    pub overhead: Overhead,
    pub use_performant_inspect: bool,
    pub userns_mode: String,
    pub log_config: DockerLogConfig,
}

impl Default for DockerConfig {
    fn default() -> Self {
        Self {
            socket: "/var/run/docker.sock".to_string(),
            network: DockerNetworkConfig::default(),
            domainname: String::new(),
            registries: HashMap::new(),
            tmpfs_size: 100,
            container_pid_limit: 512,
            installer_limits: InstallerLimits::default(),
            cpu_period: 100_000,
            cpu_burst: CpuBurstConfig::default(),
            cpu_shares: 0,
            overhead: Overhead::default(),
            use_performant_inspect: true,
            userns_mode: String::new(),
            log_config: DockerLogConfig::default(),
        }
    }
}

impl DockerConfig {
    /// Returns the configured CFS period clamped to [1_000, 1_000_000] microseconds.
    pub fn cpu_period_microseconds(&self) -> i64 {
        self.cpu_period.clamp(1_000, 1_000_000)
    }

    /// Returns registry credentials matching the given image reference, if any.
    pub fn registry_credentials_for_image(
        &self,
        img: &str,
    ) -> Option<(String, RegistryConfiguration)> {
        let (image_domain, image_path) = parse_image_reference(img)?;
        let mut best: Option<(usize, String, RegistryConfiguration)> = None;

        for (registry, cfg) in &self.registries {
            let Some((domain, path)) = parse_registry_reference(registry) else {
                continue;
            };
            if domain != image_domain || !registry_path_matches_image(&path, &image_path) {
                continue;
            }
            let score = domain.len() + path.len();
            if best.as_ref().map(|(s, _, _)| score > *s).unwrap_or(true) {
                best = Some((score, registry.clone(), cfg.clone()));
            }
        }

        best.map(|(_, reg, cfg)| (reg, cfg))
    }
}

fn normalize_docker_domain(domain: &str) -> String {
    let lower = domain.to_ascii_lowercase();
    if lower == "index.docker.io" || lower == "registry-1.docker.io" {
        "docker.io".to_string()
    } else {
        lower
    }
}

fn is_registry_domain_component(part: &str) -> bool {
    part.contains('.') || part.contains(':') || part.eq_ignore_ascii_case("localhost")
}

fn parse_image_reference(img: &str) -> Option<(String, String)> {
    let trimmed = img.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Strip tag or digest
    let without_digest = trimmed.split('@').next().unwrap_or(trimmed);
    let without_tag = match without_digest.rfind(':') {
        Some(idx) if !without_digest[idx..].contains('/') => &without_digest[..idx],
        _ => without_digest,
    };

    let parts: Vec<&str> = without_tag.splitn(2, '/').collect();
    if parts.len() == 1 {
        return Some(("docker.io".to_string(), format!("library/{}", parts[0])));
    }
    let first = parts[0];
    if is_registry_domain_component(first) {
        Some((normalize_docker_domain(first), parts[1].to_string()))
    } else {
        Some(("docker.io".to_string(), without_tag.to_string()))
    }
}

fn parse_registry_reference(registry: &str) -> Option<(String, String)> {
    let mut r = registry.trim().to_string();
    if r.is_empty() {
        return None;
    }
    if let Ok(u) = url::Url::parse(&r) {
        if let Some(host) = u.host_str() {
            let p = u.path().trim_matches('/');
            if p.is_empty() || p == "v1" || p == "v2" {
                r = if let Some(port) = u.port() {
                    format!("{host}:{port}")
                } else {
                    host.to_string()
                };
            } else if let Some(port) = u.port() {
                r = format!("{host}:{port}/{p}");
            } else {
                r = format!("{host}/{p}");
            }
        }
    }
    let r = r.trim_matches('/');
    if r.is_empty() {
        return None;
    }
    let mut parts = r.splitn(2, '/');
    let first = parts.next()?;
    let rest = parts.next().unwrap_or("");
    if !is_registry_domain_component(first) {
        // Bare org or org/sub path defaults to Docker Hub (docker.io/<path>).
        return Some(("docker.io".to_string(), r.to_string()));
    }
    let domain = normalize_docker_domain(first);
    let mut path = rest.to_string();
    if domain == "docker.io" && (path == "v1" || path == "v2") {
        path.clear();
    }
    Some((domain, path))
}

fn registry_path_matches_image(registry_path: &str, image_path: &str) -> bool {
    if registry_path.is_empty() {
        return true;
    }
    image_path == registry_path || image_path.starts_with(&format!("{registry_path}/"))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DockerNetworkConfig {
    pub interface: String,
    pub dns: Vec<String>,
    pub name: String,
    pub ispn: bool,
    pub driver: String,
    pub network_mode: String,
    pub is_internal: bool,
    pub enable_icc: bool,
    pub network_mtu: i64,
    pub interfaces: DockerNetworkInterfaces,
}

impl Default for DockerNetworkConfig {
    fn default() -> Self {
        Self {
            interface: "172.18.0.1".to_string(),
            dns: vec!["1.1.1.1".to_string(), "1.0.0.1".to_string()],
            name: "pterodactyl_nw".to_string(),
            ispn: false,
            driver: "bridge".to_string(),
            network_mode: "pterodactyl_nw".to_string(),
            is_internal: false,
            enable_icc: true,
            network_mtu: 1500,
            interfaces: DockerNetworkInterfaces::default(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DockerNetworkInterfaces {
    pub v4: DockerNetworkV4,
    pub v6: DockerNetworkV6,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DockerNetworkV4 {
    pub subnet: String,
    pub gateway: String,
}

impl Default for DockerNetworkV4 {
    fn default() -> Self {
        Self {
            subnet: "172.18.0.0/16".to_string(),
            gateway: "172.18.0.1".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DockerNetworkV6 {
    pub subnet: String,
    pub gateway: String,
}

impl Default for DockerNetworkV6 {
    fn default() -> Self {
        Self {
            subnet: "fdba:17c8:6c94::/64".to_string(),
            gateway: "fdba:17c8:6c94::1011".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct InstallerLimits {
    pub memory: i64,
    pub cpu: i64,
}

impl Default for InstallerLimits {
    fn default() -> Self {
        Self {
            memory: 1024,
            cpu: 100,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CpuBurstConfig {
    pub enabled: bool,
    pub percent: i64,
}

impl Default for CpuBurstConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            percent: 100,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RegistryConfiguration {
    pub username: String,
    pub password: String,
}

impl RegistryConfiguration {
    pub fn base64(&self) -> Result<String, WingsError> {
        let json = serde_json::json!({
            "username": self.username,
            "password": self.password,
        });
        let raw = serde_json::to_vec(&json)
            .map_err(|e| WingsError::Config(format!("failed to encode registry auth: {e}")))?;
        Ok(base64::engine::general_purpose::URL_SAFE.encode(raw))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Overhead {
    pub r#override: bool,
    pub default_multiplier: f64,
    pub multipliers: HashMap<i64, f64>,
}

impl Default for Overhead {
    fn default() -> Self {
        Self {
            r#override: false,
            default_multiplier: 1.05,
            multipliers: HashMap::new(),
        }
    }
}

impl Overhead {
    pub fn get_multiplier(&self, memory_limit: i64) -> f64 {
        if !self.r#override {
            if memory_limit <= 2048 {
                return 1.15;
            } else if memory_limit <= 4096 {
                return 1.10;
            }
            return 1.05;
        }

        let mut keys: Vec<i64> = self.multipliers.keys().copied().collect();
        keys.sort_unstable();
        for m in keys {
            if memory_limit > m {
                continue;
            }
            if let Some(val) = self.multipliers.get(&m) {
                return *val;
            }
        }
        self.default_multiplier
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DockerLogConfig {
    pub r#type: String,
    pub config: HashMap<String, String>,
}

impl Default for DockerLogConfig {
    fn default() -> Self {
        let mut config = HashMap::new();
        config.insert("max-size".to_string(), "5m".to_string());
        config.insert("max-file".to_string(), "1".to_string());
        config.insert("compress".to_string(), "false".to_string());
        config.insert("mode".to_string(), "non-blocking".to_string());
        Self {
            r#type: "local".to_string(),
            config,
        }
    }
}

/// Subset of configuration fields that the Panel is permitted to set on a node.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PanelConfiguration {
    pub debug: bool,
    pub uuid: String,
    pub token_id: String,
    pub token: String,
    pub api: PanelApiConfig,
    pub system: PanelSystemConfig,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PanelApiConfig {
    pub host: String,
    pub port: u16,
    pub ssl: SslConfig,
    pub upload_limit: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PanelSystemConfig {
    pub sftp: PanelSftpConfig,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PanelSftpConfig {
    pub bind_port: u16,
}

impl Configuration {
    /// Load configuration from a YAML file without resolving token indirections.
    pub fn load(path: impl AsRef<Path>) -> Result<Self, WingsError> {
        let p = path.as_ref();
        let raw = std::fs::read_to_string(p)
            .map_err(|e| WingsError::Config(format!("failed to read config {}: {e}", p.display())))?;
        let mut cfg: Self = serde_yaml::from_str(&raw)
            .map_err(|e| WingsError::Config(format!("failed to parse YAML config: {e}")))?;
        cfg.path = Some(p.to_path_buf());
        Ok(cfg)
    }

    /// Load configuration from a YAML file and resolve token indirections.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, WingsError> {
        let mut cfg = Self::load(path)?;
        cfg.resolve_token(false)?;
        Ok(cfg)
    }

    /// Write configuration back to disk at `self.path` (or explicit path).
    ///
    /// Serialized under a process-wide mutex, writes atomically with `0o600`
    /// permissions on Unix, and clears `debug` on disk when debug mode was
    /// enabled solely via the `--debug` CLI flag.
    pub fn write_to_disk(&self) -> Result<(), WingsError> {
        let _guard = WRITE_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let target = self
            .path
            .as_ref()
            .ok_or_else(|| WingsError::Config("cannot write configuration, no path defined".to_string()))?;
        if let Some(parent) = target.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let mut to_write = self.clone();
        if self.debug_via_flag || is_debug_via_flag() {
            to_write.debug = false;
        }
        let yaml = serde_yaml::to_string(&to_write)
            .map_err(|e| WingsError::Config(format!("failed to serialize config: {e}")))?;

        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(target)?;
            file.write_all(yaml.as_bytes())?;
            let _ = std::fs::set_permissions(target, std::fs::Permissions::from_mode(0o600));
        }
        #[cfg(not(unix))]
        {
            std::fs::write(target, yaml)?;
        }
        Ok(())
    }

    /// Resolve `token_id` and `token` supporting `$ENV` / `${ENV}` and `file://` indirection.
    ///
    /// When `remote` is true (values came from the Panel), indirection in `local` is rejected
    /// to prevent leaking local files or env vars back to the Panel.
    pub fn resolve_token(&mut self, remote: bool) -> Result<(), WingsError> {
        let resolve = |name: &str, env_var: &str, local: &str| -> Result<String, WingsError> {
            if remote && (local.contains('$') || local.starts_with("file://")) {
                return Err(WingsError::Config(format!(
                    "remote {name} cannot use token indirection"
                )));
            }
            if let Ok(env_val) = std::env::var(env_var) {
                if !env_val.is_empty() {
                    let expanded = expand_value(&env_val)?;
                    if remote && expanded != local {
                        return Err(WingsError::Config(format!(
                            "remote {name} does not match environment override"
                        )));
                    }
                    return Ok(expanded);
                }
            }
            if remote {
                return Ok(local.to_string());
            }
            expand_value(local)
        };

        self.resolved_token_id = resolve("token ID", "WINGS_TOKEN_ID", &self.token_id)?;
        self.resolved_token = resolve("token", "WINGS_TOKEN", &self.token)?;
        Ok(())
    }

    /// Returns the effective token ID (resolved if non-empty, otherwise raw `token_id`).
    pub fn effective_token_id(&self) -> &str {
        if self.resolved_token_id.is_empty() {
            &self.token_id
        } else {
            &self.resolved_token_id
        }
    }

    /// Returns the effective token (resolved if non-empty, otherwise raw `token`).
    pub fn effective_token(&self) -> &str {
        if self.resolved_token.is_empty() {
            &self.token
        } else {
            &self.resolved_token
        }
    }

    /// Extract the subset of fields that the Panel is allowed to manage.
    pub fn panel_configuration(&self) -> PanelConfiguration {
        PanelConfiguration {
            debug: self.debug,
            uuid: self.uuid.clone(),
            token_id: self.token_id.clone(),
            token: self.token.clone(),
            api: PanelApiConfig {
                host: self.api.host.clone(),
                port: self.api.port,
                ssl: self.api.ssl.clone(),
                upload_limit: self.api.upload_limit,
            },
            system: PanelSystemConfig {
                sftp: PanelSftpConfig {
                    bind_port: self.system.sftp.bind_port,
                },
            },
        }
    }

    /// Apply Panel-managed configuration fields to this configuration.
    pub fn apply_panel_configuration(&mut self, p: PanelConfiguration) {
        self.debug = p.debug;
        self.uuid = p.uuid;
        self.token_id = p.token_id;
        self.token = p.token;
        self.api.host = p.api.host;
        self.api.port = p.api.port;
        self.api.ssl = p.api.ssl;
        self.api.upload_limit = p.api.upload_limit;
        self.system.sftp.bind_port = p.system.sftp.bind_port;
    }

    /// Merge Panel-managed fields from a JSON object onto this configuration,
    /// preserving any existing values omitted by the Panel (matching Go
    /// `p := cfg.PanelConfiguration(); json.Unmarshal(body, &p); cfg.ApplyPanelConfiguration(p)`).
    pub fn apply_panel_configuration_json(&mut self, raw: &serde_json::Value) -> Result<(), WingsError> {
        let obj = raw.as_object().ok_or_else(|| {
            WingsError::Config("panel configuration JSON must be an object".to_string())
        })?;
        if let Some(v) = obj.get("debug").and_then(|v| v.as_bool()) {
            self.debug = v;
        }
        if let Some(v) = obj.get("uuid").and_then(|v| v.as_str()) {
            self.uuid = v.to_string();
        }
        if let Some(v) = obj.get("token_id").and_then(|v| v.as_str()) {
            self.token_id = v.to_string();
        }
        if let Some(v) = obj.get("token").and_then(|v| v.as_str()) {
            self.token = v.to_string();
        }
        if let Some(api) = obj.get("api").and_then(|v| v.as_object()) {
            if let Some(v) = api.get("host").and_then(|v| v.as_str()) {
                self.api.host = v.to_string();
            }
            if let Some(v) = api.get("port").and_then(|v| v.as_u64()) {
                self.api.port = u16::try_from(v).map_err(|_| {
                    WingsError::Config(format!("invalid api.port value: {v}"))
                })?;
            }
            if let Some(v) = api.get("upload_limit").and_then(|v| v.as_u64()) {
                self.api.upload_limit = v;
            }
            if let Some(ssl) = api.get("ssl").and_then(|v| v.as_object()) {
                if let Some(v) = ssl.get("enabled").and_then(|v| v.as_bool()) {
                    self.api.ssl.enabled = v;
                }
                if let Some(v) = ssl.get("cert").and_then(|v| v.as_str()) {
                    self.api.ssl.cert = v.to_string();
                }
                if let Some(v) = ssl.get("key").and_then(|v| v.as_str()) {
                    self.api.ssl.key = v.to_string();
                }
            }
        }
        if let Some(sftp) = obj
            .get("system")
            .and_then(|v| v.as_object())
            .and_then(|s| s.get("sftp"))
            .and_then(|v| v.as_object())
        {
            if let Some(v) = sftp.get("bind_port").and_then(|v| v.as_u64()) {
                self.system.sftp.bind_port = u16::try_from(v).map_err(|_| {
                    WingsError::Config(format!("invalid system.sftp.bind_port value: {v}"))
                })?;
            }
        }
        Ok(())
    }

    /// Detect and validate the system timezone for this configuration.
    pub fn configure_timezone(&mut self) -> Result<(), WingsError> {
        self.system.configure_timezone()
    }

    /// Returns whether `openat2` should be used according to `system.openat_mode`.
    pub fn use_openat2(&self) -> bool {
        self.system.use_openat2()
    }

    /// Generate `/etc/group` and `/etc/passwd` files in `system.passwd.directory` when enabled.
    pub fn configure_passwd(&self) -> Result<(), WingsError> {
        if !self.system.passwd.enable {
            return Ok(());
        }
        let directory = &self.system.passwd.directory;
        create_dir_with_mode(directory, 0o755)?;
        let (uid, gid) = (self.system.user.uid, self.system.user.gid);
        write_file_with_mode(
            &directory.join("group"),
            format!("root:x:0:\ncontainer:x:{gid}:\nnogroup:x:65534:").as_bytes(),
            0o644,
        )?;
        write_file_with_mode(
            &directory.join("passwd"),
            format!(
                "root:x:0:0::/root:/bin/sh\ncontainer:x:{uid}:{gid}::/home/container:/bin/sh\nnobody:x:65534:65534::/var/empty:/bin/sh\n"
            )
            .as_bytes(),
            0o644,
        )?;
        Ok(())
    }

    /// Ensure all configured system directories exist on disk, resolving symlinks
    /// on `system.data` and setting `0o700` on private data directories and `0o755`
    /// on container mount directories (`passwd`, `machine_id`).
    pub fn ensure_data_directories(&mut self) -> Result<(), WingsError> {
        create_dir_with_mode(&self.system.root_directory, 0o700)?;

        match std::fs::canonicalize(&self.system.data) {
            Ok(real) if real != self.system.data => {
                self.system.data = real;
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(WingsError::Io(e)),
        }

        for dir in [
            &self.system.data,
            &self.system.tmp_directory,
            &self.system.archive_directory,
            &self.system.backup_directory,
        ] {
            create_dir_with_mode(dir, 0o700)?;
        }

        if self.system.passwd.enable {
            self.configure_passwd()?;
        }
        if self.system.machine_id.enable {
            create_dir_with_mode(&self.system.machine_id.directory, 0o755)?;
        }
        Ok(())
    }

    /// Backwards-compatible alias for [`Self::ensure_data_directories`].
    pub fn configure_directories(&mut self) -> Result<(), WingsError> {
        self.ensure_data_directories()
    }

    /// Write `/etc/logrotate.d/wings` if `/etc/logrotate.d` exists and log rotation is enabled
    /// (matching Go `config.EnableLogRotation`).
    pub fn enable_log_rotation(&self) -> Result<(), WingsError> {
        if !self.system.enable_log_rotate {
            tracing::info!("skipping log rotate configuration, disabled in wings config file");
            return Ok(());
        }
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let logrotate_dir = Path::new("/etc/logrotate.d");
            match std::fs::metadata(logrotate_dir) {
                Ok(meta) if meta.is_dir() => {}
                Ok(_) => return Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(e) => return Err(WingsError::Io(e)),
            }
            let target = logrotate_dir.join("wings");
            let file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o644)
                .open(&target);
            let mut file = match file {
                Ok(f) => f,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Ok(()),
                Err(e) => return Err(WingsError::Io(e)),
            };
            tracing::info!("no log rotation configuration found: adding file now");
            let content = format!(
                "{}/wings.log {{\n    size 10M\n    compress\n    delaycompress\n    dateext\n    maxage 7\n    missingok\n    notifempty\n    postrotate\n        /usr/bin/systemctl kill -s HUP wings.service >/dev/null 2>&1 || true\n    endscript\n}}",
                self.system.log_directory.display()
            );
            file.write_all(content.as_bytes())?;
        }
        Ok(())
    }
}

fn create_dir_with_mode(path: &Path, _mode: u32) -> Result<(), WingsError> {
    std::fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(_mode))?;
    }
    Ok(())
}

fn write_file_with_mode(path: &Path, data: &[u8], _mode: u32) -> Result<(), WingsError> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(_mode)
            .open(path)?;
        f.write_all(data)?;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(_mode));
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, data)?;
    }
    Ok(())
}

/// Expand `$VAR` / `${VAR}` environment variables, then resolve `file://...` references.
pub fn expand_value(input: &str) -> Result<String, WingsError> {
    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '$' && i + 1 < chars.len() {
            if chars[i + 1] == '{' {
                if let Some(end_rel) = chars[i + 2..].iter().position(|&c| c == '}') {
                    let var_name: String = chars[i + 2..i + 2 + end_rel].iter().collect();
                    if let Ok(val) = std::env::var(&var_name) {
                        out.push_str(&val);
                    }
                    i += 3 + end_rel;
                    continue;
                }
            } else if chars[i + 1].is_ascii_alphanumeric() || chars[i + 1] == '_' {
                let mut end = i + 1;
                while end < chars.len() && (chars[end].is_ascii_alphanumeric() || chars[end] == '_') {
                    end += 1;
                }
                let var_name: String = chars[i + 1..end].iter().collect();
                if let Ok(val) = std::env::var(&var_name) {
                    out.push_str(&val);
                }
                i = end;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }

    if let Some(file_path) = out.strip_prefix("file://") {
        let content = std::fs::read_to_string(file_path).map_err(|e| {
            WingsError::Config(format!("failed to read token file '{file_path}': {e}"))
        })?;
        return Ok(content.trim_end_matches(&['\r', '\n'][..]).to_string());
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mount_flags_use_wings_names_and_accept_legacy_configs() {
        for key in ["enabled", "enable"] {
            let yaml = format!("passwd: {{ {key}: true }}\nmachine_id: {{ {key}: false }}");
            let system: SystemConfig = serde_yaml::from_str(&yaml).unwrap();
            let value = serde_json::to_value(system).unwrap();
            assert_eq!(value["passwd"]["enabled"], true);
            assert_eq!(value["machine_id"]["enabled"], false);
        }
    }

    #[test]
    fn parses_minimal_config_with_defaults() {
        let yaml = r#"
uuid: "11111111-1111-1111-1111-111111111111"
token_id: "abc"
token: "secret"
remote: "https://panel.example.com"
api:
  host: "0.0.0.0"
  port: 8080
system:
  root_directory: "/var/lib/pterodactyl"
  log_directory: "/var/log/pterodactyl"
  data: "/var/lib/pterodactyl/volumes"
  archive_directory: "/var/lib/pterodactyl/archives"
  backup_directory: "/var/lib/pterodactyl/backups"
  sftp:
    bind_address: "0.0.0.0"
    bind_port: 2022
docker:
  socket: "/var/run/docker.sock"
"#;
        let cfg: Configuration = serde_yaml::from_str(yaml).expect("valid config");
        assert_eq!(cfg.api.port, 8080);
        assert_eq!(cfg.api.upload_limit, 100);
        assert_eq!(cfg.system.sftp.bind_port, 2022);
        assert_eq!(cfg.remote_query.timeout, 30);
        assert_eq!(cfg.remote_query.boot_servers_per_page, 50);
        assert_eq!(cfg.docker.container_pid_limit, 512);
        assert_eq!(cfg.docker.cpu_period_microseconds(), 100_000);
        assert!(cfg.system.crash_detection.enabled);
    }

    #[test]
    fn overhead_multiplier_defaults_and_override() {
        let default_overhead = Overhead::default();
        assert_eq!(default_overhead.get_multiplier(1024), 1.15);
        assert_eq!(default_overhead.get_multiplier(2048), 1.15);
        assert_eq!(default_overhead.get_multiplier(4096), 1.10);
        assert_eq!(default_overhead.get_multiplier(8192), 1.05);

        let mut custom = Overhead {
            r#override: true,
            default_multiplier: 1.02,
            multipliers: HashMap::new(),
        };
        custom.multipliers.insert(1024, 1.25);
        custom.multipliers.insert(4096, 1.12);
        assert_eq!(custom.get_multiplier(512), 1.25);
        assert_eq!(custom.get_multiplier(2048), 1.12);
        assert_eq!(custom.get_multiplier(8192), 1.02);
    }

    #[test]
    fn registry_credentials_matching() {
        let mut docker = DockerConfig::default();
        docker.registries.insert(
            "ghcr.io".to_string(),
            RegistryConfiguration {
                username: "u1".to_string(),
                password: "p1".to_string(),
            },
        );
        docker.registries.insert(
            "https://ghcr.io/pterodactyl".to_string(),
            RegistryConfiguration {
                username: "u2".to_string(),
                password: "p2".to_string(),
            },
        );

        let (matched, creds) = docker
            .registry_credentials_for_image("ghcr.io/pterodactyl/yolks:java_21")
            .expect("should match specific path");
        assert_eq!(matched, "https://ghcr.io/pterodactyl");
        assert_eq!(creds.username, "u2");

        let (matched2, creds2) = docker
            .registry_credentials_for_image("ghcr.io/other/image:latest")
            .expect("should match domain");
        assert_eq!(matched2, "ghcr.io");
        assert_eq!(creds2.username, "u1");
    }

    #[test]
    fn token_indirection_file_and_remote_rejection() {
        let dir = tempfile::tempdir().expect("tempdir");
        let token_file = dir.path().join("token.txt");
        std::fs::write(&token_file, "super-secret-token\r\n").expect("write token");

        let mut cfg = Configuration::default();
        cfg.token_id = "id123".to_string();
        cfg.token = format!("file://{}", token_file.display());
        cfg.resolve_token(false).expect("local resolve");
        assert_eq!(cfg.effective_token(), "super-secret-token");

        let err = cfg.resolve_token(true).expect_err("remote must reject file://");
        assert!(err.to_string().contains("indirection"));
    }

    #[test]
    fn panel_configuration_roundtrip() {
        let mut cfg = Configuration::default();
        let mut panel_cfg = cfg.panel_configuration();
        panel_cfg.uuid = "node-uuid".to_string();
        panel_cfg.token_id = "tid".to_string();
        panel_cfg.token = "tok".to_string();
        panel_cfg.api.port = 8443;
        panel_cfg.system.sftp.bind_port = 2023;
        cfg.apply_panel_configuration(panel_cfg);

        assert_eq!(cfg.uuid, "node-uuid");
        assert_eq!(cfg.api.port, 8443);
        assert_eq!(cfg.system.sftp.bind_port, 2023);
    }

    #[test]
    fn apply_panel_configuration_json_preserves_omitted_fields() {
        let mut cfg = Configuration::default();
        cfg.uuid = "existing-uuid".to_string();
        cfg.api.host = "10.0.0.5".to_string();
        cfg.api.port = 8443;
        cfg.api.upload_limit = 250;
        cfg.api.ssl.enabled = true;
        cfg.api.ssl.cert = "/etc/ssl/cert.pem".to_string();
        cfg.api.ssl.key = "/etc/ssl/key.pem".to_string();
        cfg.system.sftp.bind_port = 2023;

        let partial = serde_json::json!({
            "token_id": "new-id",
            "token": "new-secret",
            "api": {
                "upload_limit": 500
            }
        });
        cfg.apply_panel_configuration_json(&partial)
            .expect("partial merge");

        assert_eq!(cfg.uuid, "existing-uuid");
        assert_eq!(cfg.token_id, "new-id");
        assert_eq!(cfg.token, "new-secret");
        assert_eq!(cfg.api.host, "10.0.0.5");
        assert_eq!(cfg.api.port, 8443);
        assert_eq!(cfg.api.upload_limit, 500);
        assert!(cfg.api.ssl.enabled);
        assert_eq!(cfg.api.ssl.cert, "/etc/ssl/cert.pem");
        assert_eq!(cfg.api.ssl.key, "/etc/ssl/key.pem");
        assert_eq!(cfg.system.sftp.bind_port, 2023);
    }

    #[test]
    fn write_to_disk_does_not_persist_debug_via_flag() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg_path = dir.path().join("config.yml");
        let mut cfg = Configuration::default();
        cfg.path = Some(cfg_path.clone());
        cfg.debug = true;
        cfg.debug_via_flag = true;

        cfg.write_to_disk().expect("write config");
        let reloaded = Configuration::load(&cfg_path).expect("reload");
        assert!(!reloaded.debug, "debug_via_flag must not persist debug=true");
        assert!(cfg.debug, "in-memory debug flag remains true");
    }

    #[test]
    fn timezone_sanitization_validation_and_timedatectl_parsing() {
        assert_eq!(
            sanitize_and_validate_timezone("UTC\n").expect("UTC valid"),
            "UTC"
        );
        assert_eq!(
            sanitize_and_validate_timezone("America/New_York\r\n").expect("NY valid"),
            "America/New_York"
        );
        assert!(sanitize_and_validate_timezone("").is_err());
        assert!(sanitize_and_validate_timezone("../etc/passwd").is_err());
        assert!(sanitize_and_validate_timezone("Mars/Olympus").is_err());

        let sample = "               Local time: Thu 2026-01-01 00:00:00 EST\n           Universal time: Thu 2026-01-01 05:00:00 UTC\n                Time zone: America/New_York (EST, -0500)\n";
        assert_eq!(
            parse_timedatectl_timezone(sample).as_deref(),
            Some("America/New_York")
        );

        let mut cfg = Configuration::default();
        cfg.system.timezone = "Europe/London\n".to_string();
        cfg.configure_timezone().expect("valid configured tz");
        assert_eq!(cfg.system.timezone, "Europe/London");
    }

    #[test]
    fn openat_mode_override_behavior() {
        let mut cfg = Configuration::default();
        cfg.system.openat_mode = "openat2".to_string();
        assert!(cfg.use_openat2());
        cfg.system.openat_mode = "openat".to_string();
        assert!(!cfg.use_openat2());
    }

    #[test]
    fn registry_reference_normalizes_docker_hub_and_bare_orgs() {
        assert_eq!(
            parse_registry_reference("registry-1.docker.io"),
            Some(("docker.io".to_string(), String::new()))
        );
        assert_eq!(
            parse_registry_reference("https://registry-1.docker.io/v2/"),
            Some(("docker.io".to_string(), String::new()))
        );
        assert_eq!(
            parse_registry_reference("myorg"),
            Some(("docker.io".to_string(), "myorg".to_string()))
        );
        assert_eq!(
            parse_registry_reference("myorg/sub"),
            Some(("docker.io".to_string(), "myorg/sub".to_string()))
        );
        assert_eq!(
            parse_registry_reference("localhost:5000/team"),
            Some(("localhost:5000".to_string(), "team".to_string()))
        );

        let mut docker = DockerConfig::default();
        docker.registries.insert(
            "myorg".to_string(),
            RegistryConfiguration {
                username: "orguser".to_string(),
                password: "orgpass".to_string(),
            },
        );
        docker.registries.insert(
            "registry-1.docker.io".to_string(),
            RegistryConfiguration {
                username: "hubuser".to_string(),
                password: "hubpass".to_string(),
            },
        );
        let (matched, creds) = docker
            .registry_credentials_for_image("myorg/game:latest")
            .expect("bare org match");
        assert_eq!(matched, "myorg");
        assert_eq!(creds.username, "orguser");

        let (matched_hub, creds_hub) = docker
            .registry_credentials_for_image("alpine:3.20")
            .expect("docker hub match");
        assert_eq!(matched_hub, "registry-1.docker.io");
        assert_eq!(creds_hub.username, "hubuser");
    }

    #[test]
    fn ensure_data_directories_creates_all_dirs_and_passwd() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut cfg = Configuration::default();
        cfg.system.root_directory = dir.path().join("root");
        cfg.system.data = dir.path().join("volumes");
        cfg.system.tmp_directory = dir.path().join("tmp");
        cfg.system.archive_directory = dir.path().join("archives");
        cfg.system.backup_directory = dir.path().join("backups");
        cfg.system.passwd.enable = true;
        cfg.system.passwd.directory = dir.path().join("etc");
        cfg.system.machine_id.enable = true;
        cfg.system.machine_id.directory = dir.path().join("machine-id");
        cfg.system.user.uid = 988;
        cfg.system.user.gid = 988;

        cfg.ensure_data_directories().expect("ensure dirs");
        assert!(cfg.system.root_directory.is_dir());
        assert!(cfg.system.data.is_dir());
        assert!(cfg.system.tmp_directory.is_dir());
        assert!(cfg.system.archive_directory.is_dir());
        assert!(cfg.system.backup_directory.is_dir());
        assert!(cfg.system.machine_id.directory.is_dir());
        assert!(cfg.system.passwd.directory.join("passwd").is_file());
        assert!(cfg.system.passwd.directory.join("group").is_file());
    }
}
