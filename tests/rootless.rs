#![cfg(target_os = "linux")]

use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use russh_sftp::protocol::{FileAttributes, OpenFlags};
use russh_sftp::server::Handler;
use serde_json::json;
use tempfile::TempDir;
use tokio::sync::{Mutex as AsyncMutex, MutexGuard as AsyncMutexGuard, RwLock as AsyncRwLock};
use tower::ServiceExt;
use uuid::Uuid;

use wings::config::{
    ApiConfig, BackupsConfig, Configuration, RootlessConfig, SftpConfig, SystemConfig, UserConfig,
    set_global,
};
use wings::events::EventBus;
use wings::panel::PanelClient;
use wings::parser::{ConfigurationFile, TemplatableConfig};
use wings::router::backend::WingsServerBackend;
use wings::router::build_router_with_state;
use wings::router::state::RouterState;
use wings::server::backup::{LocalBackup, RestoreOptions};
use wings::server::configuration::ServerConfiguration;
use wings::server::filesystem::Filesystem;
use wings::server::manager::{Server, ServerManager};
use wings::server::transfer;
use wings::sftp::handler::SftpHandler;
use wings::sftp::permissions::SftpSessionContext;

fn current_ids() -> (u32, u32) {
    // SAFETY: geteuid/getegid have no preconditions and cannot fail on Linux.
    unsafe { (libc::geteuid(), libc::getegid()) }
}

fn differing_owner(current: (u32, u32)) -> (u32, u32) {
    let uid = if current.0 == 12345 { 12347 } else { 12345 };
    let gid = if current.1 == 12346 { 12348 } else { 12346 };
    assert_ne!((uid, gid), current);
    (uid, gid)
}

fn symlink_meta(path: &Path) -> std::fs::Metadata {
    std::fs::symlink_metadata(path)
        .unwrap_or_else(|e| panic!("symlink_metadata({}): {e}", path.display()))
}

fn assert_owner(path: &Path, expected: (u32, u32)) -> std::fs::Metadata {
    let meta = symlink_meta(path);
    assert_eq!(
        (meta.uid(), meta.gid()),
        expected,
        "unexpected owner for {}",
        path.display()
    );
    meta
}

fn assert_dir_owner(path: &Path, expected: (u32, u32)) -> std::fs::Metadata {
    let meta = assert_owner(path, expected);
    assert!(meta.is_dir(), "expected directory at {}", path.display());
    meta
}

fn assert_file_owner(
    path: &Path,
    expected: (u32, u32),
    expected_len: Option<u64>,
) -> std::fs::Metadata {
    let meta = assert_owner(path, expected);
    assert!(meta.is_file(), "expected regular file at {}", path.display());
    if let Some(len) = expected_len {
        assert_eq!(meta.len(), len, "unexpected size for {}", path.display());
    }
    meta
}

fn assert_symlink_owner(
    path: &Path,
    expected: (u32, u32),
    expected_target: Option<&Path>,
) -> std::fs::Metadata {
    let meta = assert_owner(path, expected);
    assert!(meta.is_symlink(), "expected symlink at {}", path.display());
    if let Some(target) = expected_target {
        assert_eq!(
            std::fs::read_link(path).unwrap(),
            target,
            "unexpected symlink target for {}",
            path.display()
        );
    }
    meta
}

static GLOBAL_CFG_LOCK: AsyncMutex<()> = AsyncMutex::const_new(());

fn lock_global_cfg() -> AsyncMutexGuard<'static, ()> {
    GLOBAL_CFG_LOCK.blocking_lock()
}

async fn lock_global_cfg_async() -> AsyncMutexGuard<'static, ()> {
    GLOBAL_CFG_LOCK.lock().await
}

fn make_global_cfg(rootless_enabled: bool, uid: u32, gid: u32, write_limit: i64) -> Configuration {
    Configuration {
        system: SystemConfig {
            user: UserConfig {
                rootless: RootlessConfig {
                    enabled: rootless_enabled,
                    container_uid: uid,
                    container_gid: gid,
                },
                uid,
                gid,
            },
            backups: BackupsConfig {
                write_limit,
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    }
}

fn set_rootless_global_cfg() {
    set_global(make_global_cfg(true, 0, 0, 0));
}

fn setup_fs(dir: &TempDir, denylist: &[&str]) -> (Arc<Filesystem>, (u32, u32)) {
    let deny: Vec<String> = denylist.iter().map(|s| (*s).to_string()).collect();
    let fs = Filesystem::new(dir.path(), 64 * 1024 * 1024, &deny).unwrap();
    assert_eq!(fs.owner(), (0, 0));
    let owner = current_ids();
    (Arc::new(fs), owner)
}

fn verify_differing_owner_no_unintended_changes(
    fs: &Filesystem,
    rel_path: &str,
    disk_path: &Path,
    current: (u32, u32),
) {
    // Only non-root processes lack CAP_CHOWN; root CI (euid == 0) would perform real lchown
    // if Filesystem::set_owner is pointed at a different uid.
    if current.0 == 0 {
        return;
    }

    let diff = differing_owner(current);
    let before = symlink_meta(disk_path);
    fs.set_owner(diff.0, diff.1);

    // chown_all ignores per-entry lchown EPERM and leaves metadata untouched.
    fs.chown_all().unwrap();
    let after_all = symlink_meta(disk_path);
    assert_eq!((after_all.uid(), after_all.gid()), current);
    assert_eq!(after_all.mode(), before.mode());
    assert_eq!(after_all.len(), before.len());
    assert_eq!(after_all.ino(), before.ino());

    // Direct chown_path surfaces EPERM without altering target metadata.
    assert!(fs.chown_path(rel_path).is_err());
    let after_path = symlink_meta(disk_path);
    assert_eq!((after_path.uid(), after_path.gid()), current);
    assert_eq!(after_path.mode(), before.mode());
    assert_eq!(after_path.len(), before.len());
    assert_eq!(after_path.ino(), before.ino());

    fs.set_owner(current.0, current.1);
}

#[tokio::test]
async fn rootless_http_filesystem_paths() {
    let _cfg_guard = lock_global_cfg_async().await;
    let root = TempDir::new().unwrap();
    let server_dir = root.path().join("volumes/srv-1");
    let backup_dir = root.path().join("backups");
    let bus = EventBus::new(16);

    let owner = current_ids();
    let diff = differing_owner(owner);

    let app_cfg = Configuration {
        token: "test-daemon-token".to_string(),
        api: ApiConfig {
            host: "127.0.0.1".to_string(),
            port: 8080,
            upload_limit: 10,
            ..Default::default()
        },
        system: SystemConfig {
            root_directory: root.path().to_path_buf(),
            log_directory: root.path().join("logs"),
            data: root.path().join("volumes"),
            archive_directory: root.path().join("archives"),
            backup_directory: backup_dir,
            tmp_directory: root.path().join("tmp"),
            user: UserConfig {
                rootless: RootlessConfig {
                    enabled: true,
                    container_uid: diff.0,
                    container_gid: diff.1,
                },
                uid: diff.0,
                gid: diff.1,
            },
            sftp: SftpConfig::default(),
            ..Default::default()
        },
        ..Default::default()
    };
    set_global(app_cfg.clone());

    let mut scfg = ServerConfiguration::default();
    scfg.uuid = "srv-1".to_string();
    scfg.build.disk_space = 64;
    let srv = Arc::new(Server::new(scfg, &server_dir, bus.clone()).unwrap());
    assert_eq!(srv.filesystem().owner(), (0, 0));

    let manager = Arc::new(ServerManager::new(bus));
    manager.add(Arc::clone(&srv)).await;

    let backend = Arc::new(WingsServerBackend::new(
        manager,
        Arc::new(AsyncRwLock::new(app_cfg.clone())),
        PanelClient::new("http://127.0.0.1:0", "id", "tok"),
        None,
    ));
    let app = build_router_with_state(RouterState::new(app_cfg, backend));

    let post_json = |uri: &str, body: serde_json::Value| {
        Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(header::AUTHORIZATION, "Bearer test-daemon-token")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap()
    };

    let res = app
        .clone()
        .oneshot(post_json(
            "/api/servers/srv-1/files/create-directory",
            json!({"name": "sub/nested", "path": "/"}),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NO_CONTENT);

    let payload = b"hello-rootless";
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/servers/srv-1/files/write?file=/sub/nested/hello.txt")
                .header(header::AUTHORIZATION, "Bearer test-daemon-token")
                .header(header::CONTENT_LENGTH, payload.len().to_string())
                .body(Body::from(payload.as_slice()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NO_CONTENT);

    let res = app
        .clone()
        .oneshot(post_json(
            "/api/servers/srv-1/files/copy",
            json!({"location": "/sub/nested/hello.txt"}),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NO_CONTENT);

    let res = app
        .clone()
        .oneshot(post_json(
            "/api/servers/srv-1/files/compress",
            json!({"root": "/sub/nested", "files": ["hello.txt"]}),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = res.into_body().collect().await.unwrap().to_bytes();
    let stat: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let archive_name = stat["name"].as_str().unwrap().to_string();

    let res = app
        .clone()
        .oneshot(post_json(
            "/api/servers/srv-1/files/delete",
            json!({"root": "/sub/nested", "files": ["hello.txt"]}),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NO_CONTENT);

    let res = app
        .clone()
        .oneshot(post_json(
            "/api/servers/srv-1/files/decompress",
            json!({"root": "/sub/nested", "file": archive_name}),
        ))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NO_CONTENT);

    assert_dir_owner(&server_dir.join("sub"), owner);
    assert_dir_owner(&server_dir.join("sub/nested"), owner);
    assert_file_owner(
        &server_dir.join("sub/nested/hello.txt"),
        owner,
        Some(payload.len() as u64),
    );
    assert_file_owner(
        &server_dir.join("sub/nested/hello copy.txt"),
        owner,
        Some(payload.len() as u64),
    );
    assert_file_owner(&server_dir.join("sub/nested").join(&archive_name), owner, None);

    // Internal symlink and external symlink containment under chown_all.
    srv.filesystem()
        .symlink_file("sub/nested/hello.txt", "internal_link.txt")
        .unwrap();
    assert_symlink_owner(
        &server_dir.join("internal_link.txt"),
        owner,
        Some(Path::new("sub/nested/hello.txt")),
    );

    let ext_dir = TempDir::new().unwrap();
    let ext_target = ext_dir.path().join("outside.txt");
    std::fs::write(&ext_target, b"outside").unwrap();
    let ext_link = server_dir.join("ext_link");
    std::os::unix::fs::symlink(&ext_target, &ext_link).unwrap();
    let ext_dir_link = server_dir.join("ext_dir_link");
    std::os::unix::fs::symlink(ext_dir.path(), &ext_dir_link).unwrap();

    let before_ext_meta = assert_file_owner(&ext_target, owner, Some(7));
    assert_symlink_owner(&ext_link, owner, Some(ext_target.as_path()));
    assert_symlink_owner(&ext_dir_link, owner, Some(ext_dir.path()));

    // Point owner to a differing UID/GID so should_chown() is true and chown_all()
    // actually walks the server tree, including external symlinks.
    srv.filesystem().set_owner(diff.0, diff.1);
    srv.filesystem().chown_all().unwrap();
    srv.filesystem().set_owner(owner.0, owner.1);

    let expected_link_owner = if owner.0 == 0 { diff } else { owner };
    assert_symlink_owner(&ext_link, expected_link_owner, Some(ext_target.as_path()));
    assert_symlink_owner(&ext_dir_link, expected_link_owner, Some(ext_dir.path()));
    let after_ext_meta = assert_file_owner(&ext_target, owner, Some(before_ext_meta.len()));
    assert_eq!(after_ext_meta.mode(), before_ext_meta.mode());
    assert_eq!(after_ext_meta.ino(), before_ext_meta.ino());

    verify_differing_owner_no_unintended_changes(
        srv.filesystem(),
        "sub/nested/hello.txt",
        &server_dir.join("sub/nested/hello.txt"),
        owner,
    );
}

#[tokio::test]
async fn rootless_sftp_handler_paths() {
    let _cfg_guard = lock_global_cfg_async().await;
    set_rootless_global_cfg();
    let dir = TempDir::new().unwrap();
    let (fs, owner) = setup_fs(&dir, &[]);
    assert_dir_owner(dir.path(), owner);
    assert!(!dir.path().join("sftp_dir").exists());
    let ctx = SftpSessionContext {
        user_uuid: "u-1".to_string(),
        server_uuid: "srv-1".to_string(),
        server_root: dir.path().to_path_buf(),
        permissions: vec!["*".to_string()],
        read_only: false,
        protected_state: false,
        protected_check: None,
        denylist: vec![],
    };
    let mut handler = SftpHandler::new(ctx, "127.0.0.1").with_filesystem(Arc::clone(&fs));

    handler
        .mkdir(1, "/sftp_dir/sub".to_string(), FileAttributes::default())
        .await
        .unwrap();
    let h = handler
        .open(
            2,
            "/sftp_dir/sub/a.txt".to_string(),
            OpenFlags::WRITE | OpenFlags::CREATE,
            FileAttributes::default(),
        )
        .await
        .unwrap();
    handler
        .write(3, h.handle.clone(), 0, b"sftp-bytes".to_vec())
        .await
        .unwrap();
    handler.close(4, h.handle).await.unwrap();

    handler
        .rename(
            5,
            "/sftp_dir/sub/a.txt".to_string(),
            "/sftp_dir/sub/b.txt".to_string(),
        )
        .await
        .unwrap();
    handler
        .symlink(
            6,
            "b.txt".to_string(),
            "/sftp_dir/sub/link.txt".to_string(),
        )
        .await
        .unwrap();

    assert_dir_owner(&dir.path().join("sftp_dir"), owner);
    assert_dir_owner(&dir.path().join("sftp_dir/sub"), owner);
    assert_file_owner(&dir.path().join("sftp_dir/sub/b.txt"), owner, Some(10));
    assert_eq!(
        std::fs::read(dir.path().join("sftp_dir/sub/b.txt")).unwrap(),
        b"sftp-bytes"
    );
    assert_symlink_owner(
        &dir.path().join("sftp_dir/sub/link.txt"),
        owner,
        Some(Path::new("b.txt")),
    );
    assert!(std::fs::symlink_metadata(dir.path().join("sftp_dir/sub/a.txt")).is_err());

    verify_differing_owner_no_unintended_changes(
        &fs,
        "sftp_dir/sub/b.txt",
        &dir.path().join("sftp_dir/sub/b.txt"),
        owner,
    );
}

#[test]
fn rootless_parser_config_rewrite() {
    let _cfg_guard = lock_global_cfg();
    set_rootless_global_cfg();
    let dir = TempDir::new().unwrap();
    let (fs, owner) = setup_fs(&dir, &[]);
    let initial_json = br#"{"port":1234}"#;
    fs.write_file("config.json", initial_json).unwrap();
    let before_json = assert_file_owner(
        &dir.path().join("config.json"),
        owner,
        Some(initial_json.len() as u64),
    );
    fs.symlink_file("config.json", "config_link.json").unwrap();
    assert!(!dir.path().join("cfg").exists());

    let mut props: ConfigurationFile = serde_json::from_str(
        r#"{"file":"cfg/server.properties","parser":"properties","replace":[{"match":"server-port","replace_with":"25565"}]}"#,
    )
    .unwrap();
    props
        .parse_and_write_with_fs(&fs, &TemplatableConfig::default())
        .unwrap();

    let mut json_cfg: ConfigurationFile = serde_json::from_str(
        r#"{"file":"config.json","parser":"json","replace":[{"match":"port","replace_with":25577}]}"#,
    )
    .unwrap();
    json_cfg
        .parse_and_write_with_fs(&fs, &TemplatableConfig::default())
        .unwrap();

    let props_text = std::fs::read_to_string(dir.path().join("cfg/server.properties")).unwrap();
    assert!(props_text.contains("server-port=25565"));
    let json_val: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.path().join("config.json")).unwrap()).unwrap();
    assert_eq!(json_val["port"], 25577);

    assert_dir_owner(&dir.path().join("cfg"), owner);
    assert_file_owner(&dir.path().join("cfg/server.properties"), owner, None);
    let after_json = assert_file_owner(&dir.path().join("config.json"), owner, None);
    assert_eq!(after_json.mode(), before_json.mode());
    assert_symlink_owner(
        &dir.path().join("config_link.json"),
        owner,
        Some(Path::new("config.json")),
    );

    verify_differing_owner_no_unintended_changes(
        &fs,
        "config.json",
        &dir.path().join("config.json"),
        owner,
    );
}

#[test]
fn rootless_protected_backup_restore() {
    let _cfg_guard = lock_global_cfg();
    set_rootless_global_cfg();
    let src_dir = TempDir::new().unwrap();
    let dst_dir = TempDir::new().unwrap();
    let backup_dir = TempDir::new().unwrap();

    let (src_fs, owner) = setup_fs(&src_dir, &["*.key"]);
    src_fs.write_file("world/level.dat", b"world-bytes").unwrap();
    std::fs::write(src_dir.path().join("secret.key"), b"protected-key").unwrap();
    src_fs.symlink_file("world/level.dat", "link.dat").unwrap();

    let before_secret = assert_file_owner(&src_dir.path().join("secret.key"), owner, Some(13));
    assert_dir_owner(&src_dir.path().join("world"), owner);
    assert_file_owner(&src_dir.path().join("world/level.dat"), owner, Some(11));
    assert_symlink_owner(
        &src_dir.path().join("link.dat"),
        owner,
        Some(Path::new("world/level.dat")),
    );
    assert!(!dst_dir.path().join("world").exists());
    assert!(!dst_dir.path().join("secret.key").exists());

    let backup = LocalBackup::new(
        Uuid::new_v4().hyphenated().to_string(),
        "",
        backup_dir.path(),
    );
    backup.generate(&src_fs, "").unwrap();

    let (dst_fs, dst_owner) = setup_fs(&dst_dir, &["*.key"]);
    assert_eq!(dst_owner, owner);
    // Even when uid/gid differ from current euid/egid (including under root CI),
    // rootless: true must not chown restored entries to the differing uid/gid.
    let diff = differing_owner(owner);
    let opts = RestoreOptions {
        rootless: true,
        uid: Some(diff.0),
        gid: Some(diff.1),
        ..Default::default()
    };
    backup
        .restore_with_options(&dst_fs, true, &opts, |_| {})
        .unwrap();

    assert_eq!(
        std::fs::read(dst_dir.path().join("secret.key")).unwrap(),
        b"protected-key"
    );
    assert_dir_owner(&dst_dir.path().join("world"), owner);
    assert_file_owner(&dst_dir.path().join("world/level.dat"), owner, Some(11));
    assert_file_owner(&dst_dir.path().join("secret.key"), owner, Some(13));
    assert_symlink_owner(
        &dst_dir.path().join("link.dat"),
        owner,
        Some(Path::new("world/level.dat")),
    );
    let after_secret = assert_file_owner(&src_dir.path().join("secret.key"), owner, Some(13));
    assert_eq!(after_secret.mode(), before_secret.mode());
    assert_eq!(after_secret.ino(), before_secret.ino());

    verify_differing_owner_no_unintended_changes(
        &dst_fs,
        "world/level.dat",
        &dst_dir.path().join("world/level.dat"),
        owner,
    );
}

#[test]
fn rootless_transfer_receive_and_extract() {
    let _cfg_guard = lock_global_cfg();
    set_rootless_global_cfg();
    let src_dir = TempDir::new().unwrap();
    let dst_dir = TempDir::new().unwrap();
    let archive_dir = TempDir::new().unwrap();

    let (src_fs, owner) = setup_fs(&src_dir, &["*.secret"]);
    src_fs.write_file("data/world.bin", b"transfer-bytes").unwrap();
    std::fs::write(src_dir.path().join("egg.secret"), b"secret-bytes").unwrap();
    src_fs.symlink_file("data/world.bin", "alias.bin").unwrap();

    let before_secret = assert_file_owner(&src_dir.path().join("egg.secret"), owner, Some(12));
    assert_dir_owner(&src_dir.path().join("data"), owner);
    assert_file_owner(&src_dir.path().join("data/world.bin"), owner, Some(14));
    assert_symlink_owner(
        &src_dir.path().join("alias.bin"),
        owner,
        Some(Path::new("data/world.bin")),
    );
    assert!(!dst_dir.path().join("data").exists());
    assert!(!dst_dir.path().join("egg.secret").exists());

    let backup = LocalBackup::new(
        Uuid::new_v4().hyphenated().to_string(),
        "",
        archive_dir.path(),
    );
    backup.generate(&src_fs, "").unwrap();
    let archive_bytes = std::fs::read(backup.path()).unwrap();
    let checksum = transfer::sha256_hex(&archive_bytes);

    let (dst_fs, dst_owner) = setup_fs(&dst_dir, &["*.secret"]);
    assert_eq!(dst_owner, owner);
    transfer::receive_and_extract(&dst_fs, &archive_bytes, Some(&checksum)).unwrap();

    assert_eq!(
        std::fs::read(dst_dir.path().join("egg.secret")).unwrap(),
        b"secret-bytes"
    );
    assert_dir_owner(&dst_dir.path().join("data"), owner);
    assert_file_owner(&dst_dir.path().join("data/world.bin"), owner, Some(14));
    assert_file_owner(&dst_dir.path().join("egg.secret"), owner, Some(12));
    assert_symlink_owner(
        &dst_dir.path().join("alias.bin"),
        owner,
        Some(Path::new("data/world.bin")),
    );
    let after_secret = assert_file_owner(&src_dir.path().join("egg.secret"), owner, Some(12));
    assert_eq!(after_secret.mode(), before_secret.mode());
    assert_eq!(after_secret.ino(), before_secret.ino());

    verify_differing_owner_no_unintended_changes(
        &dst_fs,
        "data/world.bin",
        &dst_dir.path().join("data/world.bin"),
        owner,
    );
}

#[test]
fn rootless_global_config_filesystem_and_restore_options() {
    let _cfg_guard = lock_global_cfg();
    let owner = current_ids();
    let diff = differing_owner(owner);

    set_global(make_global_cfg(true, 0, 0, 0));
    let dir_default_rootless = TempDir::new().unwrap();
    let fs_default_rootless =
        Filesystem::new(dir_default_rootless.path(), 64 * 1024 * 1024, &[]).unwrap();
    assert_eq!(fs_default_rootless.owner(), (0, 0));
    fs_default_rootless.write_file("default.txt", b"ok").unwrap();
    fs_default_rootless.chown_all().unwrap();
    assert_file_owner(&dir_default_rootless.path().join("default.txt"), owner, Some(2));

    let opts_default_rootless = RestoreOptions::from_global_or_default();
    assert!(opts_default_rootless.rootless);
    assert_eq!(opts_default_rootless.uid, None);
    assert_eq!(opts_default_rootless.gid, None);
    assert_eq!(opts_default_rootless.write_limit_bytes_per_sec, 0);

    // Global config present with rootless disabled and non-zero uid/gid.
    set_global(make_global_cfg(false, diff.0, diff.1, 4));
    let dir_non_rootless = TempDir::new().unwrap();
    let fs_non_rootless = Filesystem::new(dir_non_rootless.path(), 64 * 1024 * 1024, &[]).unwrap();
    assert_eq!(fs_non_rootless.owner(), diff);
    fs_non_rootless.write_file("owned.txt", b"ok").unwrap();
    let expected_non_rootless_owner = if owner.0 == 0 { diff } else { owner };
    assert_file_owner(
        &dir_non_rootless.path().join("owned.txt"),
        expected_non_rootless_owner,
        Some(2),
    );

    let opts_non_rootless = RestoreOptions::from_global_or_default();
    assert!(!opts_non_rootless.rootless);
    assert_eq!(opts_non_rootless.uid, Some(diff.0));
    assert_eq!(opts_non_rootless.gid, Some(diff.1));
    assert_eq!(opts_non_rootless.write_limit_bytes_per_sec, 4 * 1024 * 1024);

    // Global config present with rootless disabled and zero uid/gid (and negative write_limit).
    set_global(make_global_cfg(false, 0, 0, -1));
    let dir_zero_ids = TempDir::new().unwrap();
    let fs_zero_ids = Filesystem::new(dir_zero_ids.path(), 64 * 1024 * 1024, &[]).unwrap();
    assert_eq!(fs_zero_ids.owner(), (0, 0));
    fs_zero_ids.write_file("zero.txt", b"ok").unwrap();
    assert_file_owner(&dir_zero_ids.path().join("zero.txt"), owner, Some(2));

    let opts_zero_ids = RestoreOptions::from_global_or_default();
    assert!(!opts_zero_ids.rootless);
    assert_eq!(opts_zero_ids.uid, None);
    assert_eq!(opts_zero_ids.gid, None);
    assert_eq!(opts_zero_ids.write_limit_bytes_per_sec, 0);

    // Global config present with rootless enabled: ignores non-zero uid/gid.
    set_global(make_global_cfg(true, diff.0, diff.1, 2));
    let dir_rootless = TempDir::new().unwrap();
    let fs_rootless = Filesystem::new(dir_rootless.path(), 64 * 1024 * 1024, &[]).unwrap();
    assert_eq!(fs_rootless.owner(), (0, 0));
    fs_rootless.write_file("rootless.txt", b"ok").unwrap();
    fs_rootless.chown_all().unwrap();
    assert_file_owner(&dir_rootless.path().join("rootless.txt"), owner, Some(2));

    let opts_rootless = RestoreOptions::from_global_or_default();
    assert!(opts_rootless.rootless);
    assert_eq!(opts_rootless.uid, None);
    assert_eq!(opts_rootless.gid, None);
    assert_eq!(opts_rootless.write_limit_bytes_per_sec, 2 * 1024 * 1024);

    // Leave global config in a clean rootless default for any subsequent tests.
    set_global(make_global_cfg(true, 0, 0, 0));
}
