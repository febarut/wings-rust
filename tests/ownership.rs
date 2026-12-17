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
use tokio::sync::RwLock as AsyncRwLock;
use tower::ServiceExt;
use uuid::Uuid;

use wings::config::{ApiConfig, Configuration, SftpConfig, SystemConfig};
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

const TARGET_UID: u32 = 12345;
const TARGET_GID: u32 = 12346;

fn current_ids() -> (u32, u32) {
    // SAFETY: geteuid/getegid have no preconditions and cannot fail on Linux.
    unsafe { (libc::geteuid(), libc::getegid()) }
}

fn target_owner() -> (u32, u32) {
    let (euid, egid) = current_ids();
    assert_eq!(
        euid, 0,
        "ownership tests require Linux root (euid == 0); run explicitly with --ignored as root"
    );
    let target = (TARGET_UID, TARGET_GID);
    assert_ne!(target.0, euid, "target uid must differ from current euid");
    assert_ne!(target.1, egid, "target gid must differ from current egid");
    target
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

fn assert_file_owner(path: &Path, expected: (u32, u32), expected_len: Option<u64>) -> std::fs::Metadata {
    let meta = assert_owner(path, expected);
    assert!(meta.is_file(), "expected regular file at {}", path.display());
    if let Some(len) = expected_len {
        assert_eq!(meta.len(), len, "unexpected size for {}", path.display());
    }
    meta
}

fn assert_symlink_owner(path: &Path, expected: (u32, u32)) -> std::fs::Metadata {
    let meta = assert_owner(path, expected);
    assert!(meta.is_symlink(), "expected symlink at {}", path.display());
    meta
}

fn setup_fs(dir: &TempDir, denylist: &[&str]) -> (Arc<Filesystem>, (u32, u32)) {
    let deny: Vec<String> = denylist.iter().map(|s| (*s).to_string()).collect();
    let fs = Filesystem::new(dir.path(), 64 * 1024 * 1024, &deny).unwrap();
    let owner = target_owner();
    fs.set_owner(owner.0, owner.1);
    (Arc::new(fs), owner)
}

#[tokio::test]
#[ignore = "requires Linux root (euid == 0) to test real chown to distinct non-root uid/gid"]
async fn ownership_http_filesystem_paths() {
    let root = TempDir::new().unwrap();
    let server_dir = root.path().join("volumes/srv-1");
    let backup_dir = root.path().join("backups");
    let bus = EventBus::new(16);

    let mut scfg = ServerConfiguration::default();
    scfg.uuid = "srv-1".to_string();
    scfg.build.disk_space = 64;
    let srv = Arc::new(Server::new(scfg, &server_dir, bus.clone()).unwrap());
    let owner = target_owner();
    srv.filesystem().set_owner(owner.0, owner.1);

    let manager = Arc::new(ServerManager::new(bus));
    manager.add(Arc::clone(&srv)).await;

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
            sftp: SftpConfig::default(),
            ..Default::default()
        },
        ..Default::default()
    };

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

    let payload = b"hello-ownership";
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

    // Verify chown_all uses lchown (does not follow symlinks to outside targets).
    let ext_dir = TempDir::new().unwrap();
    let ext_target = ext_dir.path().join("outside.txt");
    std::fs::write(&ext_target, b"outside").unwrap();
    let before_ext_ids = current_ids();
    assert_ne!(before_ext_ids, owner);
    let ext_link = server_dir.join("ext_link");
    std::os::unix::fs::symlink(&ext_target, &ext_link).unwrap();

    let before_ext_meta = assert_file_owner(&ext_target, before_ext_ids, Some(7));
    assert_symlink_owner(&ext_link, before_ext_ids);

    srv.filesystem().chown_all().unwrap();
    assert_symlink_owner(&ext_link, owner);
    let after_ext_meta = assert_file_owner(&ext_target, before_ext_ids, Some(before_ext_meta.len()));
    assert_eq!(after_ext_meta.mode(), before_ext_meta.mode());
    assert_eq!(after_ext_meta.ino(), before_ext_meta.ino());
}

#[tokio::test]
#[ignore = "requires Linux root (euid == 0) to test real chown to distinct non-root uid/gid"]
async fn ownership_sftp_handler_paths() {
    let dir = TempDir::new().unwrap();
    let (fs, owner) = setup_fs(&dir, &[]);
    assert_dir_owner(dir.path(), current_ids());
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
    let mut handler = SftpHandler::new(ctx, "127.0.0.1").with_filesystem(fs);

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
    assert_symlink_owner(&dir.path().join("sftp_dir/sub/link.txt"), owner);
    assert_eq!(
        std::fs::read_link(dir.path().join("sftp_dir/sub/link.txt")).unwrap(),
        Path::new("b.txt")
    );
    assert!(std::fs::symlink_metadata(dir.path().join("sftp_dir/sub/a.txt")).is_err());
}

#[test]
#[ignore = "requires Linux root (euid == 0) to test real chown to distinct non-root uid/gid"]
fn ownership_parser_config_rewrite() {
    let dir = TempDir::new().unwrap();
    let (fs, owner) = setup_fs(&dir, &[]);
    let initial_json = br#"{"port":1234}"#;
    fs.write_file("config.json", initial_json).unwrap();
    let before_json = assert_file_owner(
        &dir.path().join("config.json"),
        owner,
        Some(initial_json.len() as u64),
    );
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
}

#[test]
#[ignore = "requires Linux root (euid == 0) to test real chown to distinct non-root uid/gid"]
fn ownership_protected_backup_restore() {
    let src_dir = TempDir::new().unwrap();
    let dst_dir = TempDir::new().unwrap();
    let backup_dir = TempDir::new().unwrap();

    let (src_fs, owner) = setup_fs(&src_dir, &["*.key"]);
    src_fs.write_file("world/level.dat", b"world-bytes").unwrap();
    std::fs::write(src_dir.path().join("secret.key"), b"protected-key").unwrap();
    src_fs.symlink_file("world/level.dat", "link.dat").unwrap();

    let root_ids = current_ids();
    assert_dir_owner(&src_dir.path().join("world"), owner);
    assert_file_owner(&src_dir.path().join("world/level.dat"), owner, Some(11));
    assert_file_owner(&src_dir.path().join("secret.key"), root_ids, Some(13));
    assert_symlink_owner(&src_dir.path().join("link.dat"), owner);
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
    let opts = RestoreOptions {
        rootless: false,
        uid: Some(owner.0),
        gid: Some(owner.1),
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
    assert_symlink_owner(&dst_dir.path().join("link.dat"), owner);
    assert_file_owner(&src_dir.path().join("secret.key"), root_ids, Some(13));
}

#[test]
#[ignore = "requires Linux root (euid == 0) to test real chown to distinct non-root uid/gid"]
fn ownership_transfer_receive_and_extract() {
    let src_dir = TempDir::new().unwrap();
    let dst_dir = TempDir::new().unwrap();
    let archive_dir = TempDir::new().unwrap();

    let (src_fs, owner) = setup_fs(&src_dir, &["*.secret"]);
    src_fs.write_file("data/world.bin", b"transfer-bytes").unwrap();
    std::fs::write(src_dir.path().join("egg.secret"), b"secret-bytes").unwrap();
    src_fs.symlink_file("data/world.bin", "alias.bin").unwrap();

    let root_ids = current_ids();
    assert_dir_owner(&src_dir.path().join("data"), owner);
    assert_file_owner(&src_dir.path().join("data/world.bin"), owner, Some(14));
    assert_file_owner(&src_dir.path().join("egg.secret"), root_ids, Some(12));
    assert_symlink_owner(&src_dir.path().join("alias.bin"), owner);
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
    assert_symlink_owner(&dst_dir.path().join("alias.bin"), owner);
    assert_file_owner(&src_dir.path().join("egg.secret"), root_ids, Some(12));
}
