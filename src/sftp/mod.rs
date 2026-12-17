//! Embedded SFTP server module (`russh` + `russh-sftp`).

pub mod auth;
pub mod event;
pub mod handler;
pub mod permissions;
pub mod server;

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use russh::keys::ssh_key::LineEnding;
    use russh::{MethodKind, cipher, compression, kex, mac};
    use russh_sftp::protocol::{FileAttributes, OpenFlags, StatusCode};
    use russh_sftp::server::Handler;
    use tempfile::TempDir;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
    use tokio::net::{TcpListener, TcpStream};

    use crate::router::state::SftpCanceller;
    use crate::server::activity::{
        ACTIVITY_SFTP_CREATE, ACTIVITY_SFTP_CREATE_DIRECTORY, ACTIVITY_SFTP_DELETE,
        ACTIVITY_SFTP_RENAME, ACTIVITY_SFTP_WRITE,
    };

    use super::auth::{
        AuthenticatedSftpUser, PanelSftpAuthProvider, SftpAuthError, SftpAuthProvider,
        SftpAuthRequest, SftpAuthType, StaticSftpAuthProvider, is_valid_sftp_username,
        truncate_log_value,
    };
    use super::event::SftpEventLogger;
    use super::handler::{READDIR_CHUNK_SIZE, SftpHandler, SftpSandbox};
    use super::permissions::{
        PERM_FILE_CREATE, PERM_FILE_DELETE, PERM_FILE_READ, PERM_FILE_READ_CONTENT,
        PERM_FILE_UPDATE, SftpSessionContext,
    };
    use super::server::{
        ConnectionCounter, MAX_AUTH_ATTEMPTS, SftpServer, SftpServerState, build_ssh_config,
        connection_key, load_or_generate_host_key, session_key,
    };

    fn make_ctx(
        dir: &TempDir,
        perms: Vec<&str>,
        read_only: bool,
        protected: bool,
    ) -> SftpSessionContext {
        SftpSessionContext {
            user_uuid: "user-1".to_string(),
            server_uuid: "srv-1".to_string(),
            server_root: dir.path().to_path_buf(),
            permissions: perms.into_iter().map(String::from).collect(),
            read_only,
            protected_state: protected,
            protected_check: None,
            denylist: vec![
                "*.secret".to_string(),
                "plugins/SecretPlugin/**".to_string(),
                "protected/".to_string(),
            ],
        }
    }

    #[test]
    fn validates_sftp_usernames_and_truncates_log_values() {
        assert!(is_valid_sftp_username("admin.a1b2c3d4"));
        assert!(is_valid_sftp_username("john.doe.1234abcd"));
        assert!(!is_valid_sftp_username("admin.short"));
        assert!(!is_valid_sftp_username("admin"));
        assert!(!is_valid_sftp_username(".a1b2c3d4"));
        let too_long = format!("{}.a1b2c3d4", "a".repeat(260));
        assert!(!is_valid_sftp_username(&too_long));

        assert_eq!(truncate_log_value("short", 64), "short");
        assert_eq!(truncate_log_value("abcdef", 4), "abcd...");
        // UTF-8 multi-byte boundary safety
        let emoji = "a🦀b";
        assert_eq!(truncate_log_value(emoji, 3), "a...");
    }

    #[test]
    fn connection_key_ipv4_mapped_and_ipv6_prefix() {
        let cases = [
            ("127.0.0.1:2022", "127.0.0.1"),
            ("[::ffff:10.0.0.1]:2022", "10.0.0.1"),
            ("[2001:db8::1]:2022", "2001:db8::/64"),
            ("[2001:db8::ffff:ffff]:2022", "2001:db8::/64"),
            ("[2001:db8:0:1::1]:2022", "2001:db8:0:1::/64"),
            ("[fe80::1]:2022", "fe80::/64"),
        ];
        for (raw, expected) in cases {
            let addr: SocketAddr = raw.parse().unwrap();
            assert_eq!(connection_key(addr), expected, "for {raw}");
        }
        assert_eq!(session_key("u-1", "s-1"), "u-1:s-1");
    }

    #[test]
    fn ssh_config_matches_go_algorithms_and_limits() {
        let key = load_or_generate_host_key(None).unwrap();
        let cfg = build_ssh_config(key);
        assert_eq!(cfg.inactivity_timeout, None);
        assert_eq!(cfg.max_auth_attempts, MAX_AUTH_ATTEMPTS);
        assert_eq!(&*cfg.methods, &[MethodKind::Password, MethodKind::PublicKey]);
        assert!(cfg.preferred.kex.contains(&kex::CURVE25519));
        assert!(cfg.preferred.kex.contains(&kex::ECDH_SHA2_NISTP256));
        assert!(cfg.preferred.kex.contains(&kex::ECDH_SHA2_NISTP384));
        assert!(cfg.preferred.kex.contains(&kex::ECDH_SHA2_NISTP521));
        assert!(cfg.preferred.kex.contains(&kex::DH_G14_SHA256));
        assert!(cfg.preferred.cipher.contains(&cipher::AES_128_GCM));
        assert!(cfg.preferred.cipher.contains(&cipher::CHACHA20_POLY1305));
        assert_eq!(
            &*cfg.preferred.mac,
            &[mac::HMAC_SHA256_ETM, mac::HMAC_SHA256]
        );
        assert_eq!(&*cfg.preferred.compression, &[compression::NONE]);
    }

    #[test]
    fn configured_limits_raise_global_pending_cap_for_proxies() {
        let provider = Arc::new(StaticSftpAuthProvider::new());
        let mut sftp_cfg = crate::config::SftpConfig::default();
        sftp_cfg.max_connections_per_user = 64;
        sftp_cfg.max_authenticating_connections_per_ip = 200;
        let srv = SftpServer::new(provider, false).with_limits(&sftp_cfg);
        assert_eq!(srv.state().max_pending(), 200);
    }

    #[test]
    fn sandbox_blocks_path_traversal_and_denylist() {
        let dir = TempDir::new().unwrap();
        let sandbox = SftpSandbox::new(make_ctx(&dir, vec!["*"], false, false));

        // Normal path resolves inside server_root
        let (host, virt) = sandbox.resolve_allowed("/world/level.dat").unwrap();
        assert_eq!(virt, "/world/level.dat");
        assert!(host.starts_with(dir.path()));

        // Traversal above root is rejected
        assert_eq!(
            sandbox.resolve_allowed("../../etc/passwd").unwrap_err(),
            StatusCode::PermissionDenied
        );
        assert_eq!(
            sandbox.resolve_allowed("/a/../../b").unwrap_err(),
            StatusCode::PermissionDenied
        );

        // Denylisted files are rejected
        assert_eq!(
            sandbox.resolve_allowed("/db.secret").unwrap_err(),
            StatusCode::PermissionDenied
        );
        assert_eq!(
            sandbox
                .resolve_allowed("/plugins/SecretPlugin/config.yml")
                .unwrap_err(),
            StatusCode::PermissionDenied
        );
    }

    #[tokio::test]
    async fn handler_enforces_permissions_and_dir_only_denylist_in_readdir() {
        let dir = TempDir::new().unwrap();
        std::fs::write(dir.path().join("server.properties"), b"motd=hi").unwrap();
        std::fs::write(dir.path().join("token.secret"), b"topsecret").unwrap();
        std::fs::create_dir(dir.path().join("protected")).unwrap();
        std::fs::write(dir.path().join("protected").join("a.txt"), b"hidden").unwrap();

        let mut handler = SftpHandler::new(
            make_ctx(&dir, vec![PERM_FILE_READ, PERM_FILE_READ_CONTENT], false, false),
            "127.0.0.1",
        );

        // opendir + readdir hides both token.secret AND directory-only rule protected/
        let h = handler.opendir(1, "/".to_string()).await.unwrap();
        let list = handler.readdir(2, h.handle.clone()).await.unwrap();
        let names: Vec<_> = list.files.iter().map(|f| f.filename.as_str()).collect();
        assert!(names.contains(&"server.properties"));
        assert!(!names.contains(&"token.secret"));
        assert!(!names.contains(&"protected"));
        handler.close(3, h.handle).await.unwrap();

        // Accessing /protected (without trailing slash) or /protected/a.txt is denied
        assert_eq!(
            handler.stat(4, "/protected".to_string()).await.unwrap_err(),
            StatusCode::PermissionDenied
        );
        assert_eq!(
            handler
                .open(
                    5,
                    "/protected/a.txt".to_string(),
                    OpenFlags::READ,
                    FileAttributes::default()
                )
                .await
                .unwrap_err(),
            StatusCode::PermissionDenied
        );

        // Opening denylisted file fails with PermissionDenied
        let err = handler
            .open(
                6,
                "/token.secret".to_string(),
                OpenFlags::READ,
                FileAttributes::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(err, StatusCode::PermissionDenied);

        // Creating a file without PERM_FILE_CREATE fails
        let err = handler
            .open(
                7,
                "/new.txt".to_string(),
                OpenFlags::WRITE | OpenFlags::CREATE,
                FileAttributes::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(err, StatusCode::PermissionDenied);

        // Deleting without PERM_FILE_DELETE fails
        let err = handler
            .remove(8, "/server.properties".to_string())
            .await
            .unwrap_err();
        assert_eq!(err, StatusCode::PermissionDenied);
    }

    #[tokio::test]
    async fn exclusive_create_never_truncates_existing_files() {
        let dir = TempDir::new().unwrap();
        let fs = Arc::new(crate::server::filesystem::Filesystem::new(dir.path(), 64, &[]).unwrap());
        fs.write_file("data", b"original").unwrap();
        assert_eq!(fs.cached_usage(), 8);
        let mut handler = SftpHandler::new(make_ctx(&dir, vec!["*"], false, false), "localhost");
        let flags = OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::TRUNCATE;
        assert!(handler.open(1, "/data".into(), flags, FileAttributes::default()).await.is_err());
        assert_eq!(std::fs::read(dir.path().join("data")).unwrap(), b"original");
        let mut handler = handler.with_filesystem(fs.clone());
        assert!(handler.open(2, "/data".into(), flags, FileAttributes::default()).await.is_err());
        assert_eq!(std::fs::read(dir.path().join("data")).unwrap(), b"original");
        handler
            .open(
                3,
                "/data".into(),
                OpenFlags::WRITE | OpenFlags::TRUNCATE,
                FileAttributes::default(),
            )
            .await
            .unwrap();
        assert_eq!(fs.cached_usage(), 0);
        assert_eq!(std::fs::metadata(dir.path().join("data")).unwrap().len(), 0);
    }

    #[tokio::test]
    async fn file_create_without_file_update_allows_new_files_only() {
        let dir = TempDir::new().unwrap();
        std::fs::write(dir.path().join("existing.txt"), b"old").unwrap();

        let mut handler = SftpHandler::new(
            make_ctx(&dir, vec![PERM_FILE_CREATE], false, false),
            "127.0.0.1",
        );

        // Creating a brand-new file with WRITE | CREATE succeeds with ONLY file.create
        let h = handler
            .open(
                1,
                "/brand-new.txt".to_string(),
                OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE,
                FileAttributes::default(),
            )
            .await
            .unwrap();
        handler
            .write(2, h.handle.clone(), 0, b"hello".to_vec())
            .await
            .unwrap();
        handler.close(3, h.handle).await.unwrap();
        assert_eq!(
            std::fs::read(dir.path().join("brand-new.txt")).unwrap(),
            b"hello"
        );

        // Modifying an already-existing file requires file.update and is denied
        let err = handler
            .open(
                4,
                "/existing.txt".to_string(),
                OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE,
                FileAttributes::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(err, StatusCode::PermissionDenied);
    }

    #[tokio::test]
    async fn read_only_returns_op_unsupported_on_all_mutations() {
        let dir = TempDir::new().unwrap();
        std::fs::write(dir.path().join("a.txt"), b"hello").unwrap();

        let mut ro_handler = SftpHandler::new(make_ctx(&dir, vec!["*"], true, false), "127.0.0.1");
        assert_eq!(
            ro_handler
                .open(
                    1,
                    "/b.txt".to_string(),
                    OpenFlags::WRITE | OpenFlags::CREATE,
                    FileAttributes::default()
                )
                .await
                .unwrap_err(),
            StatusCode::OpUnsupported
        );
        assert_eq!(
            ro_handler
                .mkdir(2, "/sub".to_string(), FileAttributes::default())
                .await
                .unwrap_err(),
            StatusCode::OpUnsupported
        );
        assert_eq!(
            ro_handler.rmdir(3, "/sub".to_string()).await.unwrap_err(),
            StatusCode::OpUnsupported
        );
        assert_eq!(
            ro_handler
                .remove(4, "/a.txt".to_string())
                .await
                .unwrap_err(),
            StatusCode::OpUnsupported
        );
        assert_eq!(
            ro_handler
                .rename(5, "/a.txt".to_string(), "/b.txt".to_string())
                .await
                .unwrap_err(),
            StatusCode::OpUnsupported
        );
        assert_eq!(
            ro_handler
                .setstat(6, "/a.txt".to_string(), FileAttributes::default())
                .await
                .unwrap_err(),
            StatusCode::OpUnsupported
        );
        assert_eq!(
            ro_handler
                .symlink(7, "/a.txt".to_string(), "/link".to_string())
                .await
                .unwrap_err(),
            StatusCode::OpUnsupported
        );
        assert!(ro_handler.stat(8, "/a.txt".to_string()).await.is_ok());

        // protected_state=true blocks all operations with PermissionDenied
        let mut prot_handler =
            SftpHandler::new(make_ctx(&dir, vec!["*"], false, true), "127.0.0.1");
        assert_eq!(
            prot_handler
                .stat(9, "/a.txt".to_string())
                .await
                .unwrap_err(),
            StatusCode::PermissionDenied
        );
    }

    #[tokio::test]
    async fn mkdir_rmdir_nonempty_rename_and_event_names() {
        let dir = TempDir::new().unwrap();
        let fs = Arc::new(crate::server::filesystem::Filesystem::new(dir.path(), 1024, &[]).unwrap());
        let mut handler = SftpHandler::new(make_ctx(&dir, vec!["*"], false, false), "127.0.0.1")
            .with_filesystem(fs.clone());

        // mkdir creates missing parents and logs server:sftp.create-directory
        handler
            .mkdir(1, "/parent/child".to_string(), FileAttributes::default())
            .await
            .unwrap();
        assert!(dir.path().join("parent").join("child").is_dir());

        // Write a file inside /parent/child so it is non-empty
        let h = handler
            .open(
                2,
                "/parent/child/data.bin".to_string(),
                OpenFlags::WRITE | OpenFlags::CREATE,
                FileAttributes::default(),
            )
            .await
            .unwrap();
        handler
            .write(3, h.handle.clone(), 0, vec![7u8; 64])
            .await
            .unwrap();
        handler.close(4, h.handle).await.unwrap();
        assert_eq!(fs.cached_usage(), 64);

        // rename to self is a no-op; rename to nested missing parent creates parents
        handler
            .rename(
                5,
                "/parent/child/data.bin".to_string(),
                "/parent/child/data.bin".to_string(),
            )
            .await
            .unwrap();
        handler
            .rename(
                6,
                "/parent/child/data.bin".to_string(),
                "/parent/moved/data2.bin".to_string(),
            )
            .await
            .unwrap();
        assert!(dir.path().join("parent/moved/data2.bin").exists());

        // rmdir recursively removes non-empty directory and decrements disk usage
        handler.rmdir(7, "/parent".to_string()).await.unwrap();
        assert!(!dir.path().join("parent").exists());
        assert_eq!(fs.cached_usage(), 0);

        // remove on missing file returns NoSuchFile even with Filesystem attached
        assert_eq!(
            handler
                .remove(8, "/does-not-exist.txt".to_string())
                .await
                .unwrap_err(),
            StatusCode::NoSuchFile
        );

        let events = handler.events().recorded_events();
        assert_eq!(events[0].event, ACTIVITY_SFTP_CREATE_DIRECTORY);
        assert_eq!(events[0].entity, "/parent/child");
        assert_eq!(events[1].event, ACTIVITY_SFTP_CREATE);
        assert_eq!(events[2].event, ACTIVITY_SFTP_RENAME);
        assert_eq!(events[2].target.as_deref(), Some("/parent/moved/data2.bin"));
        assert_eq!(events[3].event, ACTIVITY_SFTP_DELETE);
        assert_eq!(events[3].entity, "/parent");
    }

    #[tokio::test]
    async fn readdir_paginates_in_bounded_chunks() {
        let dir = TempDir::new().unwrap();
        let total_files = READDIR_CHUNK_SIZE * 2 + 25;
        for i in 0..total_files {
            std::fs::write(dir.path().join(format!("f_{i:04}.txt")), b"x").unwrap();
        }
        let mut handler =
            SftpHandler::new(make_ctx(&dir, vec![PERM_FILE_READ], false, false), "127.0.0.1");

        let h = handler.opendir(1, "/".to_string()).await.unwrap();
        let c1 = handler.readdir(2, h.handle.clone()).await.unwrap();
        assert_eq!(c1.files.len(), READDIR_CHUNK_SIZE);
        let c2 = handler.readdir(3, h.handle.clone()).await.unwrap();
        assert_eq!(c2.files.len(), READDIR_CHUNK_SIZE);
        let c3 = handler.readdir(4, h.handle.clone()).await.unwrap();
        assert_eq!(c3.files.len(), 25);
        assert_eq!(
            handler.readdir(5, h.handle.clone()).await.unwrap_err(),
            StatusCode::Eof
        );
        handler.close(6, h.handle).await.unwrap();
    }

    #[tokio::test]
    #[cfg(unix)]
    async fn directory_alias_cannot_expose_protected_children() {
        let dir = TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join("protected/sub")).unwrap();
        std::fs::write(dir.path().join("protected/sub/data"), b"private").unwrap();
        std::os::unix::fs::symlink("protected", dir.path().join("alias")).unwrap();
        let mut handler = SftpHandler::new(make_ctx(&dir, vec!["*"], false, false), "localhost");
        assert_eq!(
            handler.opendir(1, "/alias/sub".into()).await.unwrap_err(),
            StatusCode::PermissionDenied
        );
        assert_eq!(
            handler.stat(2, "/alias/sub/data".into()).await.unwrap_err(),
            StatusCode::PermissionDenied
        );
    }

    #[tokio::test]
    #[cfg(unix)]
    async fn symlink_denylist_bypass_prevented_and_lstat_remove_act_on_link() {
        let dir = TempDir::new().unwrap();
        std::fs::write(dir.path().join("db.secret"), b"secret").unwrap();
        std::fs::write(dir.path().join("important.txt"), b"keep-me").unwrap();
        std::fs::create_dir(dir.path().join("protected")).unwrap();
        std::os::unix::fs::symlink(dir.path().join("db.secret"), dir.path().join("safe_link"))
            .unwrap();
        std::os::unix::fs::symlink("protected", dir.path().join("prot_link")).unwrap();
        std::os::unix::fs::symlink(
            dir.path().join("important.txt"),
            dir.path().join("imp_link"),
        )
        .unwrap();
        std::os::unix::fs::symlink("/nonexistent-target", dir.path().join("broken_link")).unwrap();

        let fs = Arc::new(
            crate::server::filesystem::Filesystem::new(dir.path(), 0, &["*.secret".into()])
                .unwrap(),
        );
        let mut handler = SftpHandler::new(make_ctx(&dir, vec!["*"], false, false), "127.0.0.1")
            .with_filesystem(fs);

        // Opening symlink to denylisted file is rejected (O_NOFOLLOW)
        assert_eq!(
            handler
                .open(
                    1,
                    "/safe_link".to_string(),
                    OpenFlags::READ,
                    FileAttributes::default()
                )
                .await
                .unwrap_err(),
            StatusCode::PermissionDenied
        );
        // stat on symlink to denylisted file or sandbox-denylisted dir is also rejected
        assert_eq!(
            handler.stat(2, "/safe_link".to_string()).await.unwrap_err(),
            StatusCode::PermissionDenied
        );
        assert_eq!(
            handler.stat(6, "/prot_link".to_string()).await.unwrap_err(),
            StatusCode::PermissionDenied
        );
        // lstat returns symlink metadata even for broken symlink
        let lstat_broken = handler.lstat(3, "/broken_link".to_string()).await.unwrap();
        assert_eq!(lstat_broken.attrs.permissions.unwrap() & 0o170000, 0o120000);

        // remove deletes the symlink itself, leaving target important.txt intact
        handler.remove(4, "/imp_link".to_string()).await.unwrap();
        assert!(!dir.path().join("imp_link").exists());
        assert_eq!(
            std::fs::read(dir.path().join("important.txt")).unwrap(),
            b"keep-me"
        );

        // symlink RPC creates a symlink (OpenSSH wire order: arg1=target, arg2=link)
        handler
            .symlink(5, "important.txt".to_string(), "/created_link".to_string())
            .await
            .unwrap();
        assert!(
            std::fs::symlink_metadata(dir.path().join("created_link"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    #[tokio::test]
    #[cfg(unix)]
    async fn setstat_and_fsetstat_update_permissions_and_timestamps() {
        let dir = TempDir::new().unwrap();
        std::fs::write(dir.path().join("file"), b"content").unwrap();
        let mut handler = SftpHandler::new(make_ctx(&dir, vec!["*"], false, false), "localhost");
        let attrs = FileAttributes {
            permissions: Some(0o600),
            atime: Some(10000),
            mtime: Some(20000),
            ..Default::default()
        };
        handler.setstat(1, "/file".into(), attrs).await.unwrap();
        let attrs = handler.stat(2, "/file".into()).await.unwrap().attrs;
        assert_eq!(attrs.permissions.unwrap() & 0o777, 0o600);
        assert_eq!(attrs.mtime, Some(20000));

        // fsetstat updates via open file handle
        let h = handler
            .open(3, "/file".into(), OpenFlags::READ, FileAttributes::default())
            .await
            .unwrap();
        std::fs::rename(dir.path().join("file"), dir.path().join("moved")).unwrap();
        std::fs::write(dir.path().join("file"), b"replacement").unwrap();
        handler
            .fsetstat(
                4,
                h.handle.clone(),
                FileAttributes {
                    permissions: Some(0o640),
                    mtime: Some(30000),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let attrs2 = handler.fstat(5, h.handle.clone()).await.unwrap().attrs;
        assert_eq!(attrs2.permissions.unwrap() & 0o777, 0o640);
        assert_eq!(attrs2.mtime, Some(30000));
        handler.close(6, h.handle).await.unwrap();
    }

    #[tokio::test]
    async fn session_uses_live_egg_rules_and_shared_disk_quota() {
        let dir = TempDir::new().unwrap();
        let fs = Arc::new(
            crate::server::filesystem::Filesystem::new(dir.path(), 4, &[]).unwrap(),
        );
        let mut handler = SftpHandler::new(make_ctx(&dir, vec!["*"], false, false), "localhost")
            .with_filesystem(fs.clone());
        let h = handler
            .open(
                1,
                "/data".into(),
                OpenFlags::CREATE | OpenFlags::WRITE,
                FileAttributes::default(),
            )
            .await
            .unwrap();
        handler.write(2, h.handle.clone(), 0, vec![1; 4]).await.unwrap();
        assert!(handler.write(3, h.handle.clone(), 4, vec![1]).await.is_err());
        handler.write(4, h.handle.clone(), 1, vec![2]).await.unwrap();
        assert_eq!(fs.cached_usage(), 4);
        fs.set_denylist(&["data".into()]);
        assert_eq!(
            handler.write(5, h.handle.clone(), 0, vec![3]).await.unwrap_err(),
            StatusCode::PermissionDenied
        );
        assert_eq!(std::fs::read(dir.path().join("data")).unwrap(), [1, 2, 1, 1]);
        handler.close(5, h.handle).await.unwrap();

        // Pre-open quota check rejects creating new files when over quota
        std::fs::write(dir.path().join("overflow"), vec![0u8; 10]).unwrap();
        let fs_over = Arc::new(
            crate::server::filesystem::Filesystem::new(dir.path(), 4, &[]).unwrap(),
        );
        let mut handler_over =
            SftpHandler::new(make_ctx(&dir, vec!["*"], false, false), "localhost")
                .with_filesystem(fs_over);
        assert_eq!(
            handler_over
                .open(
                    6,
                    "/another".into(),
                    OpenFlags::CREATE | OpenFlags::WRITE,
                    FileAttributes::default()
                )
                .await
                .unwrap_err(),
            StatusCode::Failure
        );

        assert!(handler.sandbox().resolve_allowed("/data").is_err());
    }

    #[tokio::test]
    async fn static_auth_provider_and_connection_counter() {
        let dir = TempDir::new().unwrap();
        let provider = StaticSftpAuthProvider::new();
        provider.add_user(
            "alice.12345678",
            "pass123",
            AuthenticatedSftpUser {
                user_uuid: "u-1".to_string(),
                server_uuid: "s-1".to_string(),
                server_root: dir.path().to_path_buf(),
                permissions: vec![
                    PERM_FILE_READ.to_string(),
                    PERM_FILE_UPDATE.to_string(),
                    PERM_FILE_CREATE.to_string(),
                    PERM_FILE_DELETE.to_string(),
                ],
                denylist: vec![],
            },
        );

        let ok = provider
            .authenticate(SftpAuthRequest {
                auth_type: SftpAuthType::Password,
                username: "alice.12345678".to_string(),
                password: "pass123".to_string(),
                ip: "127.0.0.1".to_string(),
                session_id: vec![],
                client_version: vec![],
            })
            .await;
        assert!(ok.is_ok());

        let bad_user = provider
            .authenticate(SftpAuthRequest {
                auth_type: SftpAuthType::Password,
                username: "invalid".to_string(),
                password: "pass123".to_string(),
                ip: "127.0.0.1".to_string(),
                session_id: vec![],
                client_version: vec![],
            })
            .await
            .unwrap_err();
        assert!(matches!(bad_user, SftpAuthError::InvalidUsername));

        let counter = ConnectionCounter::default();
        assert!(counter.acquire("1.2.3.4", 10, 2));
        assert!(counter.acquire("1.2.3.4", 10, 2));
        assert!(!counter.acquire("1.2.3.4", 10, 2));
        counter.release("1.2.3.4");
        assert!(counter.acquire("1.2.3.4", 10, 2));
    }

    #[tokio::test]
    async fn revocation_tracks_scoped_and_inflight_auth_timestamps() {
        let provider = Arc::new(StaticSftpAuthProvider::new());
        let state = SftpServerState::new(provider, false);
        let canceller: Arc<dyn SftpCanceller> = Arc::new(state.clone());

        let before = Instant::now();
        // Per-server revocation via SftpCanceller trait affects only (user, srv-1), NOT (user, srv-2)
        canceller.cancel_user_for_server("user-1", "srv-1").await;
        assert!(state.is_revoked_since("user-1", "srv-1", before));
        assert!(!state.is_revoked_since("user-1", "srv-2", before));

        // Server-wide revocation via SftpCanceller trait affects all users on srv-2
        canceller.cancel_server("srv-2").await;
        assert!(state.is_revoked_since("user-2", "srv-2", before));
        assert!(!state.is_revoked_since("user-2", "srv-3", before));

        // Global user revocation affects user-3 on every server
        canceller.cancel_user("user-3").await;
        assert!(state.is_revoked_since("user-3", "srv-99", before));

        // Auth started AFTER revocation is allowed
        tokio::time::sleep(Duration::from_millis(5)).await;
        let after = Instant::now();
        assert!(!state.is_revoked_since("user-1", "srv-1", after));
    }

    #[tokio::test]
    async fn unauthenticated_tcp_connections_respect_handshake_timeout_and_pending_limit() {
        let provider = Arc::new(StaticSftpAuthProvider::new());
        let mut sftp_cfg = crate::config::SftpConfig::default();
        sftp_cfg.max_authenticating_connections_per_ip = 2;

        let server = SftpServer::new(provider, false)
            .with_limits(&sftp_cfg)
            .with_handshake_timeout(Duration::from_millis(250));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let task = tokio::spawn(async move {
            let _ = server.run_on_listener(listener).await;
        });

        // First 2 connections are accepted and receive the SSH banner
        let mut s1 = TcpStream::connect(addr).await.unwrap();
        let mut line1 = String::new();
        BufReader::new(&mut s1).read_line(&mut line1).await.unwrap();
        assert!(line1.starts_with("SSH-2.0-"));

        let mut s2 = TcpStream::connect(addr).await.unwrap();
        let mut line2 = String::new();
        BufReader::new(&mut s2).read_line(&mut line2).await.unwrap();
        assert!(line2.starts_with("SSH-2.0-"));

        // 3rd connection from same IP is dropped BEFORE SSH banner exchange
        let mut s3 = TcpStream::connect(addr).await.unwrap();
        let mut buf3 = [0u8; 16];
        let n3 = tokio::time::timeout(Duration::from_secs(2), s3.read(&mut buf3))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n3, 0, "3rd pending connection should be closed immediately");

        // s1 never sends anything; server must close it after handshake_timeout (250ms)
        let mut buf1 = [0u8; 16];
        let n1 = tokio::time::timeout(Duration::from_secs(2), s1.read(&mut buf1))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n1, 0, "idle unauthenticated connection must be closed on handshake timeout");

        task.abort();
    }

    #[test]
    fn event_logger_deduplicates_and_avoids_memory_leak_with_db() {
        let logger = SftpEventLogger::new("u-1", "s-1", "127.0.0.1");
        logger.log(ACTIVITY_SFTP_WRITE, "/a.txt", None);
        logger.log(ACTIVITY_SFTP_WRITE, "/a.txt", None);
        logger.log(ACTIVITY_SFTP_RENAME, "/a.txt", Some("/b.txt"));
        assert_eq!(logger.recorded_events().len(), 2);

        // When DB is attached, events persist to SQLite and do NOT accumulate in memory
        let db = Arc::new(crate::database::Database::open_in_memory().unwrap());
        let db_logger = SftpEventLogger::new_with_db("u-1", "s-1", "127.0.0.1", Some(db.clone()));
        db_logger.log(ACTIVITY_SFTP_WRITE, "/a.txt", None);
        db_logger.log(ACTIVITY_SFTP_CREATE_DIRECTORY, "/sub", None);
        let rows = db.fetch_pending_activities(10).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].event, ACTIVITY_SFTP_WRITE);
        assert_eq!(rows[1].event, ACTIVITY_SFTP_CREATE_DIRECTORY);
        assert!(
            db_logger.recorded_events().is_empty(),
            "DB-backed event logger must not retain events in memory"
        );
    }

    #[test]
    fn host_key_generates_go_compatible_pkcs8_and_loads_both_formats() {
        let dir = TempDir::new().unwrap();
        let pkcs8_path = dir.path().join(".sftp").join("id_ed25519");
        let k1 = load_or_generate_host_key(Some(&pkcs8_path)).unwrap();
        assert!(pkcs8_path.exists());
        let pem = std::fs::read_to_string(&pkcs8_path).unwrap();
        assert!(
            pem.contains("-----BEGIN PRIVATE KEY-----"),
            "generated key must be Go-compatible PKCS#8 PEM"
        );
        let k2 = load_or_generate_host_key(Some(&pkcs8_path)).unwrap();
        assert_eq!(k1.public_key(), k2.public_key());

        // Also loads legacy OpenSSH PEM format seamlessly
        let openssh_path = dir.path().join(".sftp").join("id_ed25519_openssh");
        k1.write_openssh_file(&openssh_path, LineEnding::LF).unwrap();
        let k3 = load_or_generate_host_key(Some(&openssh_path)).unwrap();
        assert_eq!(k1.public_key(), k3.public_key());
    }

    #[tokio::test]
    async fn panel_sftp_auth_provider_uses_panel_client_and_distinguishes_401_vs_500() {
        use axum::{Json, Router, http::StatusCode as HttpStatus, routing::post};
        use serde_json::json;

        let app = Router::new().route(
            "/api/remote/sftp/auth",
            post(|headers: axum::http::HeaderMap, Json(body): Json<serde_json::Value>| async move {
                assert!(
                    headers
                        .get("user-agent")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .starts_with("Pterodactyl Wings/")
                );
                if body["username"] == "ok.12345678" {
                    (
                        HttpStatus::OK,
                        Json(json!({
                            "server": "srv-uuid",
                            "user": "user-uuid",
                            "permissions": ["*"]
                        })),
                    )
                } else {
                    (
                        HttpStatus::UNAUTHORIZED,
                        Json(json!({ "errors": [{ "code": "Auth", "detail": "nope" }] })),
                    )
                }
            }),
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let dir = TempDir::new().unwrap();
        let panel = crate::panel::PanelClient::new(format!("http://{addr}"), "id1", "tok1")
            .with_max_retry_elapsed(Duration::from_millis(50));
        let provider = PanelSftpAuthProvider::new(panel, dir.path().to_path_buf());

        let authed = provider
            .authenticate(SftpAuthRequest {
                auth_type: SftpAuthType::Password,
                username: "ok.12345678".to_string(),
                password: "pw".to_string(),
                ip: "127.0.0.1:54321".to_string(),
                session_id: vec![],
                client_version: vec![],
            })
            .await
            .unwrap();
        assert_eq!(authed.server_uuid, "srv-uuid");
        assert_eq!(authed.user_uuid, "user-uuid");

        let err = provider
            .authenticate(SftpAuthRequest {
                auth_type: SftpAuthType::Password,
                username: "bad.12345678".to_string(),
                password: "pw".to_string(),
                ip: "127.0.0.1:54321".to_string(),
                session_id: vec![],
                client_version: vec![],
            })
            .await
            .unwrap_err();
        assert!(matches!(err, SftpAuthError::Unauthorized));
    }

    struct LoopbackClientHandler;

    impl russh::client::Handler for LoopbackClientHandler {
        type Error = russh::Error;

        async fn check_server_key(
            &mut self,
            _server_public_key: &russh::keys::PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }
    }

    struct NotifyBlockingAuthProvider {
        started: Arc<tokio::sync::Notify>,
        proceed: Arc<tokio::sync::Notify>,
        user: AuthenticatedSftpUser,
    }

    #[async_trait::async_trait]
    impl SftpAuthProvider for NotifyBlockingAuthProvider {
        async fn authenticate(
            &self,
            _req: SftpAuthRequest,
        ) -> Result<AuthenticatedSftpUser, SftpAuthError> {
            self.started.notify_one();
            self.proceed.notified().await;
            Ok(self.user.clone())
        }
    }

    #[tokio::test]
    async fn scoped_cancellation_closes_matching_ssh_connection_only() {
        let dir = TempDir::new().unwrap();
        let provider = Arc::new(StaticSftpAuthProvider::new());
        for (name, server_uuid) in [("alice.11111111", "srv-1"), ("alice.22222222", "srv-2")] {
            provider.add_user(name, "disposable", AuthenticatedSftpUser {
                user_uuid: "user-1".into(),
                server_uuid: server_uuid.into(),
                server_root: dir.path().to_path_buf(),
                permissions: vec![PERM_FILE_READ.into()],
                denylist: vec![],
            });
        }

        let server = SftpServer::new(provider, false);
        let canceller = server.canceller();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let _ = server.run_on_listener(listener).await;
        });

        let cfg = Arc::new(russh::client::Config::default());
        let mut client1 = russh::client::connect(cfg.clone(), addr, LoopbackClientHandler)
            .await
            .unwrap();
        assert!(
            client1
                .authenticate_password("alice.11111111", "disposable")
                .await
                .unwrap()
                .success()
        );
        let mut ch1 = client1.channel_open_session().await.unwrap();

        let mut client2 = russh::client::connect(cfg, addr, LoopbackClientHandler)
            .await
            .unwrap();
        assert!(
            client2
                .authenticate_password("alice.22222222", "disposable")
                .await
                .unwrap()
                .success()
        );
        let _ch2 = client2.channel_open_session().await.unwrap();

        canceller.cancel_user_for_server("user-1", "srv-1").await;

        let closed = tokio::time::timeout(Duration::from_secs(2), ch1.wait())
            .await
            .unwrap();
        assert!(closed.is_none(), "revoked SSH channel should close");
        assert!(client1.is_closed(), "revoked transport must be closed");
        assert!(
            client1.channel_open_session().await.is_err(),
            "revoked SSH connection must not accept new channels"
        );
        assert!(
            client2.channel_open_session().await.is_ok(),
            "unrevoked server connection for same user must remain open"
        );

        task.abort();
    }

    #[tokio::test]
    async fn revocation_during_auth_prevents_acceptance() {
        let dir = TempDir::new().unwrap();
        let started = Arc::new(tokio::sync::Notify::new());
        let proceed = Arc::new(tokio::sync::Notify::new());
        let provider = Arc::new(NotifyBlockingAuthProvider {
            started: Arc::clone(&started),
            proceed: Arc::clone(&proceed),
            user: AuthenticatedSftpUser {
                user_uuid: "user-bob".to_string(),
                server_uuid: "srv-bob".to_string(),
                server_root: dir.path().to_path_buf(),
                permissions: vec![PERM_FILE_READ.to_string()],
                denylist: vec![],
            },
        });

        let server = SftpServer::new(provider, false);
        let canceller = server.canceller();
        let sessions = Arc::clone(&server.state().sessions);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let _ = server.run_on_listener(listener).await;
        });

        let mut client = russh::client::connect(
            Arc::new(russh::client::Config::default()),
            addr,
            LoopbackClientHandler,
        )
        .await
        .unwrap();

        let (auth_res, ()) = tokio::join!(
            tokio::time::timeout(
                Duration::from_secs(5),
                client.authenticate_password("bob.33333333", "disposable"),
            ),
            async {
                tokio::time::timeout(Duration::from_secs(2), started.notified())
                    .await
                    .unwrap();
                canceller.cancel_user_for_server("user-bob", "srv-bob").await;
                proceed.notify_one();
            }
        );

        let result = auth_res.expect("authentication timed out").expect("SSH transport failed");
        assert!(!result.success(), "revoked auth must not be accepted");
        assert_eq!(sessions.total(), 0);

        task.abort();
    }

    #[tokio::test]
    #[cfg(target_os = "linux")]
    async fn pinned_stat_lstat_and_opendir_block_parent_replacement_and_preserve_symlinks() {
        let outside = TempDir::new().unwrap();
        std::fs::write(outside.path().join("secret.txt"), b"outside").unwrap();
        std::fs::create_dir(outside.path().join("nested")).unwrap();
        std::fs::write(outside.path().join("nested/out.txt"), b"out").unwrap();

        let dir = TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join("sub/protected")).unwrap();
        std::fs::write(dir.path().join("sub/inside.txt"), b"hello").unwrap();
        std::fs::write(dir.path().join("sub/hidden.secret"), b"secret").unwrap();
        std::fs::write(dir.path().join("sub/protected/x.txt"), b"denied").unwrap();

        // Allowed internal symlinks (file & dir), broken symlink, and escaping symlink.
        std::os::unix::fs::symlink("sub/inside.txt", dir.path().join("file_link")).unwrap();
        std::os::unix::fs::symlink("sub", dir.path().join("dir_link")).unwrap();
        std::os::unix::fs::symlink("sub/hidden.secret", dir.path().join("denied_link")).unwrap();
        std::os::unix::fs::symlink("/nonexistent-target", dir.path().join("broken_link")).unwrap();
        std::os::unix::fs::symlink(
            outside.path().join("secret.txt"),
            dir.path().join("escape_link"),
        )
        .unwrap();

        let mut handler =
            SftpHandler::new(make_ctx(&dir, vec![PERM_FILE_READ], false, false), "127.0.0.1");

        // Internal file and directory symlink stat follows target inside server root.
        let st = handler.stat(1, "/file_link".to_string()).await.unwrap();
        assert_eq!(st.attrs.size, Some(5));
        let dir_st = handler.stat(11, "/dir_link".to_string()).await.unwrap();
        assert_eq!(dir_st.attrs.permissions.unwrap() & 0o170000, 0o040000);

        // Symlink to denylisted target is denied on stat.
        assert_eq!(
            handler.stat(12, "/denied_link".to_string()).await.unwrap_err(),
            StatusCode::PermissionDenied
        );

        // Broken symlink lstat succeeds and reports symlink mode.
        let lst = handler.lstat(2, "/broken_link".to_string()).await.unwrap();
        assert_eq!(lst.attrs.permissions.unwrap() & 0o170000, 0o120000);

        // Escaping symlink stat is denied.
        assert_eq!(
            handler.stat(3, "/escape_link".to_string()).await.unwrap_err(),
            StatusCode::PermissionDenied
        );

        // Directory listing through allowed internal symlink preserves allowed entries and filters denylist.
        let h = handler.opendir(4, "/dir_link".to_string()).await.unwrap();
        let list = handler.readdir(5, h.handle.clone()).await.unwrap();
        let names: Vec<_> = list.files.iter().map(|f| f.filename.as_str()).collect();
        assert!(names.contains(&"inside.txt"));
        assert!(!names.contains(&"hidden.secret"));
        assert!(!names.contains(&"protected"));
        handler.close(6, h.handle).await.unwrap();

        // Deterministically replace parent directory `sub` with a symlink outside server root.
        std::fs::rename(dir.path().join("sub"), dir.path().join("sub_old")).unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("sub")).unwrap();

        assert_eq!(
            handler.lstat(7, "/sub/secret.txt".to_string()).await.unwrap_err(),
            StatusCode::PermissionDenied
        );
        assert_eq!(
            handler.stat(8, "/sub/secret.txt".to_string()).await.unwrap_err(),
            StatusCode::PermissionDenied
        );
        assert_eq!(
            handler.opendir(9, "/sub/nested".to_string()).await.unwrap_err(),
            StatusCode::PermissionDenied
        );
        assert_eq!(
            handler.opendir(10, "/sub".to_string()).await.unwrap_err(),
            StatusCode::PermissionDenied
        );
    }

    #[tokio::test]
    #[cfg(target_os = "linux")]
    async fn pinned_nested_dir_links_allow_internal_and_block_denylist_and_escapes() {
        let outside = TempDir::new().unwrap();
        std::fs::write(outside.path().join("secret.txt"), b"outside").unwrap();

        let dir = TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join("sub/nested")).unwrap();
        std::fs::create_dir_all(dir.path().join("sub/protected")).unwrap();
        std::fs::create_dir_all(dir.path().join("protected")).unwrap();
        std::fs::write(dir.path().join("sub/inside.txt"), b"hello").unwrap();
        std::fs::write(dir.path().join("sub/hidden.secret"), b"secret").unwrap();
        std::fs::write(dir.path().join("sub/nested/deep.txt"), b"deep").unwrap();
        std::fs::write(dir.path().join("sub/nested/deep.secret"), b"secret").unwrap();
        std::fs::write(dir.path().join("sub/protected/x.txt"), b"denied").unwrap();
        std::fs::write(dir.path().join("protected/y.txt"), b"denied").unwrap();

        std::os::unix::fs::symlink("sub", dir.path().join("dir_link")).unwrap();
        std::os::unix::fs::symlink("nested", dir.path().join("sub/nested_link")).unwrap();
        std::os::unix::fs::symlink("inside.txt", dir.path().join("sub/sub_file_link")).unwrap();
        std::os::unix::fs::symlink("protected", dir.path().join("prot_link")).unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("sub/out_link")).unwrap();
        std::os::unix::fs::symlink("loop_b", dir.path().join("loop_a")).unwrap();
        std::os::unix::fs::symlink("loop_a", dir.path().join("loop_b")).unwrap();

        let mut handler =
            SftpHandler::new(make_ctx(&dir, vec![PERM_FILE_READ], false, false), "127.0.0.1");

        // Positive: stat and lstat through allowed internal directory symlinks.
        let st_inside = handler.stat(1, "/dir_link/inside.txt".to_string()).await.unwrap();
        assert_eq!(st_inside.attrs.size, Some(5));
        let lst_inside = handler.lstat(2, "/dir_link/inside.txt".to_string()).await.unwrap();
        assert_eq!(lst_inside.attrs.size, Some(5));

        // Positive: nested directory symlinks and leaf symlink through parent dir link.
        let st_deep = handler
            .stat(3, "/dir_link/nested_link/deep.txt".to_string())
            .await
            .unwrap();
        assert_eq!(st_deep.attrs.size, Some(4));
        let lst_deep = handler
            .lstat(4, "/dir_link/nested_link/deep.txt".to_string())
            .await
            .unwrap();
        assert_eq!(lst_deep.attrs.size, Some(4));

        let lst_leaf_link = handler
            .lstat(5, "/dir_link/sub_file_link".to_string())
            .await
            .unwrap();
        assert_eq!(lst_leaf_link.attrs.permissions.unwrap() & 0o170000, 0o120000);
        let st_leaf_link = handler
            .stat(6, "/dir_link/sub_file_link".to_string())
            .await
            .unwrap();
        assert_eq!(st_leaf_link.attrs.size, Some(5));

        // Positive: opendir + readdir through nested directory symlink preserves allowed entries and filters denylist.
        let h = handler
            .opendir(7, "/dir_link/nested_link".to_string())
            .await
            .unwrap();
        let list = handler.readdir(8, h.handle.clone()).await.unwrap();
        let names: Vec<_> = list.files.iter().map(|f| f.filename.as_str()).collect();
        assert!(names.contains(&"deep.txt"));
        assert!(!names.contains(&"deep.secret"));
        handler.close(9, h.handle).await.unwrap();

        // Blocked: denylisted files/directories, escaping symlinks, and symlink loops.
        for (req_id, path) in [
            (10, "/dir_link/hidden.secret"),
            (11, "/dir_link/nested_link/deep.secret"),
            (12, "/dir_link/protected/x.txt"),
            (13, "/prot_link/y.txt"),
            (14, "/dir_link/out_link/secret.txt"),
            (15, "/loop_a/x"),
        ] {
            assert_eq!(
                handler.stat(req_id, path.to_string()).await.unwrap_err(),
                StatusCode::PermissionDenied,
                "stat should deny {path}"
            );
            assert_eq!(
                handler.lstat(req_id + 100, path.to_string()).await.unwrap_err(),
                StatusCode::PermissionDenied,
                "lstat should deny {path}"
            );
        }

        for (req_id, path) in [
            (20, "/dir_link/protected"),
            (21, "/prot_link"),
            (22, "/dir_link/out_link"),
            (23, "/loop_a"),
        ] {
            assert_eq!(
                handler.opendir(req_id, path.to_string()).await.unwrap_err(),
                StatusCode::PermissionDenied,
                "opendir should deny {path}"
            );
        }
    }
}
