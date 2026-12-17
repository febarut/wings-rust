#![cfg(target_os = "linux")]

use std::collections::HashMap;
use std::ffi::CString;
use std::os::unix::fs::symlink;
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use russh_sftp::protocol::StatusCode;
use russh_sftp::server::Handler;
use tempfile::TempDir;
use tokio::sync::Mutex;

use wings::config::{Configuration, get_global, set_global};
use wings::server::filesystem::Filesystem;
use wings::sftp::handler::SftpHandler;
use wings::sftp::permissions::{PERM_FILE_READ, SftpSessionContext};

const RESOLVE_BENEATH: u64 = 0x08;
const INSIDE_FILE_LEN: u64 = 11; // b"inside-safe".len()
const INSIDE_LINK_TARGET: &str = "target.txt";
const OUTSIDE_FILE_LEN: u64 = 4096;
const OUTSIDE_LINK_TARGET: &str = "outside_canary.txt";

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

fn config_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

fn probe_openat2_beneath(dir: &Path) -> Result<bool, std::io::Error> {
    let dir_file = std::fs::File::open(dir)?;
    let c_dot = CString::new(".").unwrap();
    let how = OpenHow {
        flags: (libc::O_RDONLY | libc::O_CLOEXEC | libc::O_DIRECTORY) as u64,
        mode: 0,
        resolve: RESOLVE_BENEATH,
    };
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dir_file.as_raw_fd(),
            c_dot.as_ptr(),
            &how as *const OpenHow,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if fd >= 0 {
        unsafe {
            libc::close(fd as libc::c_int);
        }
        return Ok(true);
    }
    let err = std::io::Error::last_os_error();
    if matches!(err.raw_os_error(), Some(libc::ENOSYS | libc::EPERM)) {
        return Ok(false);
    }
    Err(err)
}

fn swap_parent_entries(
    server_root_fd: libc::c_int,
    server_root: &Path,
    outside_dir: &Path,
    parent_cstr: &CString,
    alt_cstr: &CString,
) -> std::io::Result<()> {
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            server_root_fd,
            parent_cstr.as_ptr(),
            server_root_fd,
            alt_cstr.as_ptr(),
            libc::RENAME_EXCHANGE,
        )
    };
    if rc == 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    if !matches!(
        err.raw_os_error(),
        Some(libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP)
    ) {
        return Err(err);
    }

    let parent_path = server_root.join("parent");
    let alt_path = server_root.join("alt_parent");
    let meta = std::fs::symlink_metadata(&parent_path)?;
    if meta.file_type().is_symlink() {
        std::fs::remove_file(&parent_path)?;
        std::fs::rename(&alt_path, &parent_path)?;
        symlink(outside_dir, &alt_path)?;
    } else {
        std::fs::rename(&parent_path, &alt_path)?;
        symlink(outside_dir, &parent_path)?;
    }
    Ok(())
}

fn assert_stat_is_inside(attrs: &russh_sftp::protocol::FileAttributes) {
    assert_eq!(
        attrs.size,
        Some(INSIDE_FILE_LEN),
        "stat escaped to outside file size: {attrs:?}"
    );
    let mode = attrs.permissions.expect("stat should include permissions");
    assert_eq!(
        mode & (libc::S_IFMT as u32),
        libc::S_IFREG as u32,
        "stat should resolve to regular file"
    );
}

fn assert_lstat_is_inside_link(attrs: &russh_sftp::protocol::FileAttributes) {
    let mode = attrs.permissions.expect("lstat should include permissions");
    assert_eq!(
        mode & (libc::S_IFMT as u32),
        libc::S_IFLNK as u32,
        "lstat should report symlink without following"
    );
    assert_eq!(
        attrs.size,
        Some(INSIDE_LINK_TARGET.len() as u64),
        "lstat escaped to outside symlink target ({OUTSIDE_LINK_TARGET}): {attrs:?}"
    );
}

fn assert_listing_is_inside(files: &[russh_sftp::protocol::File]) {
    let mut saw_target = false;
    let mut saw_inside_only = false;
    let mut saw_link = false;
    for entry in files {
        assert_ne!(
            entry.filename, OUTSIDE_LINK_TARGET,
            "readdir leaked outside canary file"
        );
        match entry.filename.as_str() {
            "target.txt" => {
                saw_target = true;
                assert_eq!(
                    entry.attrs.size,
                    Some(INSIDE_FILE_LEN),
                    "readdir leaked outside target.txt size"
                );
            }
            "inside_only.txt" => saw_inside_only = true,
            "link_to_target" => saw_link = true,
            other => panic!("unexpected entry in readdir listing: {other}"),
        }
    }
    assert!(saw_target, "readdir listing missing target.txt");
    assert!(saw_inside_only, "readdir listing missing inside_only.txt");
    assert!(saw_link, "readdir listing missing link_to_target");
}

struct MutatorDoneGuard(Arc<AtomicBool>);

impl Drop for MutatorDoneGuard {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

struct MutatorGuard {
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl MutatorGuard {
    fn stop_and_join(mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            handle.join().expect("mutator thread panicked");
        }
    }
}

impl Drop for MutatorGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

async fn run_parent_replace_race_for_mode(forced_mode: &str, expect_openat2: bool) {
    let _guard = config_lock().lock().await;

    let temp_dir = TempDir::new().expect("create isolated TempDir");
    let root_path = temp_dir.path().to_path_buf();
    let server_root = root_path.join("server_root");
    let outside_dir = root_path.join("outside_dir");
    std::fs::create_dir_all(&server_root).expect("create server_root");
    std::fs::create_dir_all(&outside_dir).expect("create outside_dir");

    // Prove kernel openat2(RESOLVE_BENEATH) availability and auto-detection parity.
    let openat2_available =
        probe_openat2_beneath(&server_root).expect("probe openat2(RESOLVE_BENEATH)");
    let mut auto_cfg = Configuration::default();
    auto_cfg.system.openat_mode = "auto".to_string();
    assert_eq!(
        auto_cfg.system.use_openat2(),
        openat2_available,
        "auto mode should match kernel openat2(RESOLVE_BENEATH) availability"
    );

    // Force requested mode via global config and verify active configuration.
    let mut cfg = Configuration::default();
    cfg.system.openat_mode = forced_mode.to_string();
    set_global(cfg);
    let active_cfg = get_global().expect("global config must be set");
    assert_eq!(active_cfg.system.openat_mode, forced_mode);
    assert_eq!(active_cfg.system.use_openat2(), expect_openat2);

    // Populate outside directory (never reachable from server_root).
    std::fs::write(
        outside_dir.join("target.txt"),
        vec![b'X'; OUTSIDE_FILE_LEN as usize],
    )
    .expect("write outside target.txt");
    std::fs::write(outside_dir.join(OUTSIDE_LINK_TARGET), b"OUTSIDE-SECRET")
        .expect("write outside canary");
    symlink(OUTSIDE_LINK_TARGET, outside_dir.join("link_to_target"))
        .expect("create outside symlink");

    // Populate inside parent directory.
    let parent_dir = server_root.join("parent");
    std::fs::create_dir_all(&parent_dir).expect("create inside parent");
    std::fs::write(parent_dir.join("target.txt"), b"inside-safe")
        .expect("write inside target.txt");
    std::fs::write(parent_dir.join("inside_only.txt"), b"only-inside")
        .expect("write inside_only.txt");
    symlink(INSIDE_LINK_TARGET, parent_dir.join("link_to_target"))
        .expect("create inside symlink");

    // Create sibling symlink pointing outside server_root for atomic parent exchange.
    let alt_parent = server_root.join("alt_parent");
    symlink(&outside_dir, &alt_parent).expect("create alt_parent escape symlink");

    let fs = Arc::new(Filesystem::new(&server_root, 0, &[]).expect("init Filesystem"));

    let stop = Arc::new(AtomicBool::new(false));
    let mutator_done = Arc::new(AtomicBool::new(false));
    let swaps = Arc::new(AtomicUsize::new(0));
    let stat_ok = Arc::new(AtomicUsize::new(0));
    let lstat_ok = Arc::new(AtomicUsize::new(0));
    let opendir_ok = Arc::new(AtomicUsize::new(0));
    let overlap_stat_ok = Arc::new(AtomicUsize::new(0));
    let overlap_lstat_ok = Arc::new(AtomicUsize::new(0));
    let overlap_opendir_ok = Arc::new(AtomicUsize::new(0));
    let rejected = Arc::new(AtomicUsize::new(0));

    let mutator_root = server_root.clone();
    let mutator_outside = outside_dir.clone();
    let mutator_stop = Arc::clone(&stop);
    let mutator_done_flag = Arc::clone(&mutator_done);
    let mutator_swaps = Arc::clone(&swaps);
    let mutator = std::thread::spawn(move || {
        let _done_guard = MutatorDoneGuard(mutator_done_flag);
        let root_file = std::fs::File::open(&mutator_root).expect("open server_root");
        let root_fd = root_file.as_raw_fd();
        let parent_c = CString::new(b"parent".as_slice()).unwrap();
        let alt_c = CString::new(b"alt_parent".as_slice()).unwrap();
        while !mutator_stop.load(Ordering::Acquire) {
            swap_parent_entries(
                root_fd,
                &mutator_root,
                &mutator_outside,
                &parent_c,
                &alt_c,
            )
            .expect("swap parent entries");
            mutator_swaps.fetch_add(1, Ordering::AcqRel);
            std::thread::yield_now();
        }
    });
    let mutator_guard = MutatorGuard {
        stop: Arc::clone(&stop),
        handle: Some(mutator),
    };

    let mut workers = Vec::new();
    for worker_idx in 0..4 {
        let fs = Arc::clone(&fs);
        let server_root = server_root.clone();
        let mutator_done = Arc::clone(&mutator_done);
        let swaps = Arc::clone(&swaps);
        let stat_ok = Arc::clone(&stat_ok);
        let lstat_ok = Arc::clone(&lstat_ok);
        let opendir_ok = Arc::clone(&opendir_ok);
        let overlap_stat_ok = Arc::clone(&overlap_stat_ok);
        let overlap_lstat_ok = Arc::clone(&overlap_lstat_ok);
        let overlap_opendir_ok = Arc::clone(&overlap_opendir_ok);
        let rejected = Arc::clone(&rejected);

        workers.push(tokio::spawn(async move {
            let ctx = SftpSessionContext {
                user_uuid: format!("user-{worker_idx}"),
                server_uuid: "srv-race".to_string(),
                server_root,
                permissions: vec![PERM_FILE_READ.to_string()],
                read_only: false,
                protected_state: false,
                protected_check: None,
                denylist: Vec::new(),
            };
            let mut handler = SftpHandler::new(ctx, "127.0.0.1").with_filesystem(fs);
            handler.init(3, HashMap::new()).await.expect("sftp init");

            let mut req_id = 1u32;
            let mut iter = 0usize;
            while (iter < 300 || swaps.load(Ordering::Acquire) < 40)
                && !mutator_done.load(Ordering::Acquire)
            {
                iter += 1;

                // 1. SFTP stat
                req_id = req_id.wrapping_add(1);
                match handler.stat(req_id, "/parent/target.txt".to_string()).await {
                    Ok(attrs) => {
                        assert_stat_is_inside(&attrs.attrs);
                        stat_ok.fetch_add(1, Ordering::Relaxed);
                        if swaps.load(Ordering::Acquire) > 0 {
                            overlap_stat_ok.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    Err(
                        StatusCode::PermissionDenied
                        | StatusCode::NoSuchFile
                        | StatusCode::Failure,
                    ) => {
                        rejected.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(other) => panic!("unexpected stat error: {other:?}"),
                }

                // 2. SFTP lstat on symlink
                req_id = req_id.wrapping_add(1);
                match handler
                    .lstat(req_id, "/parent/link_to_target".to_string())
                    .await
                {
                    Ok(attrs) => {
                        assert_lstat_is_inside_link(&attrs.attrs);
                        lstat_ok.fetch_add(1, Ordering::Relaxed);
                        if swaps.load(Ordering::Acquire) > 0 {
                            overlap_lstat_ok.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    Err(
                        StatusCode::PermissionDenied
                        | StatusCode::NoSuchFile
                        | StatusCode::Failure,
                    ) => {
                        rejected.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(other) => panic!("unexpected lstat error: {other:?}"),
                }

                // 3. SFTP opendir + readdir listing + close
                req_id = req_id.wrapping_add(1);
                match handler.opendir(req_id, "/parent".to_string()).await {
                    Ok(handle) => {
                        let mut listed = Vec::new();
                        loop {
                            req_id = req_id.wrapping_add(1);
                            match handler.readdir(req_id, handle.handle.clone()).await {
                                Ok(name) => listed.extend(name.files),
                                Err(StatusCode::Eof) => break,
                                Err(other) => panic!("unexpected readdir error: {other:?}"),
                            }
                        }
                        req_id = req_id.wrapping_add(1);
                        handler
                            .close(req_id, handle.handle)
                            .await
                            .expect("close dir handle");
                        assert_listing_is_inside(&listed);
                        opendir_ok.fetch_add(1, Ordering::Relaxed);
                        if swaps.load(Ordering::Acquire) > 0 {
                            overlap_opendir_ok.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    Err(
                        StatusCode::PermissionDenied
                        | StatusCode::NoSuchFile
                        | StatusCode::Failure,
                    ) => {
                        rejected.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(other) => panic!("unexpected opendir error: {other:?}"),
                }

                tokio::task::yield_now().await;
            }
        }));
    }

    let mut worker_err = None;
    let mut iter_workers = workers.into_iter();
    while let Some(worker) = iter_workers.next() {
        if let Err(err) = worker.await {
            stop.store(true, Ordering::Release);
            for rest in iter_workers {
                rest.abort();
                let _ = rest.await;
            }
            worker_err = Some(err);
            break;
        }
    }
    mutator_guard.stop_and_join();
    if let Some(err) = worker_err {
        std::panic::resume_unwind(err.into_panic());
    }

    // Verify meaningful concurrency, containment rejections, and successes during overlap.
    assert!(
        swaps.load(Ordering::Acquire) >= 40,
        "expected >= 40 parent swaps"
    );
    assert!(
        stat_ok.load(Ordering::Relaxed) > 0 && overlap_stat_ok.load(Ordering::Relaxed) > 0,
        "expected at least one successful SFTP stat during swap overlap under {forced_mode} (openat2_available={openat2_available})"
    );
    assert!(
        lstat_ok.load(Ordering::Relaxed) > 0 && overlap_lstat_ok.load(Ordering::Relaxed) > 0,
        "expected at least one successful SFTP lstat during swap overlap under {forced_mode} (openat2_available={openat2_available})"
    );
    assert!(
        opendir_ok.load(Ordering::Relaxed) > 0 && overlap_opendir_ok.load(Ordering::Relaxed) > 0,
        "expected at least one successful SFTP opendir/readdir during swap overlap under {forced_mode} (openat2_available={openat2_available})"
    );
    assert!(
        rejected.load(Ordering::Relaxed) > 0,
        "expected at least one containment rejection during parent swap under {forced_mode}"
    );

    // Explicitly verify TempDir cleanup.
    drop(fs);
    temp_dir.close().expect("clean up isolated TempDir");
    assert!(
        !root_path.exists(),
        "TempDir root should be removed after cleanup"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sftp_parent_replace_race_forced_openat2_mode() {
    run_parent_replace_race_for_mode("openat2", true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sftp_parent_replace_race_forced_openat_mode() {
    run_parent_replace_race_for_mode("openat", false).await;
}
