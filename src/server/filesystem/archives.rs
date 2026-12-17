use std::fs::File;
use std::io::{BufReader, Read, Seek};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use rar_reader::EntryKind;

use super::{
    Filesystem, QuotaWriter, join_virtual, normalize_relative_components,
    validate_archive_entry_path, validate_symlink_containment, MAX_PATH_LENGTH,
};
use crate::server::errors::FilesystemError;

const DECODER_MAX_MEMORY_BYTES: u64 = 64 * 1024 * 1024;
const SEVENZ_MAX_MEMORY_KB: usize = 64 * 1024;
const ARCHIVE_MAX_ENTRIES: usize = 100_000;
const BROTLI_BUFFER_SIZE: usize = 4096;

pub(super) fn rar_limits() -> rar_reader::Limits {
    let mut limits = rar_reader::Limits::default();
    limits.max_memory = DECODER_MAX_MEMORY_BYTES;
    limits.max_entry_size = 4 << 30;
    limits.max_total_size = 16 << 30;
    limits.max_entries = ARCHIVE_MAX_ENTRIES as u32;
    limits.sfx_search = 0;
    limits
}

pub(super) fn brotli_decoder<R: Read>(reader: R) -> brotli::Decompressor<R> {
    brotli::Decompressor::new(reader, BROTLI_BUFFER_SIZE)
}

pub(super) fn lz4_decoder<R: Read>(reader: R) -> lz4_flex::frame::FrameDecoder<R> {
    lz4_flex::frame::FrameDecoder::new(reader)
}

pub(super) fn check_rar_space<F>(
    file: File,
    total: &mut i64,
    mut check_add: F,
) -> Result<(), FilesystemError>
where
    F: FnMut(&mut i64, &str, u64) -> Result<(), FilesystemError>,
{
    let archive = rar_reader::Archive::with_limits(BufReader::new(file), rar_limits())
        .map_err(map_rar_err)?;
    for entry in archive.entries() {
        let name = entry.name.replace('\\', "/");
        check_add(total, &name, entry.size)?;
    }
    Ok(())
}

pub(super) fn check_7z_space<F>(
    file: File,
    total: &mut i64,
    mut check_add: F,
) -> Result<(), FilesystemError>
where
    F: FnMut(&mut i64, &str, u64) -> Result<(), FilesystemError>,
{
    let seven = open_7z_with_limits(file)?;

    for entry in &seven.archive().files {
        if entry.is_anti_item {
            continue;
        }
        let name = entry.name().replace('\\', "/");
        check_add(total, &name, entry.size())?;
    }
    Ok(())
}

impl Filesystem {
    pub(super) fn extract_rar(
        &self,
        dir: &str,
        dest_dir: &Path,
        file: File,
        keep_denylist: bool,
    ) -> Result<(), FilesystemError> {
        let mut archive = rar_reader::Archive::with_limits(BufReader::new(file), rar_limits())
            .map_err(map_rar_err)?;

        let count = archive.entries().len();
        for index in 0..count {
            let (name, kind, host_os, attributes, modified, encrypted) = {
                let entry = &archive.entries()[index];
                (
                    entry.name.replace('\\', "/"),
                    entry.kind.clone(),
                    entry.host_os,
                    entry.attributes,
                    entry.modified,
                    entry.encrypted,
                )
            };

            validate_archive_entry_path(dir, &name)?;
            let target_rel = join_virtual(dir, &name);
            if !keep_denylist && self.is_ignored(&[&target_rel]).is_err() {
                continue;
            }
            let out_path = self.safe_path_nofollow(&target_rel)?;
            if !out_path.starts_with(dest_dir) {
                return Err(FilesystemError::bad_path_resolution(
                    &name,
                    out_path.to_string_lossy(),
                ));
            }
            if encrypted {
                return Err(FilesystemError::unknown("archive entry is encrypted"));
            }

            match kind {
                EntryKind::Directory => {
                    let rel = normalize_relative_components(&target_rel)?;
                    self.mkdir_all_rel(&rel, &target_rel)?;
                }
                EntryKind::Symlink { target, .. } => {
                    let link_target = String::from_utf8_lossy(&target).replace('\\', "/");
                    if link_target.is_empty() || link_target.len() > MAX_PATH_LENGTH {
                        return Err(FilesystemError::bad_path_resolution(
                            &target_rel,
                            &link_target,
                        ));
                    }
                    validate_symlink_containment(&target_rel, &link_target)?;
                    let _ = self.symlink_file_unchecked(&link_target, &target_rel);
                }
                EntryKind::Hardlink { target } | EntryKind::Junction { target } => {
                    let link_target = String::from_utf8_lossy(&target).replace('\\', "/");
                    validate_symlink_containment(&target_rel, &link_target)?;
                }
                EntryKind::File => {
                    let mode = if host_os == rar_reader::HostOs::Unix {
                        let m = attributes & 0o777;
                        if m != 0 { m } else { 0o644 }
                    } else {
                        0o644
                    };
                    self.write_rar_entry_with_quota(&target_rel, &mut archive, index, mode)?;
                    if let Some(dt) = modified {
                        let secs = dt.unix_seconds();
                        if secs >= 0 {
                            let _ = self.chtimes_file(
                                &target_rel,
                                UNIX_EPOCH + Duration::from_secs(secs as u64),
                            );
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn write_rar_entry_with_quota<R: Read + Seek>(
        &self,
        path: &str,
        archive: &mut rar_reader::Archive<R>,
        index: usize,
        mode: u32,
    ) -> Result<(), FilesystemError> {
        if self.max_disk() < 0 {
            return Err(FilesystemError::disk_space());
        }
        let (file, _existed, old_size) = self.open_regular_write(path, false, false, mode)?;
        if old_size > 0 {
            file.set_len(0)?;
            self.disk.adjust_disk(-old_size);
        }
        let mut qw = QuotaWriter::new(file, Arc::clone(&self.disk), 0, 0);
        let res = archive.extract(index, &mut qw);
        let quota_hit = qw.quota_exceeded();
        match res {
            Ok(_) => {
                let _ = qw.finish_and_reconcile()?;
                #[cfg(unix)]
                let _ = self.chmod_file_nofollow(path, mode);
                let _ = self.chown_if_enabled(path);
                Ok(())
            }
            Err(e) => {
                drop(qw);
                let _ = self.remove_path_internal(path);
                if quota_hit {
                    Err(FilesystemError::disk_space())
                } else {
                    Err(map_rar_err(e))
                }
            }
        }
    }

    pub(super) fn extract_7z(
        &self,
        dir: &str,
        dest_dir: &Path,
        file: File,
        keep_denylist: bool,
    ) -> Result<(), FilesystemError> {
        let mut seven = open_7z_with_limits(file)?;

        let mut fs_err: Option<FilesystemError> = None;
        let res = seven.for_each_entries(|entry, reader| {
            if entry.is_anti_item {
                return Ok(true);
            }

            let name = entry.name().replace('\\', "/");
            if let Err(e) = validate_archive_entry_path(dir, &name) {
                fs_err = Some(e);
                return Err(sevenz_rust2::Error::Other("aborted".into()));
            }

            let target_rel = join_virtual(dir, &name);
            if !keep_denylist && self.is_ignored(&[&target_rel]).is_err() {
                return Ok(true);
            }

            let out_path = match self.safe_path_nofollow(&target_rel) {
                Ok(p) => p,
                Err(e) => {
                    fs_err = Some(e);
                    return Err(sevenz_rust2::Error::Other("aborted".into()));
                }
            };
            if !out_path.starts_with(dest_dir) {
                fs_err = Some(FilesystemError::bad_path_resolution(
                    &name,
                    out_path.to_string_lossy(),
                ));
                return Err(sevenz_rust2::Error::Other("aborted".into()));
            }

            let unix_mode =
                if entry.has_windows_attributes && (entry.windows_attributes & 0x8000 != 0) {
                    Some(entry.windows_attributes >> 16)
                } else {
                    None
                };
            let is_symlink = unix_mode.is_some_and(|m| (m & 0o170000) == 0o120000);

            if is_symlink {
                let mut link_buf = Vec::new();
                if let Err(e) = reader
                    .take((MAX_PATH_LENGTH + 1) as u64)
                    .read_to_end(&mut link_buf)
                {
                    fs_err = Some(FilesystemError::from(e));
                    return Err(sevenz_rust2::Error::Other("aborted".into()));
                }
                let link_target = String::from_utf8_lossy(&link_buf).replace('\\', "/");
                if link_target.is_empty() || link_target.len() > MAX_PATH_LENGTH {
                    fs_err = Some(FilesystemError::bad_path_resolution(
                        &target_rel,
                        &link_target,
                    ));
                    return Err(sevenz_rust2::Error::Other("aborted".into()));
                }
                if let Err(e) = validate_symlink_containment(&target_rel, &link_target) {
                    fs_err = Some(e);
                    return Err(sevenz_rust2::Error::Other("aborted".into()));
                }
                let _ = self.symlink_file_unchecked(&link_target, &target_rel);
                return Ok(true);
            }

            if entry.is_directory() {
                if let Err(e) = normalize_relative_components(&target_rel)
                    .and_then(|rel| self.mkdir_all_rel(&rel, &target_rel))
                {
                    fs_err = Some(e);
                    return Err(sevenz_rust2::Error::Other("aborted".into()));
                }
            } else {
                let mode = unix_mode
                    .filter(|m| (m & 0o170000) == 0o100000)
                    .map(|m| m & 0o777)
                    .filter(|&m| m != 0)
                    .unwrap_or(0o644);
                if let Err(e) = self.write_from_quota(&target_rel, reader, mode) {
                    fs_err = Some(e);
                    return Err(sevenz_rust2::Error::Other("aborted".into()));
                }
                if entry.has_last_modified_date
                    && let Some(st) = nt_time_to_system_time(entry.last_modified_date())
                {
                    let _ = self.chtimes_file(&target_rel, st);
                }
            }
            Ok(true)
        });

        if let Some(e) = fs_err {
            return Err(e);
        }
        res.map_err(|e| FilesystemError::unknown(e.to_string()))?;
        Ok(())
    }
}

fn open_7z_with_limits(
    file: File,
) -> Result<sevenz_rust2::ArchiveReader<BufReader<File>>, FilesystemError> {
    let seven = sevenz_rust2::ArchiveReader::new_with_memory_limit(
        BufReader::new(file),
        sevenz_rust2::Password::empty(),
        SEVENZ_MAX_MEMORY_KB,
    )
    .map_err(|e| FilesystemError::unknown(e.to_string()))?;

    if seven.archive().files.len() > ARCHIVE_MAX_ENTRIES {
        return Err(FilesystemError::unknown(format!(
            "archive contains too many entries ({} > {})",
            seven.archive().files.len(),
            ARCHIVE_MAX_ENTRIES
        )));
    }
    Ok(seven)
}

fn nt_time_to_system_time(nt: sevenz_rust2::NtTime) -> Option<std::time::SystemTime> {
    const TICKS_PER_SEC: u64 = 10_000_000;
    let raw = u64::from(nt);
    let unix_epoch = u64::from(sevenz_rust2::NtTime::UNIX_EPOCH);
    if let Some(ticks) = raw.checked_sub(unix_epoch) {
        let dur = Duration::new(ticks / TICKS_PER_SEC, ((ticks % TICKS_PER_SEC) * 100) as u32);
        UNIX_EPOCH.checked_add(dur)
    } else {
        let ticks = unix_epoch - raw;
        let dur = Duration::new(ticks / TICKS_PER_SEC, ((ticks % TICKS_PER_SEC) * 100) as u32);
        UNIX_EPOCH.checked_sub(dur)
    }
}

fn map_rar_err(err: rar_reader::Error) -> FilesystemError {
    match err {
        rar_reader::Error::NotRar => FilesystemError::unknown_archive(),
        other => FilesystemError::unknown(other.to_string()),
    }
}
