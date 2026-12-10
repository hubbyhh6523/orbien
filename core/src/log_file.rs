//! Opt-in log file sink with size-based rotation (#70).
//!
//! Borrowed from the upstream orbien-org/orbien log file feature
//! (daily rotation via `tracing-appender` + `chrono`), reimplemented
//! hand-rolled: size rotation needs neither crate, and the
//! permission/error semantics follow this fork's standards instead
//! (0600 file, 0700 new parent directory — the same rules as
//! [`crate::private_file`]). One shared implementation for the
//! client and server binaries so the rules cannot drift.
//!
//! Failure model: opening the file at startup is fail-fast (the
//! operator explicitly asked for a file sink; silently not having
//! one is worse than not starting). Once running, a write or
//! rotation failure — disk full, directory removed, permissions
//! changed — never panics and never blocks the data plane: the
//! line is dropped from the file, counted, and reported on stderr
//! at most once a minute. Stdout always keeps its copy.

use crate::config::LogConfig;
use crate::private_file::create_dir_all_private;
use anyhow::Context;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How often a persistent file-write failure may be reported on
/// stderr. The first failure always reports.
const WARN_INTERVAL: Duration = Duration::from_secs(60);

/// Install the global tracing subscriber: stdout always, plus the
/// rotating file from `[log]` when enabled. `create_file` is false
/// for `--check-config`, which must not create the log file (it
/// only validates the config).
///
/// Must be called once, after the config is loaded — the config
/// decides the file sink, and a subscriber can only be installed
/// once. Errors before this point (bad args, unreadable config)
/// are returned from `main` and printed to stderr by the runtime,
/// so they stay visible without a subscriber.
pub fn init_tracing(log: &LogConfig, create_file: bool) -> anyhow::Result<()> {
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;
    use tracing_subscriber::{fmt, EnvFilter};

    let filter = EnvFilter::from_default_env().add_directive("info".parse()?);
    let stdout_layer = fmt::layer().with_writer(io::stdout);
    if create_file && log.enabled() {
        let path = PathBuf::from(log.file.as_deref().unwrap_or_default().trim());
        let writer = RotatingLogWriter::open(&path, log.max_bytes(), log.max_files)
            .with_context(|| format!("failed to open log file '{}'", path.display()))?;
        tracing_subscriber::registry()
            .with(filter)
            .with(stdout_layer)
            .with(
                fmt::layer()
                    .with_ansi(false)
                    .with_writer(move || writer.clone()),
            )
            .try_init()?;
        tracing::info!(
            log_file = %path.display(),
            max_size_mb = log.max_size_mb,
            max_files = log.max_files,
            "log file enabled (stdout unchanged)"
        );
    } else {
        tracing_subscriber::registry()
            .with(filter)
            .with(stdout_layer)
            .try_init()?;
    }
    Ok(())
}

/// A cloneable, thread-safe `Write` that appends to a file and
/// rotates it by size: `file` → `file.1` → `file.2` …, keeping
/// `max_files` files in total including the active one. Each clone
/// is one `make_writer` handle for the fmt layer; all clones share
/// the file through a mutex, so lines from concurrent tasks never
/// interleave mid-write.
#[derive(Clone)]
pub struct RotatingLogWriter {
    inner: Arc<Mutex<Inner>>,
}

struct Inner {
    path: PathBuf,
    max_bytes: u64,
    max_files: usize,
    file: Option<File>,
    size: u64,
    dropped: u64,
    last_warn: Option<Instant>,
}

impl RotatingLogWriter {
    /// Create the parent directory if missing (0700 for directories
    /// actually created), prune backups beyond the retention, and
    /// append to the existing file if there is one. An existing
    /// file with wider permissions is tightened to 0600 before
    /// anything is written, like [`crate::private_file`].
    pub fn open(path: &Path, max_bytes: u64, max_files: usize) -> io::Result<Self> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            create_dir_all_private(parent)?;
        }
        prune_beyond(path, max_files);
        let (file, size) = open_log_file(path, false)?;
        Ok(Self {
            inner: Arc::new(Mutex::new(Inner {
                path: path.to_path_buf(),
                max_bytes: max_bytes.max(1),
                max_files: max_files.max(1),
                file: Some(file),
                size,
                dropped: 0,
                last_warn: None,
            })),
        })
    }

    /// Lines dropped from the file after write/rotation failures.
    pub fn dropped(&self) -> u64 {
        self.lock().dropped
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        // A poisoned lock means some writer panicked while holding
        // it; logging must still not panic, so take the inner state
        // as-is.
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl Write for RotatingLogWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.lock().write_line(buf);
        // Never propagate: a log sink failure must not surface in
        // the caller. Drops are counted and reported separately.
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Some(file) = self.lock().file.as_mut() {
            let _ = file.flush();
        }
        Ok(())
    }
}

impl Inner {
    fn write_line(&mut self, buf: &[u8]) {
        if buf.is_empty() {
            return;
        }
        // Rotate before the write that would cross the cap, but
        // never rotate an empty file: one oversized event is
        // written whole into a fresh file instead of looping.
        if self.size > 0 && self.size.saturating_add(buf.len() as u64) > self.max_bytes {
            if let Err(e) = self.rotate() {
                self.note_error(&e);
            }
        }
        if self.file.is_none() {
            // A failed rotation (or an earlier failure) left no
            // handle; try to reopen in append mode before giving up
            // on this line, so a transient error self-heals.
            match open_log_file(&self.path, false) {
                Ok((file, size)) => {
                    self.file = Some(file);
                    self.size = size;
                }
                Err(e) => {
                    self.note_error(&e);
                    return;
                }
            }
        }
        let file = self.file.as_mut().expect("file just reopened");
        match file.write_all(buf) {
            Ok(()) => self.size += buf.len() as u64,
            Err(e) => self.note_error(&e),
        }
    }

    fn rotate(&mut self) -> io::Result<()> {
        // Close first: renaming an open file is fine on Unix but
        // fails on Windows.
        self.file = None;
        if self.max_files <= 1 {
            let (file, size) = open_log_file(&self.path, true)?;
            self.file = Some(file);
            self.size = size;
            return Ok(());
        }
        // Shift backups up, oldest first out. Best effort per step:
        // a missing backup (first rotations) is normal, and a
        // failed shift must not stop the active file rotating.
        let _ = std::fs::remove_file(backup_path(&self.path, self.max_files - 1));
        for i in (1..self.max_files - 1).rev() {
            let _ = std::fs::rename(backup_path(&self.path, i), backup_path(&self.path, i + 1));
        }
        std::fs::rename(&self.path, backup_path(&self.path, 1))?;
        let (file, size) = open_log_file(&self.path, false)?;
        self.file = Some(file);
        self.size = size;
        Ok(())
    }

    fn note_error(&mut self, e: &io::Error) {
        self.dropped += 1;
        let now = Instant::now();
        let due = self
            .last_warn
            .is_none_or(|last| now.duration_since(last) >= WARN_INTERVAL);
        if due {
            self.last_warn = Some(now);
            eprintln!(
                "warning: log file '{}' write failed ({e}); dropping log lines to the file \
                 ({} dropped so far), stdout is unaffected",
                self.path.display(),
                self.dropped
            );
        }
    }
}

fn open_log_file(path: &Path, truncate: bool) -> io::Result<(File, u64)> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true);
    if truncate {
        opts.truncate(true);
    } else {
        opts.append(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path)?;
    // `mode` only applies at creation; an existing file may be
    // wider. Logs can carry audit events and peer addresses, so
    // tighten before writing, like the secret-bearing files.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    let size = file.metadata()?.len();
    Ok((file, size))
}

fn backup_path(path: &Path, n: usize) -> PathBuf {
    let mut name = path
        .file_name()
        .map(|name| name.to_os_string())
        .unwrap_or_default();
    name.push(format!(".{n}"));
    path.with_file_name(name)
}

/// Remove `file.N` backups at or beyond the retention (`max_files`
/// counts the active file, so backups `.1`..=`.max_files-1` stay).
/// Runs at open so lowering `maxFiles` in the config actually
/// reclaims the old backups on the next start. Only exact
/// `<file name>.<digits>` siblings are touched.
fn prune_beyond(path: &Path, max_files: usize) {
    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return;
    };
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let prefix = format!("{file_name}.");
    let Ok(entries) = std::fs::read_dir(parent) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(suffix) = name.to_str().and_then(|n| n.strip_prefix(&prefix)) else {
            continue;
        };
        if let Ok(n) = suffix.parse::<usize>() {
            if n >= max_files.max(1) {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("orbien-log-file-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn read(path: &Path) -> String {
        std::fs::read_to_string(path).unwrap()
    }

    #[test]
    fn appends_to_existing_file() {
        let dir = test_dir("append");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("orbien.log");
        std::fs::write(&path, "old line\n").unwrap();
        let mut writer = RotatingLogWriter::open(&path, 1024, 5).unwrap();
        writer.write_all(b"new line\n").unwrap();
        drop(writer);
        assert_eq!(read(&path), "old line\nnew line\n");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotates_by_size_and_prunes_beyond_max_files() {
        let dir = test_dir("rotate");
        let path = dir.join("orbien.log");
        // 10-byte cap, 3 files total (active + .1 + .2).
        let mut writer = RotatingLogWriter::open(&path, 10, 3).unwrap();
        for line in ["aaaa\n", "bbbb\n", "cccc\n", "dddd\n", "eeee\n"] {
            writer.write_all(line.as_bytes()).unwrap();
        }
        drop(writer);
        // Each pair of lines fills a file; the third line rotates.
        assert_eq!(read(&path), "eeee\n");
        assert_eq!(read(&backup_path(&path, 1)), "cccc\ndddd\n");
        assert_eq!(read(&backup_path(&path, 2)), "aaaa\nbbbb\n");
        assert!(!backup_path(&path, 3).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn max_files_one_truncates_instead_of_backing_up() {
        let dir = test_dir("truncate");
        let path = dir.join("orbien.log");
        let mut writer = RotatingLogWriter::open(&path, 10, 1).unwrap();
        writer.write_all(b"aaaa\nbbbb\n").unwrap();
        writer.write_all(b"cccc\n").unwrap();
        drop(writer);
        assert_eq!(read(&path), "cccc\n");
        assert!(!backup_path(&path, 1).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn oversized_single_write_is_kept_whole() {
        let dir = test_dir("oversized");
        let path = dir.join("orbien.log");
        let mut writer = RotatingLogWriter::open(&path, 4, 2).unwrap();
        writer.write_all(b"0123456789\n").unwrap();
        writer.write_all(b"x\n").unwrap();
        drop(writer);
        assert_eq!(read(&backup_path(&path, 1)), "0123456789\n");
        assert_eq!(read(&path), "x\n");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn open_prunes_stale_backups_beyond_retention() {
        let dir = test_dir("prune");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("orbien.log");
        for n in 1..=6 {
            std::fs::write(backup_path(&path, n), "stale\n").unwrap();
        }
        // A sibling that merely shares the prefix is not a backup.
        std::fs::write(dir.join("orbien.log.bak"), "keep\n").unwrap();
        let writer = RotatingLogWriter::open(&path, 1024, 3).unwrap();
        drop(writer);
        assert!(backup_path(&path, 1).exists());
        assert!(backup_path(&path, 2).exists());
        for n in 3..=6 {
            assert!(!backup_path(&path, n).exists(), ".{n} pruned");
        }
        assert!(dir.join("orbien.log.bak").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn file_is_0600_and_new_dir_is_0700() {
        use std::os::unix::fs::PermissionsExt;
        let dir = test_dir("perms");
        let path = dir.join("logs").join("orbien.log");
        let mut writer = RotatingLogWriter::open(&path, 10, 2).unwrap();
        writer.write_all(b"aaaa\nbbbb\n").unwrap();
        writer.write_all(b"cccc\n").unwrap();
        drop(writer);
        for file in [&path, &backup_path(&path, 1)] {
            let mode = std::fs::metadata(file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{}", file.display());
        }
        let dir_mode = std::fs::metadata(path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn wider_existing_file_is_tightened() {
        use std::os::unix::fs::PermissionsExt;
        let dir = test_dir("tighten");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("orbien.log");
        std::fs::write(&path, "old\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let writer = RotatingLogWriter::open(&path, 1024, 5).unwrap();
        drop(writer);
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_failure_drops_and_counts_instead_of_panicking() {
        let dir = test_dir("failure");
        let path = dir.join("orbien.log");
        let mut writer = RotatingLogWriter::open(&path, 10, 2).unwrap();
        writer.write_all(b"aaaa\n").unwrap();
        // Block the rotation target with a non-empty directory so
        // the rename fails on every platform (removing the log
        // directory itself does not work on Windows while the file
        // is open). The write must still report success to the
        // caller, count the failure, and land via the reopen path.
        let blocker = backup_path(&path, 1);
        std::fs::create_dir_all(&blocker).unwrap();
        std::fs::write(blocker.join("keep"), "x").unwrap();
        let written = writer.write(b"bbbbbbbbbb\n").unwrap();
        assert_eq!(written, 11);
        assert_eq!(writer.dropped(), 1);
        drop(writer);
        assert_eq!(read(&path), "aaaa\nbbbbbbbbbb\n");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
