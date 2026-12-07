//! Atomic owner-only file writes for files that hold secrets (#16):
//! the desktop config (login token, tunnel passwords), the dashboard
//! passkey store, the TOFU pin store, and the client session files.
//!
//! One shared implementation so the permission rules cannot drift
//! between callers again: previously the passkey store created its temp
//! file 0600, the TOFU store chmodded only after the rename (leaving a
//! window where the temp file was world-readable), and the desktop
//! config was a bare `fs::write` with default permissions.

use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// Write `bytes` to `path` atomically: a temp file in the same
/// directory, then rename over `path`.
///
/// On Unix the temp file is created with mode 0600 and tightened to
/// 0600 even if a stale temp file with wider permissions already
/// exists, so the secret is never readable by other users, not even
/// briefly; a newly created parent directory gets mode 0700 (existing
/// directories are left alone). The rename replaces any existing file,
/// so a previously wider-permissioned `path` ends up 0600 too.
///
/// On Windows there is no mode to set: callers keep these files under
/// the per-user profile (`%APPDATA%` for the desktop config), whose
/// inherited ACL is effectively owner-only (#16 decision 3).
pub fn write_private_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        create_dir_all_private(parent)?;
    }
    let tmp = tmp_path(path);
    let result = write_tmp(&tmp, bytes).and_then(|_| std::fs::rename(&tmp, path));
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// Create `dir` and any missing ancestors; directories actually created
/// get mode 0700 on Unix. Existing directories keep their permissions.
pub fn create_dir_all_private(dir: &Path) -> io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)
}

fn tmp_path(path: &Path) -> PathBuf {
    let mut name = path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_default();
    name.push(".tmp");
    path.with_file_name(name)
}

fn write_tmp(tmp: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(tmp)?;
    // `mode` only applies at creation; a stale temp file left by an
    // older version (or another user) may be wider. Tighten the open
    // file before any secret bytes land in it.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    f.write_all(bytes)?;
    f.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("orbien-private-file-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn writes_and_overwrites_atomically() {
        let dir = test_dir("roundtrip");
        let path = dir.join("nested").join("secret.toml");
        write_private_atomic(&path, b"one").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"one");
        write_private_atomic(&path, b"two-two").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"two-two");
        // No temp file left behind.
        assert!(!tmp_path(&path).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn file_is_0600_and_new_dir_is_0700() {
        use std::os::unix::fs::PermissionsExt;
        let dir = test_dir("perms");
        let path = dir.join("cfg").join("secret.toml");
        write_private_atomic(&path, b"s").unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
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
    fn wider_existing_file_and_stale_tmp_are_tightened() {
        use std::os::unix::fs::PermissionsExt;
        let dir = test_dir("tighten");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("secret.toml");
        std::fs::write(&path, b"old").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        // A stale temp file with wide permissions (the old TOFU window).
        std::fs::write(tmp_path(&path), b"stale").unwrap();
        std::fs::set_permissions(tmp_path(&path), std::fs::Permissions::from_mode(0o666)).unwrap();

        write_private_atomic(&path, b"new").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
