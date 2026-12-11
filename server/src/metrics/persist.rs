//! Persist cumulative traffic counters across restarts.
//!
//! The `*_total` counters used to live only in memory, so every
//! restart zeroed them and broke the monotonicity Prometheus-style
//! scrapers (and the dashboard totals) rely on. When the server was
//! started with `-c <config>`, the counters are now saved next to
//! that file as `<config-stem>.traffic-counters.json` — the same
//! convention as the generated TLS certificate — every 60 s (only
//! when changed) and once more on shutdown, and reloaded at startup.
//! Without a config file (tests, defaults) nothing is read or
//! written, so `Service::new` stays side-effect free there.
//!
//! Only cumulative counters persist: server totals, per-tunnel
//! totals, and limit-rejection counts. Day/hour buckets, live
//! connections and client tables are runtime state and still reset.
//! A missing or corrupt file is a warning, never a startup failure:
//! counters are observability, not correctness.

use super::mem::MemMetrics;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const COUNTERS_SUFFIX: &str = ".traffic-counters.json";
const FORMAT_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PersistedCounters {
    pub version: u32,
    pub total_in: u64,
    pub total_out: u64,
    pub total_connections: u64,
    #[serde(default)]
    pub tunnels: BTreeMap<String, PersistedTunnel>,
    #[serde(default)]
    pub limit_rejections: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PersistedTunnel {
    pub tunnel_type: String,
    pub total_in: u64,
    pub total_out: u64,
    pub total_connections: u64,
}

/// Counters file path for a server started with `-c <config_file>`,
/// or `None` when no config file is known.
pub fn counters_path(config_file: Option<&str>) -> Option<PathBuf> {
    let config_file = config_file?;
    let config_path = Path::new(config_file)
        .canonicalize()
        .unwrap_or_else(|_| PathBuf::from(config_file));
    let stem = config_path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "orbien-server".to_string());
    let dir = config_path
        .parent()
        .map(|d| d.to_path_buf())
        .unwrap_or_default();
    Some(dir.join(format!("{stem}{COUNTERS_SUFFIX}")))
}

/// Load persisted counters into `metrics`. Missing file: fresh start
/// (info). Corrupt/foreign file: warn and start from zero — the next
/// save overwrites it.
pub fn load_into(metrics: &MemMetrics, path: &Path) {
    let raw = match std::fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            tracing::info!(
                path = %path.display(),
                "traffic counters: no persisted file yet; starting from zero"
            );
            return;
        }
        Err(e) => {
            tracing::warn!(path = %path.display(), error = %e,
                "traffic counters: cannot read persisted file; starting from zero");
            return;
        }
    };
    match serde_json::from_str::<PersistedCounters>(&raw) {
        Ok(counters) if counters.version == FORMAT_VERSION => {
            tracing::info!(
                path = %path.display(),
                total_in = counters.total_in,
                total_out = counters.total_out,
                tunnels = counters.tunnels.len(),
                "traffic counters: restored persisted totals"
            );
            metrics.import_counters(&counters);
        }
        Ok(counters) => {
            tracing::warn!(path = %path.display(), version = counters.version,
                "traffic counters: unknown format version; starting from zero");
        }
        Err(e) => {
            tracing::warn!(path = %path.display(), error = %e,
                "traffic counters: persisted file does not parse; starting from zero");
        }
    }
}

/// Atomically save `counters` (temp file + rename, 0600 on Unix) so
/// a crash mid-write never leaves a torn file behind.
pub fn save(counters: &PersistedCounters, path: &Path) -> std::io::Result<()> {
    let raw = serde_json::to_string(counters).expect("counters serialize");
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, raw)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metrics::traits::ServerMetrics;

    #[test]
    fn counters_survive_export_save_load_import() {
        let dir = std::env::temp_dir().join(format!("orbien-counters-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("srv.traffic-counters.json");

        let m = MemMetrics::new();
        m.new_tunnel("db", "tcp", "alice", "s1");
        m.open_connection("db", "tcp");
        m.add_traffic_in("db", "tcp", 1000);
        m.add_traffic_out("db", "tcp", 2000);
        m.inc_limit_reject("auth_failed");
        save(&m.export_counters(), &path).unwrap();

        let restored = MemMetrics::new();
        load_into(&restored, &path);
        let snap = restored.server_snapshot();
        assert_eq!(snap.total_traffic_in, 1000);
        assert_eq!(snap.total_traffic_out, 2000);
        assert_eq!(snap.connections_total, 1);
        assert_eq!(snap.limit_rejections.get("auth_failed"), Some(&1));
        let tunnel = restored.tunnel_snapshot("db").expect("tunnel restored");
        assert_eq!(tunnel.total_traffic_in, 1000);
        assert_eq!(tunnel.total_traffic_out, 2000);
        assert_eq!(tunnel.connections_total, 1);
        assert_eq!(tunnel.active_connections, 0, "live state does not persist");

        // Re-registration keeps the restored totals and keeps counting.
        restored.new_tunnel("db", "tcp", "alice", "s2");
        restored.add_traffic_in("db", "tcp", 500);
        assert_eq!(
            restored.tunnel_snapshot("db").unwrap().total_traffic_in,
            1500
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn corrupt_file_starts_from_zero() {
        let dir = std::env::temp_dir().join(format!("orbien-counters-bad-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("srv.traffic-counters.json");
        std::fs::write(&path, "{not json").unwrap();
        let m = MemMetrics::new();
        load_into(&m, &path);
        assert_eq!(m.server_snapshot().total_traffic_in, 0);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn no_config_file_no_path() {
        assert!(counters_path(None).is_none());
        let p = counters_path(Some("/etc/orbien/orbien-server.toml")).unwrap();
        assert!(p.ends_with("orbien-server.traffic-counters.json"), "{p:?}");
    }
}
