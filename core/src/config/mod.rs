mod check;
mod client;
mod env;
mod server;

pub use check::{
    config_file_permission_warning, print_config_warnings, sanitize_config_load_error,
};

pub use client::{
    allow_list_allows, AllowTarget, ClientConfig, ClientTlsConfig, HealthCheckConfig, P2pConfig,
    P2pFecConfig, P2pObfsConfig, P2pVisitorConfig, PluginConfig, PluginRequestHeaders, TransportConfig,
    TunnelConfig, TunnelP2pConfig, TunnelTransportConfig, DEFAULT_STUN_SERVERS,
};
pub use env::{contains_env_placeholders, expand_env_placeholders};
pub use server::{
    host_is_private, ip_is_private, oidc_url_guard, parse_host_port, parse_http_url,
    parse_session_ttl, valid_email_domain, ApiKeyConfig, ApiKeyScope, AuthMethod,
    DashboardAuthConfig, DashboardConfig, DashboardRole, DashboardTlsConfig, HttpUrlParts,
    LimitsConfig,
    OidcAllowedSubject, OidcConfig, QuicOptions, ServerConfig, ServerTlsConfig,
    ServerTransportConfig, TokenPolicy, OIDC_CALLBACK_PATH,
};

use anyhow::Context;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

pub const CLIENT_DEFAULT_CONFIG: &str = "orbien.toml";
pub const CLIENT_CONFIG_CANDIDATES: &[&str] = &["orbien.toml", "conf/orbien.toml"];

pub fn resolve_client_config_path(explicit: Option<&str>) -> anyhow::Result<PathBuf> {
    if let Some(raw) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        let path = PathBuf::from(raw);
        if path.is_file() {
            return Ok(path);
        }
        anyhow::bail!(
            "config file not found: '{raw}'\n\
             \n\
             Specify a valid TOML with -c/--config.\n\
             Example:\n\
               orbien -c conf/orbien.toml"
        );
    }

    for cand in CLIENT_CONFIG_CANDIDATES {
        let path = PathBuf::from(cand);
        if path.is_file() {
            return Ok(path);
        }
    }

    let tried = CLIENT_CONFIG_CANDIDATES.join(", ");
    anyhow::bail!(
        "no config file found (tried: {tried})\n\
         \n\
         A config file is required.\n\
         Specify one with -c/--config.\n\
         Example:\n\
           orbien -c conf/orbien.toml"
    )
}

pub(crate) fn read_toml_file(path: &Path) -> anyhow::Result<String> {
    fs::read_to_string(path).with_context(|| {
        format!(
            "failed to read config file '{}'; specify a valid path with -c/--config",
            path.display()
        )
    })
}

pub(crate) fn resolve_maybe_relative(base: &Path, p: &str) -> String {
    let p = p.trim();
    if p.is_empty() {
        return String::new();
    }
    let path = Path::new(p);
    if path.is_absolute() {
        p.to_string()
    } else {
        base.join(path)
            .canonicalize()
            .unwrap_or_else(|_| base.join(path))
            .to_string_lossy()
            .into_owned()
    }
}

/// Opt-in log file sink (#70): `[log]` in both the client and the
/// server config. Borrowed from the upstream orbien-org/orbien log
/// file feature, adapted to this fork: size-based rotation instead
/// of upstream's daily rotation (no `chrono`/`tracing-appender`
/// dependency), and stdout always keeps its copy — the file is a
/// second sink, so journald/`docker logs` behavior never changes.
/// The level stays controlled by `RUST_LOG` for both sinks;
/// upstream's `level` field is deliberately not adopted.
///
/// Absent (the default) or an empty `file` means no file is created
/// and logging is stdout-only, exactly as before. Changes need a
/// restart: the server reload report classifies `log` as
/// requiresRestart and the client `--watch` only hot-reloads
/// tunnels. The desktop app ignores this section (it has its own
/// log panel) but preserves it when saving.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct LogConfig {
    /// Log file path. `None`/empty = disabled. A relative path
    /// resolves against the config file's directory, like the TLS
    /// file fields. The file is appended to, created owner-only
    /// (0600 on Unix), and rotated by size: `file` → `file.1` →
    /// `file.2` … Don't point this at a symlink — rotation renames
    /// the path itself, replacing the link with a regular file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,

    /// Rotate once the active file would grow past this many MiB.
    /// Default 10, range 1..=1024. A single log event larger than
    /// the cap is still written whole into a fresh file.
    #[serde(
        default = "default_log_max_size_mb",
        rename = "maxSizeMb",
        alias = "max_size_mb"
    )]
    pub max_size_mb: u64,

    /// Total log files kept, including the active one: `5` keeps
    /// `file` plus `file.1`..=`file.4`. Default 5, range 1..=100;
    /// `1` keeps no backups (rotation truncates). Total disk use is
    /// bounded by roughly `maxSizeMb × maxFiles`.
    #[serde(
        default = "default_log_max_files",
        rename = "maxFiles",
        alias = "max_files"
    )]
    pub max_files: usize,
}

fn default_log_max_size_mb() -> u64 {
    10
}

fn default_log_max_files() -> usize {
    5
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            file: None,
            max_size_mb: default_log_max_size_mb(),
            max_files: default_log_max_files(),
        }
    }
}

impl LogConfig {
    pub fn enabled(&self) -> bool {
        self.file.as_deref().is_some_and(|f| !f.trim().is_empty())
    }

    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    pub fn max_bytes(&self) -> u64 {
        self.max_size_mb * 1024 * 1024
    }

    /// Ranges are checked even when the sink is disabled, like the
    /// dashboard TLS pair (#66): an out-of-range value is a typo
    /// that must fail fast, not lie dormant until `file` is set.
    pub fn validate(&self) -> anyhow::Result<()> {
        if !(1..=1024).contains(&self.max_size_mb) {
            anyhow::bail!("log.maxSizeMb must be 1..=1024 (got {})", self.max_size_mb);
        }
        if !(1..=100).contains(&self.max_files) {
            anyhow::bail!("log.maxFiles must be 1..=100 (got {})", self.max_files);
        }
        Ok(())
    }

    /// Resolve a relative `file` against the config directory.
    /// Unlike [`resolve_maybe_relative`] this never canonicalizes:
    /// the file usually does not exist yet, and canonicalizing an
    /// existing symlink would silently retarget rotation at the
    /// link target instead of the configured path.
    pub(crate) fn resolve_relative(&mut self, base: &Path) {
        if let Some(file) = &self.file {
            let trimmed = file.trim();
            if !trimmed.is_empty() && !Path::new(trimmed).is_absolute() {
                self.file = Some(base.join(trimmed).to_string_lossy().into_owned());
            }
        }
    }
}

#[cfg(test)]
mod log_config_tests {
    use super::LogConfig;

    #[test]
    fn defaults_are_disabled() {
        let cfg = LogConfig::default();
        assert!(!cfg.enabled());
        assert!(cfg.is_default());
        assert_eq!(cfg.max_size_mb, 10);
        assert_eq!(cfg.max_files, 5);
        cfg.validate().unwrap();
        // An empty table and an empty file both mean off.
        let parsed: LogConfig = toml::from_str("").unwrap();
        assert_eq!(parsed, cfg);
        let parsed: LogConfig = toml::from_str("file = ''\n").unwrap();
        assert!(!parsed.enabled());
    }

    #[test]
    fn parses_camel_and_snake_aliases() {
        let parsed: LogConfig =
            toml::from_str("file = 'orbien.log'\nmaxSizeMb = 2\nmaxFiles = 3\n").unwrap();
        assert!(parsed.enabled());
        assert_eq!(parsed.max_bytes(), 2 * 1024 * 1024);
        assert_eq!(parsed.max_files, 3);
        parsed.validate().unwrap();
        let parsed: LogConfig =
            toml::from_str("file = 'orbien.log'\nmax_size_mb = 2\nmax_files = 3\n").unwrap();
        assert_eq!(parsed.max_size_mb, 2);
        assert_eq!(parsed.max_files, 3);
    }

    #[test]
    fn relative_file_resolves_against_config_dir() {
        // Portable paths: a Unix-style "/etc/..." is not absolute on
        // Windows, so build the expectations from PathBuf joins.
        let base = std::env::temp_dir().join("orbien-cfg");
        let mut cfg: LogConfig = toml::from_str("file = 'logs/orbien.log'\n").unwrap();
        cfg.resolve_relative(&base);
        assert_eq!(
            cfg.file.as_deref(),
            Some(base.join("logs/orbien.log").to_string_lossy().as_ref())
        );
        // Absolute and disabled values pass through untouched.
        let absolute = std::env::temp_dir().join("orbien-abs.log");
        let mut cfg = LogConfig {
            file: Some(absolute.to_string_lossy().into_owned()),
            ..Default::default()
        };
        cfg.resolve_relative(&base);
        assert_eq!(
            cfg.file.as_deref(),
            Some(absolute.to_string_lossy().as_ref())
        );
        let mut cfg = LogConfig::default();
        cfg.resolve_relative(&base);
        assert_eq!(cfg.file, None);
    }

    #[test]
    fn rejects_unknown_keys_and_out_of_range() {
        // Upstream's `level`/`maxDays` are not adopted; a config
        // copied from upstream must fail loudly, not be half-read.
        assert!(toml::from_str::<LogConfig>("level = 'debug'\n").is_err());
        assert!(toml::from_str::<LogConfig>("maxDays = 7\n").is_err());
        for text in [
            "maxSizeMb = 0\n",
            "maxSizeMb = 1025\n",
            "maxFiles = 0\n",
            "maxFiles = 101\n",
            // Out of range is rejected even with no file set.
            "file = ''\nmaxFiles = 0\n",
        ] {
            let parsed: LogConfig = toml::from_str(text).unwrap();
            assert!(parsed.validate().is_err(), "{text}");
        }
    }
}
