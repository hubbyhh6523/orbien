// Slint UI bridge: these builder functions intentionally take many config
// fields and build config structs via Default + field assignment.
#![allow(clippy::too_many_arguments, clippy::field_reassign_with_default)]

use anyhow::{anyhow, Context, Result};
use orbien_client::ClientConfig;
use orbien_core::config::{
    parse_host_port, AllowTarget, ClientTlsConfig, PluginConfig, TransportConfig, TunnelConfig,
    TunnelTransportConfig,
};
use std::path::{Path, PathBuf};

/// Default config location (#16): the platform config directory —
/// `%APPDATA%\orbien` on Windows, `~/Library/Application Support/
/// com.orbien.desktop` on macOS, `$XDG_CONFIG_HOME/orbien` (or
/// `~/.config/orbien`) on Linux. Never the working directory: the old
/// HOME-based path fell back to the launch directory when `HOME` was
/// unset (the usual case on Windows), scattering the config — token
/// and passwords included — wherever the app happened to start.
/// If no config directory can be determined this errors instead of
/// guessing; the user can still type an explicit path in the UI.
///
/// A config left at a pre-#16 location is migrated here on first use
/// (see `migrate_legacy_config`).
pub fn default_config_path() -> Result<PathBuf> {
    let base = dirs::config_dir().ok_or_else(|| {
        anyhow!(
            "cannot determine the platform config directory \
             (HOME/APPDATA unset); set a config file path explicitly"
        )
    })?;
    let path = config_dir_in(&base).join("orbien.toml");
    Ok(migrate_legacy_config(&path, &legacy_candidates()))
}

fn config_dir_in(base: &Path) -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        base.join("com.orbien.desktop")
    }
    #[cfg(not(target_os = "macos"))]
    {
        base.join("orbien")
    }
}

/// Locations the pre-#16 default path could have produced.
fn legacy_candidates() -> Vec<PathBuf> {
    legacy_candidates_in(
        std::env::var_os("HOME").map(PathBuf::from).as_deref(),
        std::env::current_dir().ok().as_deref(),
    )
}

fn legacy_candidates_in(home: Option<&Path>, cwd: Option<&Path>) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(home) = home {
        #[cfg(target_os = "macos")]
        out.push(home.join("Library/Application Support/com.orbien.desktop/orbien.toml"));
        #[cfg(not(target_os = "macos"))]
        out.push(home.join(".config/orbien/orbien.toml"));
    }
    if let Some(cwd) = cwd {
        out.push(cwd.join(".config/orbien/orbien.toml"));
    }
    out
}

/// If `new_path` does not exist yet but a legacy config does, move it
/// (with its session sidecar files) to the new location and return
/// `new_path`. If the move fails, return the legacy path so the config
/// still loads and saves where it was — never silently lose it (#16).
fn migrate_legacy_config(new_path: &Path, candidates: &[PathBuf]) -> PathBuf {
    if new_path.is_file() {
        return new_path.to_path_buf();
    }
    for old in candidates {
        if old == new_path || !old.is_file() {
            continue;
        }
        match move_config(old, new_path) {
            Ok(()) => {
                tracing::info!(
                    from = %old.display(),
                    to = %new_path.display(),
                    "migrated desktop config to the platform config directory"
                );
                return new_path.to_path_buf();
            }
            Err(e) => {
                tracing::warn!(
                    from = %old.display(),
                    to = %new_path.display(),
                    "desktop config migration failed, keeping the old location: {e}"
                );
                return old.clone();
            }
        }
    }
    new_path.to_path_buf()
}

fn move_config(old: &Path, new: &Path) -> Result<()> {
    move_file(old, new)?;
    // Session sidecars live beside the config (`<config>.session_id`,
    // `<config>.resume_secret`); move them too so the session survives
    // the relocation. Best-effort: a missing sidecar just means a
    // fresh session id on next connect.
    for suffix in [".session_id", ".resume_secret"] {
        let old_side = sidecar_path(old, suffix);
        if old_side.is_file() {
            let _ = move_file(&old_side, &sidecar_path(new, suffix));
        }
    }
    Ok(())
}

fn sidecar_path(config: &Path, suffix: &str) -> PathBuf {
    let mut name = config
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_default();
    name.push(suffix);
    config.with_file_name(name)
}

fn move_file(old: &Path, new: &Path) -> Result<()> {
    if let Some(parent) = new.parent().filter(|p| !p.as_os_str().is_empty()) {
        orbien_core::private_file::create_dir_all_private(parent)
            .with_context(|| format!("create dir {}", parent.display()))?;
    }
    if std::fs::rename(old, new).is_ok() {
        return Ok(());
    }
    // Cross-device (or Windows target-exists) fallback: copy through
    // the owner-only writer, then remove the original.
    let bytes = std::fs::read(old).with_context(|| format!("read {}", old.display()))?;
    orbien_core::private_file::write_private_atomic(new, &bytes)
        .with_context(|| format!("write {}", new.display()))?;
    std::fs::remove_file(old).with_context(|| format!("remove {}", old.display()))?;
    Ok(())
}

pub fn resolve_path(config_path: &str) -> Result<PathBuf> {
    let trimmed = config_path.trim();
    if trimmed.is_empty() {
        default_config_path()
    } else {
        Ok(PathBuf::from(trimmed))
    }
}

/// Default TOFU pin store location for a brand-new config (#16): next
/// to the config file, i.e. in the app config directory. Fresh desktop
/// configs are pre-filled with this so the client connects out of the
/// box and pins the server certificate on first connect — with
/// verify-by-default (#12) and neither a CA nor a pin store, the
/// connection is refused outright.
pub fn default_tofu_store_path(config_path: &Path) -> PathBuf {
    config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.join("tofu-store.txt"))
        .unwrap_or_else(|| PathBuf::from("tofu-store.txt"))
}

/// Delete the TOFU pin store so the next connect re-pins (#16 reset
/// button). A relative store path resolves against the config file's
/// directory, matching core's `resolve_paths`. Returns whether a file
/// was actually removed; an empty store path is a no-op.
pub fn reset_pin_store(config_path: &str, tofu_store: &str) -> Result<bool> {
    let store = tofu_store.trim();
    if store.is_empty() {
        return Ok(false);
    }
    let cfg_path = resolve_path(config_path)?;
    let store_path = {
        let p = Path::new(store);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            cfg_path
                .parent()
                .filter(|d| !d.as_os_str().is_empty())
                .map(|d| d.join(p))
                .unwrap_or_else(|| p.to_path_buf())
        }
    };
    match std::fs::remove_file(&store_path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).with_context(|| format!("remove {}", store_path.display())),
    }
}

pub fn path_display(path: &Path) -> String {
    path.display().to_string()
}

pub fn split_server_endpoint(server: &str) -> (String, String) {
    match parse_host_port(server, 9527) {
        Ok((host, port)) => (host, port.to_string()),
        Err(_) => {
            let t = server.trim();
            if t.is_empty() {
                ("127.0.0.1".into(), "9527".into())
            } else {
                (t.to_string(), "9527".into())
            }
        }
    }
}

pub fn load_config(config_path: &str) -> Result<(ClientConfig, PathBuf)> {
    let path = resolve_path(config_path)?;
    let cfg =
        ClientConfig::load_for_edit(&path).with_context(|| format!("load {}", path.display()))?;
    Ok((cfg, path))
}

/// Parse + validate the allow-list form field (#10): comma/newline
/// separated `IP-or-CIDR[:port[-port]]` entries, checked with the
/// same parser the config loader uses. An invalid entry is an error
/// naming the entry — never silently dropped, which would leave the
/// operator believing a restriction is in place that is not.
fn parse_allow_list(raw: &str) -> Result<Vec<String>> {
    let entries = split_csv(raw);
    for entry in &entries {
        AllowTarget::parse(entry)
            .map_err(|e| anyhow!("invalid serverTunnelAllowList entry {entry:?}: {e}"))?;
    }
    Ok(entries)
}

pub fn load_merge_tunnels(
    config_path: &str,
    server_addr: &str,
    server_port: &str,
    token: &str,
    user: &str,
    protocol_index: i32,
    pool_count: &str,
    tcp_mux: bool,
    tls_enable: bool,
    allow_server_tunnels: bool,
    server_tunnel_allow_list: &str,
    p2p_stun_servers: &str,
    p2p_allow_relay: bool,
    p2p_enable_udp: bool,
    tunnels: Vec<TunnelConfig>,
) -> Result<(ClientConfig, PathBuf)> {
    let path = resolve_path(config_path)?;
    let is_new = !path.is_file();
    let mut cfg = if !is_new {
        ClientConfig::load_for_edit(&path).with_context(|| format!("load {}", path.display()))?
    } else {
        build_base(
            server_addr,
            server_port,
            token,
            user,
            protocol_index,
            pool_count,
            tcp_mux,
            tls_enable,
            Vec::new(),
        )?
    };
    if is_new {
        // Brand-new config: pin on first connect by default (#16).
        cfg.transport.tls.tofu_store_file = path_display(&default_tofu_store_path(&path));
    }
    // The opt-in lives on the Config page; a tunnel save must not
    // silently revert a toggle the user just flipped there (#10).
    cfg.allow_server_tunnels = allow_server_tunnels;
    cfg.server_tunnel_allow_list = parse_allow_list(server_tunnel_allow_list)?;
    // Same for the [p2p] basics on the Config page (#7 slice 4):
    // apply the form values, keep hand-written visitors/timeout.
    apply_p2p_basics(&mut cfg, p2p_stun_servers, p2p_allow_relay, p2p_enable_udp)?;
    let merged = merge_tunnels(&cfg.tunnels, tunnels);
    validate_p2p_markings(&merged)?;
    cfg.tunnels = merged;
    cfg.complete();
    Ok((cfg, path))
}

/// Apply the Config page's [p2p] basics (#7 slice 4) over the loaded
/// config: STUN server list (comma separated; empty disables STUN),
/// allowRelay and enableUdp. Visitors and timeoutSecs have no form
/// fields and are preserved exactly as saved (#16 merge rules).
/// A marked tunnel with a missing/invalid secretKey is a config-load
/// error (#7 slice 3); surface it at desktop save time instead of
/// writing a file the client then refuses to start with. The key
/// itself is never included in the error.
fn validate_p2p_markings(tunnels: &[TunnelConfig]) -> Result<()> {
    for t in tunnels {
        if t.p2p_service() && t.p2p_secret_key().is_none() {
            return Err(anyhow!(
                "tunnel {:?}: P2P service needs a secretKey (base64-encoded 32 random bytes, e.g. `openssl rand -base64 32`)",
                t.name
            ));
        }
    }
    Ok(())
}

fn apply_p2p_basics(
    cfg: &mut ClientConfig,
    stun_servers: &str,
    allow_relay: bool,
    enable_udp: bool,
) -> Result<()> {
    let entries = split_csv(stun_servers);
    for entry in &entries {
        let valid = entry
            .rsplit_once(':')
            .is_some_and(|(host, port)| {
                !host.trim().is_empty()
                    && !host.chars().any(char::is_whitespace)
                    && port.parse::<u16>().is_ok_and(|p| p != 0)
            });
        if !valid {
            return Err(anyhow!(
                "invalid p2p.stunServers entry {entry:?}: expected host:port"
            ));
        }
    }
    cfg.p2p.stun_servers = Some(entries);
    cfg.p2p.allow_relay = allow_relay;
    cfg.p2p.enable_udp = enable_udp;
    Ok(())
}

pub fn load_merge_server_fields(
    config_path: &str,
    server_addr: &str,
    server_port: &str,
    token: &str,
    user: &str,
    protocol_index: i32,
    pool_count: &str,
    tcp_mux: bool,
    tls_enable: bool,
    mux_keepalive: &str,
    heartbeat_interval: &str,
    heartbeat_timeout: &str,
    udp_packet_size: &str,
    tls_server_name: &str,
    tls_ca: &str,
    tls_cert: &str,
    tls_key: &str,
    tls_tofu_store: &str,
    tls_insecure_skip_verify: bool,
    quic_keepalive: &str,
    quic_idle: &str,
    quic_streams: &str,
    allow_server_tunnels: bool,
    server_tunnel_allow_list: &str,
    p2p_stun_servers: &str,
    p2p_allow_relay: bool,
    p2p_enable_udp: bool,
    tunnels: Vec<TunnelConfig>,
) -> Result<(ClientConfig, PathBuf)> {
    let path = resolve_path(config_path)?;
    let is_new = !path.is_file();
    let mut cfg = if !is_new {
        ClientConfig::load_for_edit(&path).with_context(|| format!("load {}", path.display()))?
    } else {
        ClientConfig {
            server: String::new(),
            user: String::new(),
            auth: Default::default(),
            transport: TransportConfig::default(),
            tunnels: Vec::new(),
            udp_packet_size: 1500,
            // 0 = default; `complete()` below fills it in (#14).
            udp_max_sessions: 0,
            // #10: server-pushed tunnels stay opt-in; the form
            // values are applied below.
            allow_server_tunnels: false,
            server_tunnel_allow_list: Vec::new(),
            p2p: Default::default(),
            // #70: no [log] section in a brand-new desktop config;
            // an existing file's section is preserved by load-merge.
            log: Default::default(),
        }
    };

    cfg.server = assemble_server(server_addr, server_port)?;
    cfg.user = user.trim().into();
    cfg.auth.auth_type = "token".into();
    cfg.auth.token = token.to_string();

    let protocols = ["tcp", "websocket", "quic", "kcp"];
    let protocol = protocols
        .get(protocol_index as usize)
        .copied()
        .unwrap_or("tcp")
        .to_string();

    cfg.transport.protocol = protocol;
    cfg.transport.pool_count = pool_count.trim().parse().unwrap_or(1);
    let is_quic = protocol_index == 2;
    cfg.transport.tcp_mux = !is_quic && tcp_mux;
    cfg.transport.mux_keepalive_secs = mux_keepalive.trim().parse().unwrap_or(30);
    cfg.transport.heartbeat_interval = parse_optional_i64(heartbeat_interval, -1);
    cfg.transport.heartbeat_timeout = parse_optional_i64(heartbeat_timeout, -1);
    cfg.udp_packet_size = udp_packet_size.trim().parse().unwrap_or(1500);
    cfg.transport.tls.enable = is_quic || tls_enable;
    cfg.transport.tls.server_name = tls_server_name.trim().into();
    cfg.transport.tls.trusted_ca_file = tls_ca.trim().into();
    cfg.transport.tls.cert_file = tls_cert.trim().into();
    cfg.transport.tls.key_file = tls_key.trim().into();
    cfg.transport.tls.tofu_store_file = tls_tofu_store.trim().into();
    if is_new && cfg.transport.tls.tofu_store_file.is_empty() {
        // Brand-new config with the pin field left empty: pre-fill the
        // default store beside the config so the first connect pins
        // instead of being refused (#12 verify-by-default, #16). An
        // existing config's empty value stays empty — the UI warning
        // banner covers it; we don't silently rewrite user configs.
        cfg.transport.tls.tofu_store_file = path_display(&default_tofu_store_path(&path));
    }
    cfg.transport.tls.insecure_skip_verify = tls_insecure_skip_verify;
    cfg.transport.quic.keepalive_period = quic_keepalive.trim().parse().unwrap_or(10);
    cfg.transport.quic.max_idle_timeout = quic_idle.trim().parse().unwrap_or(30);
    cfg.transport.quic.max_incoming_streams = quic_streams.trim().parse().unwrap_or(100_000);
    cfg.allow_server_tunnels = allow_server_tunnels;
    cfg.server_tunnel_allow_list = parse_allow_list(server_tunnel_allow_list)?;
    apply_p2p_basics(&mut cfg, p2p_stun_servers, p2p_allow_relay, p2p_enable_udp)?;
    let merged = merge_tunnels(&cfg.tunnels, tunnels);
    validate_p2p_markings(&merged)?;
    cfg.tunnels = merged;
    cfg.complete();

    if cfg.transport.heartbeat_timeout > 0
        && cfg.transport.heartbeat_interval > 0
        && cfg.transport.heartbeat_timeout < cfg.transport.heartbeat_interval
    {
        return Err(anyhow!(
            "heartbeatTimeout ({}) must be >= heartbeatInterval ({})",
            cfg.transport.heartbeat_timeout,
            cfg.transport.heartbeat_interval
        ));
    }

    Ok((cfg, path))
}

/// Whether the desktop form can represent this tunnel. Protocols outside
/// the type table (e.g. `tcpmux`, #6) and unknown plugin types have no
/// form fields, so a form round-trip would rewrite them (#16).
fn desktop_representable(t: &TunnelConfig) -> bool {
    matches!(
        t.protocol.trim().to_ascii_lowercase().as_str(),
        "tcp" | "udp" | "http" | "https"
    ) && t
        .plugin
        .as_ref()
        .is_none_or(|pl| is_socks5_plugin(&pl.plugin_type) || is_tls_term_plugin(&pl.plugin_type))
}

/// Merge form tunnels over the previously saved ones, matched by name
/// (#16): visible form fields win, settings the form does not show are
/// carried over from the old tunnel instead of being reset to defaults.
/// Tunnels the form cannot represent are kept exactly as saved (deleting
/// one in the UI still works: it simply is not in the form list).
/// Renaming a tunnel makes it a new tunnel; the old settings do not
/// follow the new name.
fn merge_tunnels(old: &[TunnelConfig], form: Vec<TunnelConfig>) -> Vec<TunnelConfig> {
    form.into_iter()
        .map(|mut t| {
            let Some(prev) = old.iter().find(|p| p.name == t.name) else {
                return t;
            };
            if !desktop_representable(prev) {
                return prev.clone();
            }
            t.max_connections = prev.max_connections;
            let plugin_type = |t: &TunnelConfig| {
                t.plugin
                    .as_ref()
                    .map(|pl| pl.plugin_type.trim().to_ascii_lowercase())
            };
            // Health checks are rejected on udp/plugin tunnels (#4), so
            // only carry one over when the tunnel kind is unchanged.
            if t.protocol.eq_ignore_ascii_case(&prev.protocol)
                && plugin_type(&t) == plugin_type(prev)
            {
                t.health_check = prev.health_check.clone();
            }
            // #7 slice 4: the P2P service marking + secretKey are
            // form fields now, so the form value wins — including
            // an explicit un-mark. tunnel_from_parts already drops
            // the marking for plugin tunnels (config validation
            // rejects a marked plugin tunnel).
            if let (Some(new_pl), Some(old_pl)) = (&mut t.plugin, &prev.plugin) {
                if new_pl.plugin_type.eq_ignore_ascii_case(&old_pl.plugin_type) {
                    new_pl.request_headers = old_pl.request_headers.clone();
                    new_pl.auth_max_failures = old_pl.auth_max_failures;
                    new_pl.auth_lockout_secs = old_pl.auth_lockout_secs;
                    new_pl.idle_timeout_secs = old_pl.idle_timeout_secs;
                    // #72: no desktop UI for UDP ASSOCIATE yet; a
                    // save must not silently turn the opt-in off.
                    new_pl.udp_associate = old_pl.udp_associate;
                }
            }
            t
        })
        .collect()
}

/// Save the config owner-only (#16): the file holds the login token
/// and tunnel passwords. Atomic temp-file + rename, 0600 on Unix;
/// on Windows the file lives under `%APPDATA%`, whose inherited ACL
/// is effectively owner-only.
pub fn save(path: &Path, cfg: &ClientConfig) -> Result<()> {
    let body = toml::to_string_pretty(cfg).context("serialize client config")?;
    orbien_core::private_file::write_private_atomic(path, body.as_bytes())
        .with_context(|| format!("write {}", path.display()))
}

fn build_base(
    server_addr: &str,
    server_port: &str,
    token: &str,
    user: &str,
    protocol_index: i32,
    pool_count: &str,
    tcp_mux: bool,
    tls_enable: bool,
    tunnels: Vec<TunnelConfig>,
) -> Result<ClientConfig> {
    let server = assemble_server(server_addr, server_port)?;
    let protocols = ["tcp", "websocket", "quic", "kcp"];
    let protocol = protocols
        .get(protocol_index as usize)
        .copied()
        .unwrap_or("tcp")
        .to_string();
    let pool: i32 = pool_count.trim().parse().unwrap_or(1);
    let is_quic = protocol_index == 2;
    let mut transport = TransportConfig::default();
    transport.protocol = protocol;
    transport.pool_count = pool;
    transport.tcp_mux = !is_quic && tcp_mux;
    transport.tls = ClientTlsConfig {
        enable: is_quic || tls_enable,
        ..ClientTlsConfig::default()
    };
    let mut cfg = ClientConfig {
        server,
        user: user.trim().into(),
        auth: Default::default(),
        transport,
        tunnels,
        udp_packet_size: 1500,
        // 0 = default; `complete()` below fills it in (#14).
        udp_max_sessions: 0,
        allow_server_tunnels: false,
        server_tunnel_allow_list: Vec::new(),
        // #7: no P2P section in a brand-new desktop config; an
        // existing file's [p2p] is preserved by load-merge above.
        p2p: Default::default(),
        // #70: same for [log]; the desktop ignores the section.
        log: Default::default(),
    };
    cfg.auth.auth_type = "token".into();
    cfg.auth.token = token.to_string();
    cfg.complete();
    Ok(cfg)
}

fn assemble_server(server_addr: &str, server_port: &str) -> Result<String> {
    let addr = server_addr.trim();
    if addr.is_empty() {
        return Err(anyhow!("server address is required"));
    }
    let port: u16 = server_port
        .trim()
        .parse()
        .map_err(|_| anyhow!("invalid server port: {server_port}"))?;
    Ok(format!("{addr}:{port}"))
}

fn assemble_service(local_ip: &str, local_port: &str) -> Result<String> {
    let ip = local_ip.trim();
    let port_raw = local_port.trim();
    if ip.is_empty() && port_raw.is_empty() {
        return Ok(String::new());
    }
    let host = if ip.is_empty() { "127.0.0.1" } else { ip };
    let port = parse_u16(port_raw, "service port")?;
    Ok(format!("{host}:{port}"))
}

fn parse_optional_i64(raw: &str, default: i64) -> i64 {
    let t = raw.trim();
    if t.is_empty() {
        default
    } else {
        t.parse().unwrap_or(default)
    }
}

fn parse_u16(raw: &str, field: &str) -> Result<u16> {
    let t = raw.trim();
    if t.is_empty() {
        return Ok(0);
    }
    t.parse().map_err(|_| anyhow!("invalid {field}: {raw}"))
}

fn parse_bandwidth_mbps(raw: &str) -> f64 {
    let t = raw.trim();
    if t.is_empty() {
        0.0
    } else {
        t.parse().unwrap_or(0.0)
    }
}

fn bandwidth_display(v: f64) -> String {
    if v == 0.0 {
        String::new()
    } else if v.fract() == 0.0 && v.abs() < (i64::MAX as f64) {
        format!("{}", v as i64)
    } else {
        format!("{v}")
    }
}

fn split_csv(raw: &str) -> Vec<String> {
    raw.split(['\n', ',', ';'])
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn is_tls_term_plugin(plugin_type: &str) -> bool {
    matches!(plugin_type.trim().to_ascii_lowercase().as_str(), "tls-term")
}

fn is_socks5_plugin(plugin_type: &str) -> bool {
    matches!(plugin_type.trim().to_ascii_lowercase().as_str(), "socks5")
}

pub fn tunnel_from_parts(
    name: &str,
    tunnel_type: &str,
    local_ip: &str,
    local_port: &str,
    remote_port: &str,
    domains: &str,
    locations: &str,
    basic_auth_user: &str,
    basic_auth_password: &str,
    host_header_rewrite: &str,
    route_by_http_user: &str,
    bandwidth: &str,
    bandwidth_limit_side: &str,
    proxy_protocol_version: &str,
    plugin_tls_term: bool,
    plugin_local_addr: &str,
    plugin_cert_file: &str,
    plugin_key_file: &str,
    plugin_host_rewrite: &str,
    plugin_username: &str,
    plugin_password: &str,
    plugin_allow_private_targets: bool,
    plugin_allowed_targets: &str,
    p2p_service: bool,
    p2p_secret_key: &str,
) -> Result<TunnelConfig> {
    let ty = tunnel_type.trim().to_ascii_lowercase();
    let plugin = if ty == "socks5" {
        Some(PluginConfig {
            plugin_type: "socks5".into(),
            username: plugin_username.trim().into(),
            password: plugin_password.trim().into(),
            // #17: carried through the desktop round-trip (no visible UI
            // yet) so saving in the desktop does not drop these settings.
            allow_private_targets: plugin_allow_private_targets,
            allowed_targets: split_csv(plugin_allowed_targets),
            ..Default::default()
        })
    } else if ty == "https" && plugin_tls_term {
        Some(PluginConfig {
            plugin_type: "tls-term".into(),
            service: plugin_local_addr.trim().into(),
            cert_file: plugin_cert_file.trim().into(),
            key_file: plugin_key_file.trim().into(),
            host_header_rewrite: plugin_host_rewrite.trim().into(),
            request_headers: Default::default(),
            username: String::new(),
            password: String::new(),
            ..Default::default()
        })
    } else {
        None
    };

    let protocol = if ty == "socks5" {
        "tcp".into()
    } else {
        ty.clone()
    };

    let service = if plugin.is_some() {
        String::new()
    } else {
        assemble_service(local_ip, local_port)?
    };

    let p2p = if p2p_service && plugin.is_none() {
        Some(orbien_core::config::TunnelP2pConfig {
            service: true,
            secret_key: p2p_secret_key.trim().to_string(),
        })
    } else {
        None
    };
    Ok(TunnelConfig {
        name: name.trim().into(),
        protocol,
        service,
        remote_port: parse_u16(remote_port, "remotePort")?,
        domains: split_csv(domains),
        locations: split_csv(locations),
        basic_auth_user: basic_auth_user.trim().into(),
        basic_auth_password: basic_auth_password.trim().into(),
        host_header_rewrite: host_header_rewrite.trim().into(),
        route_by_http_user: route_by_http_user.trim().into(),
        transport: TunnelTransportConfig {
            bandwidth: parse_bandwidth_mbps(bandwidth),
            bandwidth_limit_side: if bandwidth_limit_side.trim() == "server" {
                "server".into()
            } else {
                "client".into()
            },
            proxy_protocol_version: proxy_protocol_version.trim().into(),
        },
        plugin,
        // No form fields for these; merge_tunnels carries the saved
        // values over on save (#16). New tunnels start unlimited and
        // unprobed (`unknown` health, #4).
        max_connections: 0,
        health_check: None,
        // #7 slice 4: service marking + secretKey are form fields
        // (computed above; dropped for plugin tunnels).
        p2p,
    })
}

pub fn tunnel_to_parts(p: &TunnelConfig) -> TunnelParts {
    let socks5 = p
        .plugin
        .as_ref()
        .filter(|pl| is_socks5_plugin(&pl.plugin_type));
    let tls_term = p
        .plugin
        .as_ref()
        .filter(|pl| is_tls_term_plugin(&pl.plugin_type));

    let tunnel_type = if socks5.is_some() {
        "socks5".into()
    } else {
        p.protocol.clone()
    };

    let (local_ip, local_port) = if socks5.is_some() {
        (String::new(), String::new())
    } else if p.service.trim().is_empty() {
        ("127.0.0.1".into(), "0".into())
    } else {
        match parse_host_port(&p.service, 0) {
            Ok((host, port)) => (host, port.to_string()),
            Err(_) => (p.service.clone(), "0".into()),
        }
    };

    TunnelParts {
        name: p.name.clone(),
        tunnel_type,
        local_ip,
        local_port,
        remote_port: p.remote_port.to_string(),
        domains: p.domains.join(","),
        locations: p.locations.join(","),
        basic_auth_user: p.basic_auth_user.clone(),
        basic_auth_password: p.basic_auth_password.clone(),
        host_header_rewrite: p.host_header_rewrite.clone(),
        route_by_http_user: p.route_by_http_user.clone(),
        bandwidth: bandwidth_display(p.transport.bandwidth),
        bandwidth_limit_side: p.transport.bandwidth_limit_side.clone(),
        proxy_protocol_version: p.transport.proxy_protocol_version.clone(),
        plugin_tls_term: tls_term.is_some(),
        plugin_local_addr: tls_term
            .map(|pl| pl.service.clone())
            .unwrap_or_else(|| "127.0.0.1:80".into()),
        plugin_cert_file: tls_term.map(|pl| pl.cert_file.clone()).unwrap_or_default(),
        plugin_key_file: tls_term.map(|pl| pl.key_file.clone()).unwrap_or_default(),
        plugin_host_rewrite: tls_term
            .map(|pl| pl.host_header_rewrite.clone())
            .unwrap_or_default(),
        plugin_username: socks5.map(|pl| pl.username.clone()).unwrap_or_default(),
        plugin_password: socks5.map(|pl| pl.password.clone()).unwrap_or_default(),
        plugin_allow_private_targets: socks5
            .map(|pl| pl.allow_private_targets)
            .unwrap_or_default(),
        plugin_allowed_targets: socks5
            .map(|pl| pl.allowed_targets.join(", "))
            .unwrap_or_default(),
        p2p_service: p.p2p_service(),
        p2p_secret_key: p
            .p2p
            .as_ref()
            .map(|c| c.secret_key.clone())
            .unwrap_or_default(),
    }
}

#[derive(Debug, Clone)]
pub struct TunnelParts {
    pub name: String,
    pub tunnel_type: String,
    pub local_ip: String,
    pub local_port: String,
    pub remote_port: String,
    pub domains: String,
    pub locations: String,
    pub basic_auth_user: String,
    pub basic_auth_password: String,
    pub host_header_rewrite: String,
    pub route_by_http_user: String,
    pub bandwidth: String,
    pub bandwidth_limit_side: String,
    pub proxy_protocol_version: String,
    pub plugin_tls_term: bool,
    pub plugin_local_addr: String,
    pub plugin_cert_file: String,
    pub plugin_key_file: String,
    pub plugin_host_rewrite: String,
    pub plugin_username: String,
    pub plugin_password: String,
    pub plugin_allow_private_targets: bool,
    pub plugin_allowed_targets: String,
    pub p2p_service: bool,
    pub p2p_secret_key: String,
}

pub fn protocol_index(protocol: &str) -> i32 {
    match protocol.trim().to_ascii_lowercase().as_str() {
        "websocket" | "ws" => 1,
        "quic" => 2,
        "kcp" => 3,
        _ => 0,
    }
}

pub fn optional_i64_display(v: i64) -> String {
    if v < 0 {
        String::new()
    } else {
        v.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use orbien_core::config::{HealthCheckConfig, PluginRequestHeaders};
    use std::collections::HashMap;

    /// Simulate one desktop save of an untouched tunnel: saved config ->
    /// form parts -> form tunnel -> merge over the saved config.
    fn save_round_trip(old: &[TunnelConfig]) -> Vec<TunnelConfig> {
        let form = old
            .iter()
            .map(|t| {
                let p = tunnel_to_parts(t);
                tunnel_from_parts(
                    &p.name,
                    &p.tunnel_type,
                    &p.local_ip,
                    &p.local_port,
                    &p.remote_port,
                    &p.domains,
                    &p.locations,
                    &p.basic_auth_user,
                    &p.basic_auth_password,
                    &p.host_header_rewrite,
                    &p.route_by_http_user,
                    &p.bandwidth,
                    &p.bandwidth_limit_side,
                    &p.proxy_protocol_version,
                    p.plugin_tls_term,
                    &p.plugin_local_addr,
                    &p.plugin_cert_file,
                    &p.plugin_key_file,
                    &p.plugin_host_rewrite,
                    &p.plugin_username,
                    &p.plugin_password,
                    p.plugin_allow_private_targets,
                    &p.plugin_allowed_targets,
                    p.p2p_service,
                    &p.p2p_secret_key,
                )
                .unwrap()
            })
            .collect();
        merge_tunnels(old, form)
    }

    #[test]
    fn save_preserves_max_connections_and_health_check() {
        let old = vec![TunnelConfig {
            name: "web".into(),
            protocol: "tcp".into(),
            service: "127.0.0.1:8080".into(),
            remote_port: 9000,
            max_connections: 42,
            health_check: Some(HealthCheckConfig {
                interval_secs: 15,
                ..HealthCheckConfig::default()
            }),
            ..Default::default()
        }];
        let merged = save_round_trip(&old);
        assert_eq!(merged[0].max_connections, 42);
        assert_eq!(merged[0].health_check, old[0].health_check);
    }

    #[test]
    fn save_preserves_p2p_service_marking() {
        let old = vec![TunnelConfig {
            name: "web".into(),
            protocol: "tcp".into(),
            service: "127.0.0.1:8080".into(),
            remote_port: 9000,
            p2p: Some(orbien_core::config::TunnelP2pConfig {
                service: true,
                secret_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
            }),
            ..Default::default()
        }];
        let merged = save_round_trip(&old);
        assert!(merged[0].p2p_service(), "marking survives a desktop save");
        assert_eq!(
            merged[0].p2p_secret_key(),
            Some([0u8; 32]),
            "secretKey survives a desktop save"
        );
    }

    #[test]
    fn save_preserves_socks5_lockout_settings() {
        let old = vec![TunnelConfig {
            name: "proxy".into(),
            protocol: "tcp".into(),
            remote_port: 1080,
            plugin: Some(PluginConfig {
                plugin_type: "socks5".into(),
                username: "u".into(),
                password: "p".into(),
                auth_max_failures: 9,
                auth_lockout_secs: 123,
                idle_timeout_secs: 45,
                udp_associate: true,
                ..Default::default()
            }),
            ..Default::default()
        }];
        let merged = save_round_trip(&old);
        let pl = merged[0].plugin.as_ref().unwrap();
        assert_eq!(pl.auth_max_failures, 9);
        assert_eq!(pl.auth_lockout_secs, 123);
        assert_eq!(pl.idle_timeout_secs, 45);
        assert!(pl.udp_associate, "udpAssociate survives a desktop save (#72)");
    }

    #[test]
    fn save_preserves_tls_term_request_headers() {
        let old = vec![TunnelConfig {
            name: "site".into(),
            protocol: "https".into(),
            domains: vec!["example.com".into()],
            plugin: Some(PluginConfig {
                plugin_type: "tls-term".into(),
                service: "127.0.0.1:80".into(),
                request_headers: PluginRequestHeaders {
                    set: HashMap::from([("X-Real-IP".to_string(), "$remote_addr".to_string())]),
                },
                ..Default::default()
            }),
            ..Default::default()
        }];
        let merged = save_round_trip(&old);
        let pl = merged[0].plugin.as_ref().unwrap();
        assert_eq!(
            pl.request_headers,
            old[0].plugin.as_ref().unwrap().request_headers
        );
    }

    #[test]
    fn save_preserves_tcpmux_tunnel_as_is() {
        let old = vec![TunnelConfig {
            name: "svc-a".into(),
            protocol: "tcpmux".into(),
            service: "127.0.0.1:8080".into(),
            remote_port: 7000,
            max_connections: 7,
            ..Default::default()
        }];
        // The editor has no tcpmux type, so an edited row comes back as
        // tcp; the saved definition must win over that rewrite.
        let form = vec![tunnel_from_parts(
            "svc-a",
            "tcp",
            "127.0.0.1",
            "9999",
            "7001",
            "",
            "",
            "",
            "",
            "",
            "",
            "",
            "client",
            "",
            false,
            "",
            "",
            "",
            "",
            "",
            "",
            false,
            "", false, "")
        .unwrap()];
        let merged = merge_tunnels(&old, form);
        assert_eq!(merged[0], old[0]);
    }

    #[test]
    fn new_socks5_tunnel_gets_lockout_defaults() {
        let form = vec![tunnel_from_parts(
            "proxy", "socks5", "", "", "1080", "", "", "", "", "", "", "", "client", "", false, "",
            "", "", "", "u", "p", false, "", false, "")
        .unwrap()];
        let merged = merge_tunnels(&[], form);
        let pl = merged[0].plugin.as_ref().unwrap();
        assert_eq!(pl.auth_max_failures, 5);
        assert_eq!(pl.auth_lockout_secs, 600);
        assert_eq!(pl.idle_timeout_secs, 300);
    }

    #[test]
    fn form_edits_win_and_deleted_tunnels_stay_deleted() {
        let old = vec![
            TunnelConfig {
                name: "web".into(),
                protocol: "tcp".into(),
                service: "127.0.0.1:8080".into(),
                remote_port: 9000,
                max_connections: 42,
                ..Default::default()
            },
            TunnelConfig {
                name: "gone".into(),
                protocol: "tcp".into(),
                service: "127.0.0.1:8081".into(),
                remote_port: 9001,
                ..Default::default()
            },
        ];
        // User changed web's ports and deleted "gone" in the UI.
        let form = vec![tunnel_from_parts(
            "web",
            "tcp",
            "127.0.0.1",
            "3000",
            "9002",
            "",
            "",
            "",
            "",
            "",
            "",
            "",
            "client",
            "",
            false,
            "",
            "",
            "",
            "",
            "",
            "",
            false,
            "", false, "")
        .unwrap()];
        let merged = merge_tunnels(&old, form);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].service, "127.0.0.1:3000");
        assert_eq!(merged[0].remote_port, 9002);
        assert_eq!(merged[0].max_connections, 42);
    }

    #[test]
    fn renamed_tunnel_is_treated_as_new() {
        let old = vec![TunnelConfig {
            name: "web".into(),
            protocol: "tcp".into(),
            service: "127.0.0.1:8080".into(),
            remote_port: 9000,
            max_connections: 42,
            ..Default::default()
        }];
        let form = vec![tunnel_from_parts(
            "web2",
            "tcp",
            "127.0.0.1",
            "8080",
            "9000",
            "",
            "",
            "",
            "",
            "",
            "",
            "",
            "client",
            "",
            false,
            "",
            "",
            "",
            "",
            "",
            "",
            false,
            "", false, "")
        .unwrap()];
        let merged = merge_tunnels(&old, form);
        assert_eq!(merged[0].max_connections, 0);
    }

    fn test_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "orbien-desktop-config-{}-{name}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn config_dir_uses_platform_subdir() {
        let dir = config_dir_in(Path::new("/base"));
        #[cfg(target_os = "macos")]
        assert_eq!(dir, PathBuf::from("/base/com.orbien.desktop"));
        #[cfg(not(target_os = "macos"))]
        assert_eq!(dir, PathBuf::from("/base/orbien"));
    }

    #[test]
    fn legacy_candidates_cover_home_and_cwd() {
        let cands = legacy_candidates_in(Some(Path::new("/home/u")), Some(Path::new("/launch")));
        assert!(cands.contains(&PathBuf::from("/launch/.config/orbien/orbien.toml")));
        #[cfg(not(target_os = "macos"))]
        assert!(cands.contains(&PathBuf::from("/home/u/.config/orbien/orbien.toml")));
        assert!(legacy_candidates_in(None, None).is_empty());
    }

    #[test]
    fn explicit_path_is_used_as_is() {
        assert_eq!(
            resolve_path("  /some/where/orbien.toml ").unwrap(),
            PathBuf::from("/some/where/orbien.toml")
        );
    }

    #[test]
    fn migration_moves_legacy_config_and_sidecars() {
        let dir = test_dir("migrate");
        let old = dir.join("launch/.config/orbien/orbien.toml");
        std::fs::create_dir_all(old.parent().unwrap()).unwrap();
        std::fs::write(&old, "token = \"secret\"\n").unwrap();
        std::fs::write(sidecar_path(&old, ".session_id"), "abc").unwrap();
        let new = dir.join("appdata/orbien/orbien.toml");

        let effective = migrate_legacy_config(&new, std::slice::from_ref(&old));
        assert_eq!(effective, new);
        assert_eq!(
            std::fs::read_to_string(&new).unwrap(),
            "token = \"secret\"\n"
        );
        assert_eq!(
            std::fs::read_to_string(sidecar_path(&new, ".session_id")).unwrap(),
            "abc"
        );
        assert!(!old.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn migration_never_overwrites_existing_new_config() {
        let dir = test_dir("migrate-keep");
        let old = dir.join("old/orbien.toml");
        let new = dir.join("new/orbien.toml");
        std::fs::create_dir_all(old.parent().unwrap()).unwrap();
        std::fs::create_dir_all(new.parent().unwrap()).unwrap();
        std::fs::write(&old, "old").unwrap();
        std::fs::write(&new, "new").unwrap();

        let effective = migrate_legacy_config(&new, std::slice::from_ref(&old));
        assert_eq!(effective, new);
        assert_eq!(std::fs::read_to_string(&new).unwrap(), "new");
        assert_eq!(std::fs::read_to_string(&old).unwrap(), "old");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn migration_failure_keeps_legacy_path() {
        let dir = test_dir("migrate-fail");
        let old = dir.join("old/orbien.toml");
        std::fs::create_dir_all(old.parent().unwrap()).unwrap();
        std::fs::write(&old, "cfg").unwrap();
        // The new parent path is blocked by a regular file, so creating
        // the config directory must fail.
        let blocker = dir.join("blocker");
        std::fs::write(&blocker, "x").unwrap();
        let new = blocker.join("orbien/orbien.toml");

        let effective = migrate_legacy_config(&new, std::slice::from_ref(&old));
        assert_eq!(effective, old);
        assert_eq!(std::fs::read_to_string(&old).unwrap(), "cfg");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn merge_server_fields(
        path: &Path,
        tls_tofu_store: &str,
        tls_insecure_skip_verify: bool,
    ) -> ClientConfig {
        merge_server_fields_push(path, tls_tofu_store, tls_insecure_skip_verify, false, "").unwrap()
    }

    fn merge_server_fields_push(
        path: &Path,
        tls_tofu_store: &str,
        tls_insecure_skip_verify: bool,
        allow_server_tunnels: bool,
        server_tunnel_allow_list: &str,
    ) -> Result<ClientConfig> {
        load_merge_server_fields(
            &path_display(path),
            "127.0.0.1",
            "9527",
            "token",
            "",
            0,
            "1",
            true,
            true,
            "30",
            "",
            "",
            "1500",
            "",
            "",
            "",
            "",
            tls_tofu_store,
            tls_insecure_skip_verify,
            "10",
            "30",
            "100000",
            allow_server_tunnels,
            server_tunnel_allow_list,
            "stun.cloudflare.com:3478, stun.l.google.com:19302",
            true,
            true,
            Vec::new(),
        )
        .map(|(cfg, _)| cfg)
    }

    #[test]
    fn new_config_defaults_pin_store_beside_config() {
        let dir = test_dir("tofu-new");
        let path = dir.join("cfg/orbien.toml");
        let cfg = merge_server_fields(&path, "", false);
        assert_eq!(
            Path::new(&cfg.transport.tls.tofu_store_file),
            dir.join("cfg/tofu-store.txt")
        );
        assert!(!cfg.transport.tls.insecure_skip_verify);
        // An explicit form value wins over the default.
        let cfg = merge_server_fields(&path, "custom-pins.txt", true);
        assert_eq!(cfg.transport.tls.tofu_store_file, "custom-pins.txt");
        assert!(cfg.transport.tls.insecure_skip_verify);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn existing_config_empty_pin_store_stays_empty() {
        let dir = test_dir("tofu-existing");
        let path = dir.join("orbien.toml");
        // Existing config without a pin store: saving must not silently
        // fill one in (#16 decision 1); the warning banner covers it.
        let cfg = build_base("127.0.0.1", "9527", "t", "", 0, "1", true, true, Vec::new()).unwrap();
        save(&path, &cfg).unwrap();
        let cfg = merge_server_fields(&path, "", false);
        assert_eq!(cfg.transport.tls.tofu_store_file, "");
        // Form values round-trip once set.
        let cfg = merge_server_fields(&path, "pins.txt", true);
        save(&path, &cfg).unwrap();
        let (loaded, _) = load_config(&path_display(&path)).unwrap();
        assert_eq!(loaded.transport.tls.tofu_store_file, "pins.txt");
        assert!(loaded.transport.tls.insecure_skip_verify);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tunnel_save_on_new_config_defaults_pin_store() {
        let dir = test_dir("tofu-tunnels-new");
        let path = dir.join("cfg/orbien.toml");
        let (cfg, _) = load_merge_tunnels(
            &path_display(&path),
            "127.0.0.1",
            "9527",
            "token",
            "",
            0,
            "1",
            true,
            true,
            false,
            "",
            "stun.cloudflare.com:3478", true, true, Vec::new(),)
        .unwrap();
        assert_eq!(
            Path::new(&cfg.transport.tls.tofu_store_file),
            dir.join("cfg/tofu-store.txt")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn server_tunnel_opt_in_and_allow_list_round_trip() {
        let dir = test_dir("push-opt-in");
        let path = dir.join("orbien.toml");
        // Default: opt-in off, empty list.
        let cfg = merge_server_fields(&path, "", false);
        assert!(!cfg.allow_server_tunnels);
        assert!(cfg.server_tunnel_allow_list.is_empty());
        // Enabled with an explicit list: saved and reloaded as-is.
        let cfg =
            merge_server_fields_push(&path, "", false, true, "127.0.0.1:3000-3999, [::1]:8080")
                .unwrap();
        assert!(cfg.allow_server_tunnels);
        assert_eq!(
            cfg.server_tunnel_allow_list,
            vec!["127.0.0.1:3000-3999", "[::1]:8080"]
        );
        save(&path, &cfg).unwrap();
        let (loaded, _) = load_config(&path_display(&path)).unwrap();
        assert!(loaded.allow_server_tunnels);
        assert_eq!(
            loaded.server_tunnel_allow_list,
            cfg.server_tunnel_allow_list
        );
        // Enabled with an empty list: complete() fills loopback
        // defaults, matching the config-file semantics (#10).
        let cfg = merge_server_fields_push(&path, "", false, true, "").unwrap();
        assert_eq!(cfg.server_tunnel_allow_list, vec!["127.0.0.1", "::1"]);
        // Turning it back off in the form wins over the saved value.
        let cfg = merge_server_fields_push(&path, "", false, false, "").unwrap();
        assert!(!cfg.allow_server_tunnels);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #7 slice 4: the form edits [p2p] basics, but hand-written
    /// visitors/timeoutSecs must survive a desktop save.
    #[test]
    fn save_preserves_p2p_section() {
        let dir = test_dir("p2p-section");
        let path = dir.join("orbien.toml");
        std::fs::write(
            &path,
            r#"
server = "127.0.0.1:9527"
[p2p]
stunServers = []
timeoutSecs = 7
[[p2p.visitors]]
name = "ssh-remote"
bindPort = 2222
peerSessionId = "abc123"
tunnelName = "ssh"
secretKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
"#,
        )
        .unwrap();
        let cfg = merge_server_fields(&path, "", false);
        assert_eq!(cfg.p2p.timeout_secs, 7);
        assert_eq!(cfg.p2p.visitors.len(), 1);
        save(&path, &cfg).unwrap();
        let (loaded, _) = load_config(&path_display(&path)).unwrap();
        assert_eq!(loaded.p2p, cfg.p2p);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn p2p_basics_edit_preserves_visitors_and_timeout() {
        let dir = test_dir("p2p-basics");
        let path = dir.join("orbien.toml");
        std::fs::write(
            &path,
            r#"
server = "127.0.0.1:9527"
[p2p]
timeoutSecs = 7
[[p2p.visitors]]
name = "ssh-remote"
bindPort = 2222
peerSessionId = "abc123"
tunnelName = "ssh"
secretKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
"#,
        )
        .unwrap();
        let (cfg, _) = load_merge_server_fields(
            &path_display(&path),
            "127.0.0.1", "9527", "token", "", 0, "1", true, true,
            "30", "", "", "1500", "", "", "", "", "", false,
            "10", "30", "100000", false, "",
            "stun.example.com:3478", false, false,
            Vec::new(),
        )
        .unwrap();
        assert_eq!(cfg.p2p.stun_servers.as_deref(), Some(&["stun.example.com:3478".to_string()][..]));
        assert!(!cfg.p2p.allow_relay);
        assert!(!cfg.p2p.enable_udp);
        assert_eq!(cfg.p2p.timeout_secs, 7, "hand-written timeout survives");
        assert_eq!(cfg.p2p.visitors.len(), 1, "hand-written visitor survives");
        // Empty STUN field disables STUN explicitly; a malformed
        // entry is rejected, not silently dropped.
        let (cfg, _) = load_merge_server_fields(
            &path_display(&path),
            "127.0.0.1", "9527", "token", "", 0, "1", true, true,
            "30", "", "", "1500", "", "", "", "", "", false,
            "10", "30", "100000", false, "",
            "", true, true,
            Vec::new(),
        )
        .unwrap();
        assert_eq!(cfg.p2p.stun_servers, Some(Vec::new()));
        assert!(load_merge_server_fields(
            &path_display(&path),
            "127.0.0.1", "9527", "token", "", 0, "1", true, true,
            "30", "", "", "1500", "", "", "", "", "", false,
            "10", "30", "100000", false, "",
            "no-port-here", true, true,
            Vec::new(),
        )
        .is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn p2p_unmark_in_form_wins_over_saved_marking() {
        // Slice 4: marking is a form field now, so unchecking it
        // must actually un-mark (no stale carry-over).
        let old = vec![TunnelConfig {
            name: "web".into(),
            protocol: "tcp".into(),
            service: "127.0.0.1:8080".into(),
            remote_port: 9000,
            p2p: Some(orbien_core::config::TunnelP2pConfig {
                service: true,
                secret_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
            }),
            ..Default::default()
        }];
        let form = vec![tunnel_from_parts(
            "web", "tcp", "127.0.0.1", "8080", "9000", "", "", "", "", "", "",
            "", "client", "", false, "", "", "", "", "", "", false, "",
            false, "",
        )
        .unwrap()];
        let merged = merge_tunnels(&old, form);
        assert!(!merged[0].p2p_service(), "explicit un-mark wins");
        assert!(merged[0].p2p.is_none());
    }

    #[test]
    fn invalid_allow_list_entry_is_rejected_not_dropped() {
        let dir = test_dir("push-allow-invalid");
        let path = dir.join("orbien.toml");
        let err =
            merge_server_fields_push(&path, "", false, true, "127.0.0.1, not-an-ip").unwrap_err();
        assert!(
            err.to_string().contains("serverTunnelAllowList")
                && err.to_string().contains("not-an-ip"),
            "{err}"
        );
        // Also rejected while the opt-in is off: the saved config must
        // never carry an entry the loader would refuse.
        assert!(merge_server_fields_push(&path, "", false, false, "10.0.0.0/33").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tunnel_save_applies_opt_in_toggle() {
        let dir = test_dir("push-tunnel-save");
        let path = dir.join("cfg/orbien.toml");
        let (cfg, _) = load_merge_tunnels(
            &path_display(&path),
            "127.0.0.1",
            "9527",
            "token",
            "",
            0,
            "1",
            true,
            true,
            true,
            "127.0.0.1:8080",
            "stun.cloudflare.com:3478", true, true, Vec::new(),)
        .unwrap();
        assert!(cfg.allow_server_tunnels);
        assert_eq!(cfg.server_tunnel_allow_list, vec!["127.0.0.1:8080"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reset_pin_store_deletes_relative_and_absolute() {
        let dir = test_dir("tofu-reset");
        let cfg_path = dir.join("cfg/orbien.toml");
        std::fs::create_dir_all(cfg_path.parent().unwrap()).unwrap();
        let store = dir.join("cfg/tofu-store.txt");
        std::fs::write(&store, "host\tpin\n").unwrap();
        // Relative store path resolves against the config directory.
        assert!(reset_pin_store(&path_display(&cfg_path), "tofu-store.txt").unwrap());
        assert!(!store.exists());
        // Already gone / empty field: no-op, not an error.
        assert!(!reset_pin_store(&path_display(&cfg_path), "tofu-store.txt").unwrap());
        assert!(!reset_pin_store(&path_display(&cfg_path), "").unwrap());
        // Absolute path works too.
        std::fs::write(&store, "host\tpin\n").unwrap();
        assert!(reset_pin_store(&path_display(&cfg_path), &path_display(&store)).unwrap());
        assert!(!store.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn save_writes_owner_only_file_and_dir() {
        use std::os::unix::fs::PermissionsExt;
        let dir = test_dir("save-perms");
        let path = dir.join("cfg/orbien.toml");
        let cfg = build_base(
            "127.0.0.1",
            "9527",
            "secret-token",
            "",
            0,
            "1",
            false,
            true,
            Vec::new(),
        )
        .unwrap();
        save(&path, &cfg).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let dir_mode = std::fs::metadata(path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert!(std::fs::read_to_string(&path)
            .unwrap()
            .contains("secret-token"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
