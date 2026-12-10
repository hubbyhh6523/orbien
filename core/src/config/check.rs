use super::{ClientConfig, ServerConfig};
use std::path::Path;

pub fn print_config_warnings(warnings: &[String]) {
    for warning in warnings {
        eprintln!("warning: {warning}");
    }
}

/// #2: both config files hold secrets (the shared login token, per-token
/// policies, the dashboard password), so they are expected to be readable
/// only by their owner (mode 0600). Returns a warning when group or others
/// have any access; `None` when the mode is fine, the metadata cannot be
/// read, or the platform has no Unix permission bits (Windows).
pub fn config_file_permission_warning(path: &Path) -> Option<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path).ok()?.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Some(format!(
                "[config-permissions] config file '{}' has mode {mode:03o}; it holds secrets and should be readable only by its owner (0600)",
                path.display()
            ));
        }
        None
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

/// #2/#3: config load failures must not echo the config path or a line of
/// the file. TOML parse errors carry the offending line, so only the bare
/// message is kept; read errors keep only the fixed prefix. Semantic
/// validation messages contain neither, so they pass through unchanged.
/// Shared by the server reload endpoint and the client `--watch` reload.
pub fn sanitize_config_load_error(e: &anyhow::Error) -> String {
    if let Some(parse_err) = e
        .chain()
        .find_map(|c| c.downcast_ref::<toml::de::Error>())
    {
        return format!("config parse error: {}", parse_err.message());
    }
    if format!("{e:#}").contains("failed to read config file") {
        return "failed to read config file".into();
    }
    format!("reload failed: {e:#}")
}

fn placeholder(value: &str) -> bool {
    let value = value.trim().to_ascii_lowercase();
    value.starts_with("your_")
        || value.contains("change_me")
        || value.contains("changeme")
        || matches!(value.as_str(), "password" | "admin")
}

fn secret_warning(out: &mut Vec<String>, path: &str, value: &str) {
    if placeholder(value) {
        out.push(format!("[placeholder-secret] {path} contains an example/default secret"));
    }
}

/// #12: a token shorter than 32 characters is a warning only, not a
/// refusal — it may be a test token, and length alone does not prove
/// weakness. Documented minimum is 32 random bytes.
fn short_token_warning(out: &mut Vec<String>, path: &str, value: &str) {
    let token = value.trim();
    if !token.is_empty() && token.chars().count() < 32 {
        out.push(format!(
            "[short-token] {path} is shorter than 32 characters; use at least 32 random bytes (e.g. `openssl rand -hex 32`)"
        ));
    }
}

impl ServerConfig {
    /// #12: refuse to start with an empty or placeholder token, a
    /// placeholder policy token, or a placeholder dashboard password.
    /// Runtime-only — called from server main after the `--check-config`
    /// early return. `--check-config` stays warn-only so the sample
    /// configs, which contain YOUR_TOKEN, keep passing CI's check set.
    /// An empty policy token stays ignored-with-warning (existing
    /// behaviour) and is not a refusal.
    pub fn refuse_placeholder_secrets(&self) -> Result<(), String> {
        if self.auth.token.trim().is_empty() && self.auth.token_policies.is_empty() {
            return Err(
                "auth has no token or token policies; set auth.token to at least 32 random bytes (e.g. `openssl rand -hex 32`)".into(),
            );
        }
        if placeholder(&self.auth.token) {
            return Err("auth.token contains an example/default secret; set a real token".into());
        }
        for (index, policy) in self.auth.token_policies.iter().enumerate() {
            if policy.token.trim().is_empty() {
                continue;
            }
            if placeholder(&policy.token) {
                return Err(format!(
                    "auth.token_policies[{index}].token contains an example/default secret; set a real token"
                ));
            }
        }
        if self.dashboard.enabled() && !self.dashboard.disable_auth && placeholder(&self.dashboard.password) {
            return Err(
                "dashboard.password contains an example/default secret; set a real password".into(),
            );
        }
        Ok(())
    }

    pub fn risk_warnings(&self) -> Vec<String> {
        let mut out = Vec::new();
        if !self.transport.tls.force {
            out.push("[tls-not-forced] transport.tls.force is false; plaintext is accepted".into());
        }
        if self.transport.tls.trusted_ca_file.trim().is_empty() {
            out.push("[no-client-ca] transport.tls.trustedCaFile is empty; no client certificate verification".into());
        }
        if self.auth.token.trim().is_empty() && self.auth.token_policies.is_empty() {
            out.push("[empty-token] auth has no token or token policies".into());
        }
        secret_warning(&mut out, "auth.token", &self.auth.token);
        short_token_warning(&mut out, "auth.token", &self.auth.token);
        for (index, policy) in self.auth.token_policies.iter().enumerate() {
            let path = format!("auth.token_policies[{index}]");
            secret_warning(&mut out, &format!("{path}.token"), &policy.token);
            short_token_warning(&mut out, &format!("{path}.token"), &policy.token);
            if policy.token.trim().is_empty() {
                out.push(format!("[empty-policy-token] {path}.token is empty; policy is ignored"));
            }
            for (dimension, empty) in [
                ("allowed_tunnels", policy.allowed_tunnels.iter().all(|s| s.trim().is_empty())),
                ("allowed_protocols", policy.allowed_protocols.iter().all(|s| s.trim().is_empty())),
                ("allowed_remote_ports", policy.allowed_remote_ports.iter().all(|p| *p == 0)),
                ("allowed_domains", policy.allowed_domains.iter().all(|s| s.trim().is_empty())),
            ] {
                if empty {
                    out.push(format!("[unrestricted-policy] {path}.{dimension} has no effective restriction"));
                }
            }
        }
        if self.dashboard.enabled() {
            if self.dashboard.disable_auth {
                out.push("[dashboard-no-auth] dashboard.disableAuth is true".into());
            }
            secret_warning(&mut out, "dashboard.password", &self.dashboard.password);
            // #3: plain HTTP on a reachable address exposes the Basic Auth
            // header and login password. Refusing placeholder passwords is
            // enforced separately; this is the loud warning for the rest.
            if !self.dashboard.tls.enabled()
                && !super::server::dashboard_addr_is_loopback(&self.dashboard.addr)
                && !self
                    .dashboard
                    .external_url()
                    .to_ascii_lowercase()
                    .starts_with("https://")
            {
                out.push("[dashboard-plain-http] dashboard binds a non-loopback address without an https:// origin; Basic Auth and login credentials travel unprotected — set [dashboard.tls] or put a TLS reverse proxy in front".into());
            }
            // #66: dashboard TLS on but the public URL still says http://
            // — browsers/OIDC callbacks will use the wrong scheme and the
            // Secure session cookie will not be sent back.
            if self.dashboard.tls.enabled()
                && self
                    .dashboard
                    .external_url()
                    .to_ascii_lowercase()
                    .starts_with("http://")
            {
                out.push("[dashboard-tls-external-url-http] dashboard.tls is enabled but dashboard.externalUrl is http://; use the https:// URL browsers actually reach".into());
            }
            // #8 slice 2: OIDC opt-ins that weaken the default posture
            // get a loud line in --check-config output.
            if self.dashboard.oidc_enabled() {
                if self.dashboard.auth.oidc.allow_private_issuer {
                    out.push("[oidc-private-issuer] dashboard.auth.oidc.allowPrivateIssuer is true; the IdP may be plain HTTP on a private address — only for a self-hosted IdP on a trusted LAN".into());
                }
                if !self
                    .dashboard
                    .method_enabled(super::server::AuthMethod::Password)
                {
                    out.push("[oidc-no-password-fallback] dashboard.auth.methods has no \"password\"; if the IdP is down nobody can log in except via ORBIEN_BREAK_GLASS=1".into());
                }
                if self.dashboard.auth.oidc.default_role
                    == Some(super::server::DashboardRole::Admin)
                {
                    out.push("[oidc-default-admin] dashboard.auth.oidc.defaultRole is \"admin\"; every authenticated IdP user who passes the domain/subject checks gets full dashboard write access".into());
                }
            }
        }
        // #13: idleTimeoutSecs == 0 is a deliberate opt-out, but joined
        // connections then have no idle protection at all.
        if self.limits.idle_timeout_secs == 0 {
            out.push("[no-idle-timeout] limits.idleTimeoutSecs is 0; joined connections have no idle timeout".into());
        }
        // #6: httpHeadTimeoutSecs == 0 is a deliberate opt-out, but a
        // slow client can then hold a gateway task indefinitely.
        if self.limits.http_head_timeout_secs == 0 {
            out.push("[no-http-head-timeout] limits.httpHeadTimeoutSecs is 0; a slow client can hold an HTTP gateway task indefinitely".into());
        }
        // #9: same for the HTTPS gateway ClientHello read.
        if self.limits.https_client_hello_timeout_secs == 0 {
            out.push("[no-https-hello-timeout] limits.httpsClientHelloTimeoutSecs is 0; a slow client can hold an HTTPS gateway task indefinitely".into());
        }
        out
    }
}

impl ClientConfig {
    pub fn risk_warnings(&self) -> Vec<String> {
        let mut out = Vec::new();
        let tls = &self.transport.tls;
        if !tls.enable {
            out.push("[tls-disabled] transport.tls.enable is false; control traffic is plaintext".into());
        } else if tls.trusted_ca_file.trim().is_empty() && tls.tofu_store_file.trim().is_empty() {
            out.push("[no-server-trust] transport.tls has neither trustedCaFile nor tofuStoreFile; server identity is not verified".into());
        }
        if self.auth.token.trim().is_empty() {
            out.push("[empty-token] auth.token is empty".into());
        }
        // #10: opting in to server-pushed tunnels lets an API
        // caller point this client at local targets; say so at
        // startup and in --check-config, with the effective list.
        if self.allow_server_tunnels {
            let list = if self.server_tunnel_allow_list.is_empty() {
                "127.0.0.1, ::1 (default)".to_string()
            } else {
                self.server_tunnel_allow_list.join(", ")
            };
            out.push(format!(
                "[server-tunnels] allowServerTunnels is true; the server may push tunnels to this client, limited to serverTunnelAllowList: {list}"
            ));
        }
        secret_warning(&mut out, "auth.token", &self.auth.token);
        short_token_warning(&mut out, "auth.token", &self.auth.token);
        for (index, tunnel) in self.tunnels.iter().enumerate() {
            secret_warning(&mut out, &format!("tunnels[{index}].basicAuthPassword"), &tunnel.basic_auth_password);
            if let Some(plugin) = &tunnel.plugin {
                secret_warning(&mut out, &format!("tunnels[{index}].plugin.password"), &plugin.password);
                // #17: a SOCKS5 password shorter than 16 characters warns
                // for one release; a later release will refuse it. SOCKS5
                // user/pass auth is cleartext on the visitor path, so a
                // short password is trivially guessable once observed.
                if plugin.plugin_type.trim().eq_ignore_ascii_case("socks5") {
                    let pass = plugin.password.trim();
                    if !pass.is_empty() && pass.chars().count() < 16 {
                        out.push(format!(
                            "[short-socks5-password] tunnels[{index}].plugin.password is shorter than 16 characters; it will be refused in a future release — generate one with `openssl rand -base64 24`"
                        ));
                    }
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // #66: dashboard TLS suppresses the plain-HTTP warning; TLS with an
    // http:// externalUrl warns about the mismatch instead.
    #[test]
    fn dashboard_tls_warnings() {
        let mut cfg = ServerConfig::default();
        cfg.dashboard.addr = "0.0.0.0".into();
        cfg.dashboard.port = 8020;
        cfg.dashboard.user = "admin".into();
        cfg.dashboard.password = "a-long-enough-password".into();
        let warnings = cfg.risk_warnings();
        assert!(
            warnings.iter().any(|w| w.contains("[dashboard-plain-http]")),
            "{warnings:?}"
        );
        cfg.dashboard.tls.cert_file = "c.pem".into();
        cfg.dashboard.tls.key_file = "k.pem".into();
        let warnings = cfg.risk_warnings();
        assert!(
            !warnings.iter().any(|w| w.contains("[dashboard-plain-http]")),
            "{warnings:?}"
        );
        cfg.dashboard.external_url = "http://orbien.example.com".into();
        let warnings = cfg.risk_warnings();
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("[dashboard-tls-external-url-http]")),
            "{warnings:?}"
        );
    }

    #[test]
    fn permission_warning_flags_group_readable_file() {
        // Unix-only behaviour: no permission bits exist on Windows.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir = std::env::temp_dir().join(format!("orbien-perm-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("c.toml");
            std::fs::write(&path, "").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            let warning = config_file_permission_warning(&path).expect("0644 warns");
            assert!(warning.contains("644"), "{warning}");
            assert!(warning.contains("0600"), "{warning}");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            assert!(config_file_permission_warning(&path).is_none());
            std::fs::remove_dir_all(&dir).unwrap();
        }
        #[cfg(not(unix))]
        {
            let path = Path::new("c.toml");
            assert!(config_file_permission_warning(path).is_none());
        }
    }

    #[test]
    fn sanitize_config_load_error_strips_toml_line_content() {
        let err = toml::from_str::<toml::Value>("server = \"ok\"\nsecret_line = [\n")
            .unwrap_err();
        let wrapped =
            anyhow::Error::new(err).context("failed to parse config file '/x/orbien.toml'");
        let msg = sanitize_config_load_error(&wrapped);
        assert!(msg.starts_with("config parse error: "), "{msg}");
        assert!(!msg.contains("secret_line"), "{msg}");
        assert!(!msg.contains("orbien.toml"), "{msg}");
    }

    #[test]
    fn sanitize_config_load_error_strips_read_path() {
        let err =
            anyhow::anyhow!("failed to read config file '/x/orbien.toml'; specify a valid path");
        assert_eq!(
            sanitize_config_load_error(&err),
            "failed to read config file"
        );
    }

    #[test]
    fn sanitize_config_load_error_passes_validation_through() {
        let err = anyhow::anyhow!("duplicate tunnel name `web`");
        assert_eq!(
            sanitize_config_load_error(&err),
            "reload failed: duplicate tunnel name `web`"
        );
    }
}
