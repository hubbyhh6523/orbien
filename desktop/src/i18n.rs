use std::collections::HashMap;
use std::sync::OnceLock;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Locale {
    ZhCn,
    EnUs,
}

impl Locale {
    pub fn from_index(i: i32) -> Self {
        if i == 1 {
            Self::EnUs
        } else {
            Self::ZhCn
        }
    }
}

fn table(locale: Locale) -> &'static HashMap<&'static str, &'static str> {
    match locale {
        Locale::ZhCn => ZH.get_or_init(|| parse(include_str!("../i18n/zh_CN.properties"))),
        Locale::EnUs => EN.get_or_init(|| parse(include_str!("../i18n/en_US.properties"))),
    }
}

static ZH: OnceLock<HashMap<&'static str, &'static str>> = OnceLock::new();
static EN: OnceLock<HashMap<&'static str, &'static str>> = OnceLock::new();

fn parse(raw: &'static str) -> HashMap<&'static str, &'static str> {
    let mut map = HashMap::new();
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        map.insert(key.trim(), value.trim());
    }
    map
}

fn msg(locale: Locale, key: &str) -> String {
    table(locale).get(key).copied().unwrap_or(key).to_string()
}

fn msg_fmt(locale: Locale, key: &str, replacements: &[(&str, &str)]) -> String {
    let mut s = msg(locale, key);
    for (from, to) in replacements {
        s = s.replace(from, to);
    }
    s
}

/// #7 slice 4: localized P2P visitor state for the live status rows.
pub fn p2p_state_label(locale: Locale, state: &str) -> String {
    msg(locale, &format!("p2p-state-{state}"))
}

pub fn running_label_zero(locale: Locale) -> String {
    msg(locale, "msg.running-label-zero")
}

pub fn tunnel_name_required(locale: Locale) -> String {
    msg(locale, "msg.tunnel-name-required")
}

pub fn tunnel_domain_required(locale: Locale) -> String {
    msg(locale, "msg.tunnel-domain-required")
}

pub fn tunnel_local_port_required(locale: Locale) -> String {
    msg(locale, "msg.tunnel-local-port-required")
}

pub fn tunnel_remote_port_required(locale: Locale) -> String {
    msg(locale, "msg.tunnel-remote-port-required")
}

pub fn tunnel_local_port_invalid(locale: Locale) -> String {
    msg(locale, "msg.tunnel-local-port-invalid")
}

pub fn tunnel_remote_port_invalid(locale: Locale) -> String {
    msg(locale, "msg.tunnel-remote-port-invalid")
}

pub fn tunnel_name_exists(locale: Locale) -> String {
    msg(locale, "msg.tunnel-name-exists")
}

pub fn tunnel_persist_failed(locale: Locale, err: &str) -> String {
    msg_fmt(locale, "msg.tunnel-persist-failed", &[("{err}", err)])
}

pub fn tunnel_plugin_addr_required(locale: Locale) -> String {
    msg(locale, "msg.tunnel-plugin-addr-required")
}

pub fn tunnel_plugin_username_required(locale: Locale) -> String {
    msg(locale, "msg.tunnel-plugin-username-required")
}

pub fn tunnel_plugin_password_required(locale: Locale) -> String {
    msg(locale, "msg.tunnel-plugin-password-required")
}

pub fn tunnel_copied(locale: Locale) -> String {
    msg(locale, "msg.tunnel-copied")
}

pub fn tunnel_copy_failed(locale: Locale) -> String {
    msg(locale, "msg.tunnel-copy-failed")
}

pub fn config_addr_required(locale: Locale) -> String {
    msg(locale, "msg.config-addr-required")
}

pub fn config_port_required(locale: Locale) -> String {
    msg(locale, "msg.config-port-required")
}

pub fn config_port_invalid(locale: Locale) -> String {
    msg(locale, "msg.config-port-invalid")
}

pub fn config_saved(locale: Locale) -> String {
    msg(locale, "msg.config-saved")
}

pub fn config_saved_restarted(locale: Locale) -> String {
    msg(locale, "msg.config-saved-restarted")
}

pub fn config_persist_failed(locale: Locale, err: &str) -> String {
    msg_fmt(locale, "msg.config-persist-failed", &[("{err}", err)])
}

pub fn config_reset(locale: Locale) -> String {
    msg(locale, "msg.config-reset")
}

pub fn config_pin_reset(locale: Locale) -> String {
    msg(locale, "msg.config-pin-reset")
}

pub fn config_pin_reset_none(locale: Locale) -> String {
    msg(locale, "msg.config-pin-reset-none")
}

pub fn config_pin_reset_failed(locale: Locale, err: &str) -> String {
    msg_fmt(locale, "msg.config-pin-reset-failed", &[("{err}", err)])
}

pub fn client_started(locale: Locale) -> String {
    msg(locale, "msg.client-started")
}

pub fn client_stopped(locale: Locale) -> String {
    msg(locale, "msg.client-stopped")
}

pub fn client_start_failed(locale: Locale, err: &str) -> String {
    msg_fmt(locale, "msg.client-start-failed", &[("{err}", err)])
}

pub fn format_uptime(locale: Locale, secs: u64) -> String {
    if secs < 60 {
        msg_fmt(
            locale,
            "msg.uptime-seconds",
            &[("{secs}", &secs.to_string())],
        )
    } else {
        msg_fmt(
            locale,
            "msg.uptime-minutes",
            &[
                ("{mins}", &(secs / 60).to_string()),
                ("{secs}", &(secs % 60).to_string()),
            ],
        )
    }
}
