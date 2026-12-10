mod accept;
mod access;
mod control;
mod dashboard;
mod metrics;
mod sanitize;
mod service;
mod tunnel;

use anyhow::Result;
use clap::Parser;
use orbien_core::config::ServerConfig;

#[derive(Parser, Debug)]
#[command(
    name = "orbien-server",
    about = "orbien server — TCP tunnel",
    after_help = "Example:\n  orbien-server -c conf/orbien-server.toml"
)]
struct Args {
    #[arg(short, long, value_name = "FILE")]
    config: Option<String>,

    /// Check a file offline, without starting the runtime or any listeners.
    #[arg(long, requires = "config")]
    check_config: bool,
}

fn main() -> Result<()> {
    let args = Args::parse();
    if args.check_config
        && args.config.as_deref().is_none_or(|path| path.trim().is_empty())
    {
        anyhow::bail!("--check-config requires a non-empty -c/--config path");
    }
    // #70: the [log] file sink comes from the config, and a tracing
    // subscriber can only be installed once, so logging starts after
    // the config loads. Errors up to here return from main and are
    // printed to stderr by the runtime — still visible.
    // --check-config never creates the log file.
    let cfg = load_server_config(&args)?;
    orbien_core::log_file::init_tracing(&cfg.log, !args.check_config)?;
    match args
        .config
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty())
    {
        Some(path) => tracing::info!(config = %path, "loading config"),
        None => tracing::info!("using built-in defaults"),
    }
    if args.check_config {
        service::Service::check_config(&cfg)?;
        orbien_core::config::print_config_warnings(&cfg.risk_warnings());
        println!("configuration OK");
        return Ok(());
    }
    // #12: refuse to start on an empty or placeholder token, a
    // placeholder policy token, or a placeholder dashboard password.
    // --check-config above stays warn-only for the sample configs.
    if let Err(e) = cfg.refuse_placeholder_secrets() {
        anyhow::bail!("refusing to start: {e}");
    }
    orbien_core::config::print_config_warnings(&cfg.risk_warnings());

    tracing::info!(
        listen = %cfg.listen,
        quic_port = cfg.quic_port,
        kcp_port = cfg.kcp_port,
        http_gw = cfg.http_gw_port,
        https_gw = cfg.https_gw_port,
        "starting orbien-server"
    );

    tokio::runtime::Runtime::new()?.block_on(async move {
        service::Service::new(cfg)?.run().await
    })
}

fn load_server_config(args: &Args) -> Result<ServerConfig> {
    if let Some(path) = args
        .config
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty())
    {
        let mut cfg = ServerConfig::load(path)?;
        // #2: the file holds secrets — warn at startup when it is
        // readable by anyone but its owner (expected mode 0600).
        if let Some(w) =
            orbien_core::config::config_file_permission_warning(std::path::Path::new(path))
        {
            orbien_core::config::print_config_warnings(&[w]);
        }
        // Inject the resolved path so that POST /api/v1/config/reload can
        // re-read the file without the caller supplying it every time.
        cfg.dashboard.config_file = Some(path.to_string());
        return Ok(cfg);
    }

    let mut cfg = ServerConfig::default();
    cfg.complete();
    cfg.validate()?;
    Ok(cfg)
}
