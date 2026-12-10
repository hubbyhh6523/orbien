use anyhow::Result;
use clap::Parser;
use orbien_client::ClientHandle;

#[derive(Parser, Debug)]
#[command(
    name = "orbien",
    about = "orbien client",
    after_help = "Config:\n  \
        orbien                         # try ./orbien.toml, then ./conf/orbien.toml\n  \
        orbien -c conf/orbien.toml     # explicit path"
)]
struct Args {
    #[arg(short, long, value_name = "FILE")]
    config: Option<String>,

    /// Check offline; do not start a runtime, resolve DNS, or contact peers.
    #[arg(long)]
    check_config: bool,

    /// Watch the config file for changes and apply [[tunnels]] updates
    /// without restarting. Unchanged tunnels keep their sessions; a change
    /// that is rejected leaves the old tunnel running where possible.
    /// Other settings still need a restart.
    #[arg(long)]
    watch: bool,
}

fn main() -> Result<()> {
    let args = Args::parse();
    let config_path = orbien_client::resolve_client_config_path(args.config.as_deref())?;

    // #70: the [log] file sink comes from the config, and a tracing
    // subscriber can only be installed once, so logging starts after
    // the config loads. Errors up to here return from main and are
    // printed to stderr by the runtime — still visible.
    // --check-config never creates the log file.
    let cfg = orbien_client::ClientConfig::load(&config_path)?;
    orbien_core::log_file::init_tracing(&cfg.log, !args.check_config)?;
    tracing::info!(config = %config_path.display(), "loading config");
    // #2: the file holds the login token — warn at startup when it is
    // readable by anyone but its owner (expected mode 0600).
    if let Some(w) = orbien_core::config::config_file_permission_warning(&config_path) {
        orbien_core::config::print_config_warnings(&[w]);
    }
    orbien_client::check_config(&cfg)?;
    orbien_core::config::print_config_warnings(&cfg.risk_warnings());
    if args.check_config {
        println!("configuration OK");
        return Ok(());
    }
    tracing::info!(
        server = %cfg.server_endpoint(),
        protocol = %cfg.transport.protocol,
        tunnels = cfg.tunnels.len(),
        "starting orbien"
    );

    tokio::runtime::Runtime::new()?
        .block_on(ClientHandle::new().run_foreground(cfg, config_path, args.watch))
}
