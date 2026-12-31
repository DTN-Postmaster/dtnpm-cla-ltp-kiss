use std::fmt;
use std::io::Read;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Context;
use clap::Parser;
use dtnpm_cla_ltp_kiss::{Config, LtpCla};
use dtnpm_core::{BpaClient, GrpcBpaClient, resolve_grpc_port};
use hardy_bpa::bpa::BpaRegistration;
use tracing::{info, warn};

const MAX_TOKEN_FILE_BYTES: u64 = 4096;

#[derive(Parser)]
#[command(
    name = "dtnpm-cla-ltp-kiss",
    about = "Standalone LTP/KISS CLA process connecting to a Hardy BPA via gRPC"
)]
struct Args {
    /// gRPC endpoint of the target BPA (e.g. http://127.0.0.1:50051)
    #[arg(long)]
    bpa_grpc: Option<String>,

    /// Name used to register this CLA with the BPA
    #[arg(long, default_value = "ltp-kiss")]
    name: String,

    /// Optional YAML or TOML configuration file path
    #[arg(short, long)]
    config: Option<PathBuf>,

    /// Optional Bearer authentication token for protected gRPC BPA endpoints
    #[arg(long, env = "DTN_HDY_TOKEN")]
    token: Option<String>,

    /// Path to a file containing the Bearer authentication token for protected gRPC BPA endpoints
    #[arg(long, env = "DTN_HDY_TOKEN_FILE", value_name = "PATH")]
    token_file: Option<PathBuf>,

    /// Optional Unix Domain Socket path for connecting to a protected local BPA
    #[arg(long, env = "DTN_HDY_SOCKET")]
    socket: Option<String>,

    /// Allow unauthenticated dynamic UDP peers and cross-IP peer migrations (unsafe on untrusted networks)
    #[arg(long, env = "DTN_LTP_ALLOW_UNAUTHENTICATED_UDP")]
    allow_unauthenticated_udp: bool,

    /// Allow inbound KISS-TCP/RF LTP segments from unconfigured Engine IDs (unsafe on open RF channels)
    #[arg(long, env = "DTN_LTP_ALLOW_UNIDENTIFIED_RF")]
    allow_unidentified_rf: bool,

    /// Directory for persisting per-engine LTP session counter state across restarts
    #[arg(long, env = "DTN_LTP_STATE_DIR", value_name = "PATH")]
    state_dir: Option<PathBuf>,
}

impl fmt::Debug for Args {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Args")
            .field("bpa_grpc", &self.bpa_grpc)
            .field("name", &self.name)
            .field("config", &self.config)
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .field("token_file", &self.token_file)
            .field("socket", &self.socket)
            .field("allow_unauthenticated_udp", &self.allow_unauthenticated_udp)
            .field("allow_unidentified_rf", &self.allow_unidentified_rf)
            .field("state_dir", &self.state_dir)
            .finish()
    }
}

fn default_standalone_state_dir() -> Option<PathBuf> {
    if let Ok(xdg_state) = std::env::var("XDG_STATE_HOME") {
        let trimmed = xdg_state.trim();
        let path = PathBuf::from(trimmed);
        if !trimmed.is_empty() && path.is_absolute() {
            return Some(path.join("dtnpm-cla-ltp-kiss"));
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let trimmed = home.trim();
        let path = PathBuf::from(trimmed);
        if !trimmed.is_empty() && path.is_absolute() {
            return Some(path.join(".local").join("state").join("dtnpm-cla-ltp-kiss"));
        }
    }
    None
}

async fn wait_for_shutdown_signal() -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            res = tokio::signal::ctrl_c() => { res?; }
            _ = sigterm.recv() => {}
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await?;
        Ok(())
    }
}

fn resolve_auth_token(
    token: Option<String>,
    token_file: Option<&PathBuf>,
) -> anyhow::Result<Option<String>> {
    if token.is_some() {
        warn!(
            "Bearer token supplied directly via --token or DTN_HDY_TOKEN; prefer --token-file with 0600 permissions to avoid exposing secrets in process listings or environment"
        );
    }
    if let Some(path) = token_file {
        let file = std::fs::File::open(path)
            .with_context(|| format!("Failed to read token file {}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = file.metadata() {
                let mode = meta.permissions().mode();
                if mode & 0o077 != 0 {
                    warn!(
                        path = %path.display(),
                        mode = format_args!("{:04o}", mode & 0o7777),
                        "Token file has overly permissive permissions (expected 0600 or stricter)"
                    );
                }
            }
        }
        let mut buf = Vec::new();
        file.take(MAX_TOKEN_FILE_BYTES + 1)
            .read_to_end(&mut buf)
            .with_context(|| format!("Failed to read token file {}", path.display()))?;
        if buf.len() as u64 > MAX_TOKEN_FILE_BYTES {
            anyhow::bail!(
                "Token file {} exceeds maximum allowed size of {MAX_TOKEN_FILE_BYTES} bytes",
                path.display()
            );
        }
        let raw = String::from_utf8(buf)
            .with_context(|| format!("Token file {} is not valid UTF-8", path.display()))?;
        let trimmed = raw.trim().to_string();
        if trimmed.is_empty() {
            anyhow::bail!("Token file {} is empty", path.display());
        }
        return Ok(Some(trimmed));
    }
    Ok(token)
}

fn load_config(path: Option<&PathBuf>) -> anyhow::Result<Config> {
    let Some(path) = path else {
        return Ok(Config::default());
    };
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("Failed to read config file {}", path.display()))?;
    match path.extension().and_then(|e| e.to_str()) {
        Some("toml") => toml::from_str(&raw).context("Invalid TOML config"),
        _ => yaml_serde::from_str(&raw).context("Invalid YAML config"),
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let args = Args::parse();
    let mut cfg = load_config(args.config.as_ref())?;
    if let Some(state_dir) = args.state_dir {
        cfg.session_state_dir = Some(state_dir);
    } else if cfg.session_state_dir.is_none() {
        if let Some(default_dir) = default_standalone_state_dir() {
            cfg.session_state_dir = Some(default_dir);
        } else {
            warn!(
                "Neither --state-dir, session-state-dir, XDG_STATE_HOME, nor HOME is set; LTP session counter will not persist across restarts"
            );
        }
    }
    let auth_token = resolve_auth_token(args.token, args.token_file.as_ref())?;
    let grpc_addr = args
        .bpa_grpc
        .unwrap_or_else(|| format!("http://127.0.0.1:{}", resolve_grpc_port(None)));

    info!(name = %args.name, grpc = %grpc_addr, "Starting dtnpm-cla-ltp-kiss");
    let client = Arc::new(GrpcBpaClient::with_auth(
        &grpc_addr,
        auth_token.as_deref(),
        args.socket.as_deref(),
    ));
    if args.allow_unidentified_rf {
        warn!(
            "--allow-unidentified-rf is enabled; accepting inbound KISS-TCP LTP segments from unconfigured Engine IDs"
        );
    }

    let cla = Arc::new(
        LtpCla::new(cfg)
            .with_allow_unauthenticated_udp(args.allow_unauthenticated_udp)
            .with_allow_unidentified_rf(args.allow_unidentified_rf),
    );
    let init = cla.cla_init();

    let cla_dyn: Arc<dyn hardy_bpa::cla::Cla> = cla.clone();
    let node_ids = client
        .register_cla(args.name.clone(), cla_dyn, None, init)
        .await
        .map_err(|e| {
            anyhow::anyhow!(
                "Failed to register LTP CLA on {}: {e}",
                client.transport_name()
            )
        })?;

    info!(?node_ids, "LTP CLA registered; waiting for shutdown signal");
    wait_for_shutdown_signal().await?;
    info!("Shutting down dtnpm-cla-ltp-kiss");
    cla.unregister().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn unique_temp_file(label: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "dtnpm_ltp_main_test_{label}_{}_{id}.tok",
            std::process::id()
        ))
    }

    #[test]
    fn test_resolve_auth_token_rejects_oversized_token_file() {
        let oversized = unique_temp_file("oversized");
        std::fs::write(&oversized, "a".repeat(4097)).expect("write oversized token file");
        let res = resolve_auth_token(None, Some(&oversized));
        let _ = std::fs::remove_file(&oversized);
        assert!(
            res.is_err(),
            "token file exceeding 4096 bytes must be rejected"
        );

        let exact = unique_temp_file("exact");
        let payload = "b".repeat(4096);
        std::fs::write(&exact, &payload).expect("write exact-limit token file");
        let res_exact = resolve_auth_token(None, Some(&exact));
        let _ = std::fs::remove_file(&exact);
        assert_eq!(
            res_exact.expect("4096-byte token file must succeed"),
            Some(payload)
        );
    }

    #[test]
    fn test_args_debug_redacts_token() {
        let secret = "super-secret-bearer-token-987654321";
        let args = Args::try_parse_from(["dtnpm-cla-ltp-kiss", "--token", secret])
            .expect("parse args with --token");
        let formatted = format!("{args:?}");
        assert!(
            !formatted.contains(secret),
            "Args Debug output must never leak plaintext token: {formatted}"
        );
        assert!(
            formatted.contains("<redacted>"),
            "Args Debug output must display redacted placeholder: {formatted}"
        );
    }
}
