#![forbid(unsafe_code)]

use std::path::PathBuf;

use clap::Parser;
use forensics2rust_core::ForensicSource;
use guap_mcp::PolicyMode;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "forensics2rust-mcp",
    version,
    about = "forensics2rust MCP JSON-RPC 2.0 stdio server (45 strictly read-only DFIR tools)"
)]
struct Args {
    /// Policy mode parity flag (all 45 forensics2rust tools are strictly read-only)
    #[arg(long)]
    allow_mutating: bool,

    /// Enforce DryRunOnly policy mode (takes precedence over --allow-mutating)
    #[arg(long)]
    dry_run_only: bool,

    /// Print all 45 MCP tool definitions as JSON and exit
    #[arg(long)]
    tools: bool,

    /// Offline forensic artifact file or directory (omit for live Windows OS collection)
    #[arg(long = "source", visible_alias = "offline", value_name = "PATH")]
    source: Option<PathBuf>,

    /// Tracing log level written to stderr (trace, debug, info, warn, error)
    #[arg(long, default_value = "warn", value_name = "LEVEL")]
    log_level: String,
}

fn init_tracing(default_level: &str) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_level));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .try_init();
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    init_tracing(&args.log_level);

    let policy = PolicyMode::from_flags(args.allow_mutating, args.dry_run_only);
    let source = ForensicSource::from_optional_path(args.source);

    if args.tools {
        println!("{}", forensics2rust_mcp::tools_manifest_json(policy, source)?);
        return Ok(());
    }

    forensics2rust_mcp::serve_stdio(policy, source)
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;

    #[test]
    fn mcp_bin_cli_flags_and_policy_resolution() {
        Args::command().debug_assert();

        let default_args = Args::try_parse_from(["forensics2rust-mcp"]).unwrap();
        assert_eq!(
            PolicyMode::from_flags(default_args.allow_mutating, default_args.dry_run_only),
            PolicyMode::ReadOnlyOnly
        );

        let allow_args = Args::try_parse_from(["forensics2rust-mcp", "--allow-mutating"]).unwrap();
        assert_eq!(
            PolicyMode::from_flags(allow_args.allow_mutating, allow_args.dry_run_only),
            PolicyMode::AllowMutating
        );

        let dry_args = Args::try_parse_from(["forensics2rust-mcp", "--allow-mutating", "--dry-run-only"]).unwrap();
        assert_eq!(
            PolicyMode::from_flags(dry_args.allow_mutating, dry_args.dry_run_only),
            PolicyMode::DryRunOnly
        );

        let offline_args = Args::try_parse_from(["forensics2rust-mcp", "--offline", "/tmp/case", "--tools"]).unwrap();
        assert!(offline_args.tools);
        assert_eq!(offline_args.source, Some(PathBuf::from("/tmp/case")));
    }
}
