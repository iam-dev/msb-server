mod harness;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "msb-proofs", about = "Technical proofs against microsandbox microVMs")]
struct Cli {
    /// Keep sandboxes and stored secrets after the run.
    #[arg(long, global = true)]
    keep: bool,
    /// Path to the fixtures file.
    #[arg(long, global = true)]
    fixtures: Option<std::path::PathBuf>,
    /// Use public hostnames as stand-ins for provider and control hosts.
    #[arg(long, global = true)]
    public_fixtures: bool,
    /// Run supplementary (non-approval) runs.
    #[arg(long, global = true)]
    supplementary: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Check the host for KVM and the microsandbox runtime.
    Preflight,
    /// Run one proof by id.
    Run { id: String },
    /// Run every proof.
    All,
    /// Remove every `proof-*` sandbox under the proof homes.
    Cleanup,
    /// Build the results matrix from stored reports.
    Report,
    /// Run the controlled HTTPS receiver.
    Receiver,
    /// Prepare or remove the host metadata address (privileged).
    #[command(name = "host-net")]
    HostNet {
        #[command(subcommand)]
        action: HostNetAction,
    },
}

#[derive(Subcommand)]
enum HostNetAction {
    Up,
    Down,
}

fn main() {
    let _cli = Cli::parse();
    eprintln!("not implemented");
    std::process::exit(1);
}
