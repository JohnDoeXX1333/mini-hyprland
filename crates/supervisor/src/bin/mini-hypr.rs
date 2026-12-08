//! Trusted `mini-hypr` command line and daemon.

fn main() -> std::process::ExitCode {
    mini_hypr_supervisor::cli::main()
}
