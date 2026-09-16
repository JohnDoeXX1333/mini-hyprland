//! `realm-init --control DIR`: PID 1 of an agent realm sandbox.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use mini_hypr_realm_init::bus::start_private_bus;
use mini_hypr_realm_init::children::children;
use mini_hypr_realm_init::peer::PeerPolicy;
use mini_hypr_realm_init::policy::Config;
use mini_hypr_realm_init::server::Server;

const USAGE: &str = "usage: realm-init --control DIR";

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let control = match args.as_slice() {
        [flag, dir] if flag == "--control" => PathBuf::from(dir),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    let config = Config::sandbox(control);

    // PID 1 ignores signals without a handler, so install them first.
    let stop = Arc::new(AtomicBool::new(false));
    for signal in [
        signal_hook::consts::SIGTERM,
        signal_hook::consts::SIGINT,
        signal_hook::consts::SIGHUP,
    ] {
        if let Err(err) = signal_hook::flag::register(signal, Arc::clone(&stop)) {
            eprintln!("realm-init: cannot handle signal {signal}: {err}");
            return ExitCode::FAILURE;
        }
    }

    let session_bus = match start_private_bus(&config) {
        Ok(bus) => {
            if bus.is_none() {
                eprintln!("realm-init: dbus-daemon not installed, no session bus");
            }
            bus
        }
        Err(err) => {
            eprintln!("realm-init: private session bus unavailable: {err}");
            None
        }
    };

    // Only the host supervisor, outside this PID namespace, may connect.
    // There is deliberately no way to relax this from the command line.
    let policy = PeerPolicy::host_supervisor();
    let server = match Server::bind(config, session_bus, stop, policy) {
        Ok(server) => server,
        Err(err) => {
            eprintln!("realm-init: cannot bind control socket: {err}");
            children().terminate_all(Duration::from_secs(1));
            return ExitCode::FAILURE;
        }
    };
    match server.run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("realm-init: {err}");
            ExitCode::FAILURE
        }
    }
}
