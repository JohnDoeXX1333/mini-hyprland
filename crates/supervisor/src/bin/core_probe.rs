//! Live end-to-end probe of the core realm runtime.
//!
//! Creates one realm through [`RealmManager`] with the production host
//! backend, checks the agent sandbox through `exec`, stops the realm and
//! verifies that nothing it started is left on the host. Prints one JSON
//! report on stdout.
//!
//! Stages:
//! - no arguments: refuses to do anything (exit 2);
//! - `--print-plan [--workspace DIR]`: prints every argv a start would run,
//!   runs nothing and creates nothing;
//! - `--allow-live` with `MINI_HYPR_I_UNDERSTAND_CORE_PROBE=1`: runs the
//!   probe against a fresh private temporary workspace with a software
//!   nested compositor that sees no device nodes;
//! - adding `--nvidia-render-bundle` exposes the user-approved
//!   `/dev/dri/renderD128` plus NVIDIA control, GPU and modeset nodes to the
//!   nested compositor. Live runs select it only when both live gates are
//!   present; with `--print-plan` it only previews that bundle.

use std::collections::BTreeSet;
use std::env;
use std::fs::{self, DirBuilder};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use mini_hypr_supervisor::hypr_ipc::{self, HostSnapshot};
use mini_hypr_supervisor::nested_compositor::{CompositorGpu, hyprland_pids};
use mini_hypr_supervisor::protocol::{
    ExecRequest, ExecResult, ProtocolError, RealmId, RealmOptions, RealmState,
};
use mini_hypr_supervisor::realm_manager::RealmManager;
use mini_hypr_supervisor::realm_runtime::{HostBackend, HostConfig, RealmSpec};
use mini_hypr_supervisor::resource_scope::ScopePlan;
use mini_hypr_supervisor::scope_process::{
    HostSystemd, ScopeUnit, Systemctl, SystemctlOp, parse_show, systemctl_argv,
};
use serde_json::{Value, json};

const LIVE_ENV: &str = "MINI_HYPR_I_UNDERSTAND_CORE_PROBE";
const REALM: &str = "coreprobe";
const MARKER: &str = "core-probe-marker";
const EXPECTED_ENV: [&str; 6] = [
    "HOME",
    "LANG",
    "PATH",
    "WAYLAND_DISPLAY",
    "XDG_RUNTIME_DIR",
    "XDG_SESSION_TYPE",
];
const OPTIONAL_ENV: &str = "DBUS_SESSION_BUS_ADDRESS";

#[derive(Debug, Default, PartialEq, Eq)]
struct Args {
    print_plan: bool,
    allow_live: bool,
    nvidia_render_bundle: bool,
    workspace: Option<PathBuf>,
}

fn parse_args(raw: &[String]) -> Result<Args, String> {
    let mut args = Args::default();
    let mut iter = raw.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--print-plan" => args.print_plan = true,
            "--allow-live" => args.allow_live = true,
            "--nvidia-render-bundle" => args.nvidia_render_bundle = true,
            "--workspace" => {
                let dir = iter.next().ok_or("--workspace needs a directory")?;
                args.workspace = Some(PathBuf::from(dir));
            }
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    if args.print_plan && args.allow_live {
        return Err("--print-plan and --allow-live are exclusive".into());
    }
    if args.allow_live && args.workspace.is_some() {
        return Err("live runs always use a fresh temporary workspace".into());
    }
    if !args.print_plan && !args.allow_live {
        return Err("refusing to run: use --print-plan, or --allow-live with \
             MINI_HYPR_I_UNDERSTAND_CORE_PROBE=1"
            .into());
    }
    Ok(args)
}

fn live_refusal(args: &Args, confirmation: Option<&str>) -> Option<String> {
    if !args.allow_live {
        return Some("live run needs --allow-live".into());
    }
    if confirmation != Some("1") {
        return Some(format!("live run needs {LIVE_ENV}=1"));
    }
    None
}

/// The compositor GPU mode: software unless the bundle flag is given and,
/// for a live run, both live gates are present too.
fn compositor_gpu(args: &Args, confirmation: Option<&str>) -> CompositorGpu {
    let gated = args.print_plan || live_refusal(args, confirmation).is_none();
    if args.nvidia_render_bundle && gated {
        CompositorGpu::ApprovedNvidiaBundle
    } else {
        CompositorGpu::Software
    }
}

fn emit(value: &Value) {
    println!(
        "{}",
        serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string())
    );
}

fn realm() -> RealmId {
    RealmId::new(REALM).expect("fixed realm id is valid")
}

fn print_plan(args: &Args) -> Result<Value, String> {
    let gpu = compositor_gpu(args, None);
    let config = HostConfig::from_env()?.with_compositor_gpu(gpu);
    let host_runtime = config.runtime_dir().to_string_lossy().into_owned();
    let workspace = args
        .workspace
        .clone()
        .unwrap_or_else(|| env::temp_dir().join("mini-hypr-core-probe-XXXXXX"));
    let spec = RealmSpec {
        realm: realm(),
        options: RealmOptions::default(),
        workspace,
    };
    let backend = HostBackend::new(config);
    let mut plans = serde_json::Map::new();
    for (name, argv) in backend.preview(&spec)? {
        let argv: Vec<String> = argv
            .iter()
            .map(|a| {
                a.to_string_lossy()
                    .replace(&host_runtime, "$XDG_RUNTIME_DIR")
            })
            .collect();
        plans.insert(name.into(), json!(argv));
    }
    Ok(json!({
        "probe": "core",
        "mode": "print_plan",
        "executed": false,
        "realm": REALM,
        "compositor_gpu": gpu.as_str(),
        "live_gpu_opt_in": "--nvidia-render-bundle with --allow-live and MINI_HYPR_I_UNDERSTAND_CORE_PROBE=1",
        "plans": plans,
    }))
}

fn owned_roots(runtime: &Path) -> BTreeSet<String> {
    fs::read_dir(runtime)
        .map(|entries| {
            entries
                .filter_map(|e| e.ok())
                .filter_map(|e| e.file_name().into_string().ok())
                .filter(|n| n.len() == 8 && n.starts_with("mh"))
                .collect()
        })
        .unwrap_or_default()
}

fn temp_workspace() -> Result<PathBuf, String> {
    let dir = env::temp_dir().join(format!("mini-hypr-core-probe-{}", std::process::id()));
    DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .map_err(|e| format!("create temporary workspace: {e}"))?;
    Ok(dir)
}

fn exec(manager: &RealmManager<HostBackend>, argv: &[&str]) -> Result<ExecResult, ProtocolError> {
    let mut request = ExecRequest::new(argv.iter().map(|a| (*a).to_owned()).collect());
    request.timeout_ms = 10_000;
    manager.exec(&realm(), &request)
}

struct Checks {
    results: serde_json::Map<String, Value>,
    pass: bool,
}

impl Checks {
    fn record(&mut self, name: &str, ok: bool, detail: Value) {
        self.pass &= ok;
        self.results
            .insert(name.into(), json!({"ok": ok, "detail": detail}));
    }

    /// Runs `argv` in the realm and records whether `accept` likes it.
    fn exec(
        &mut self,
        manager: &RealmManager<HostBackend>,
        name: &str,
        argv: &[&str],
        accept: impl FnOnce(&ExecResult) -> bool,
    ) -> Option<ExecResult> {
        match exec(manager, argv) {
            Ok(result) => {
                let ok = accept(&result);
                self.record(
                    name,
                    ok,
                    json!({
                        "exit_code": result.exit_code,
                        "stdout": result.stdout.chars().take(512).collect::<String>(),
                        "stderr": result.stderr.chars().take(512).collect::<String>(),
                    }),
                );
                Some(result)
            }
            Err(err) => {
                self.record(name, false, json!(err.to_string()));
                None
            }
        }
    }
}

fn exited_ok(r: &ExecResult) -> bool {
    r.exit_code == Some(0) && !r.timed_out
}

fn sandbox_checks(
    manager: &RealmManager<HostBackend>,
    config: &HostConfig,
    workspace: &Path,
    checks: &mut Checks,
) {
    checks.exec(manager, "env_keys", &["/usr/bin/env"], |r| {
        let keys: BTreeSet<&str> = r
            .stdout
            .lines()
            .filter_map(|l| l.split_once('=').map(|(k, _)| k))
            .collect();
        let expected: BTreeSet<&str> = EXPECTED_ENV.into_iter().collect();
        exited_ok(r)
            && keys.is_superset(&expected)
            && keys
                .iter()
                .all(|k| expected.contains(k) || *k == OPTIONAL_ENV)
    });
    checks.exec(
        manager,
        "pid1_is_realm_init",
        &["/usr/bin/cat", "/proc/1/comm"],
        |r| exited_ok(r) && r.stdout == "realm-init\n",
    );
    checks.exec(manager, "cwd_is_workspace", &["/usr/bin/pwd"], |r| {
        exited_ok(r) && r.stdout == "/workspace\n"
    });
    for (name, path) in [
        ("host_home_hidden", config.home()),
        ("host_runtime_hidden", config.runtime_dir()),
        ("host_wayland_hidden", config.host_wayland()),
    ] {
        let path = path.to_string_lossy().into_owned();
        checks.exec(
            manager,
            name,
            &["/usr/bin/test", "!", "-e", &path],
            exited_ok,
        );
    }
    let host_net = fs::read_link("/proc/self/ns/net")
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    checks.exec(
        manager,
        "network_namespace_private",
        &["/usr/bin/readlink", "/proc/self/ns/net"],
        |r| exited_ok(r) && !host_net.is_empty() && r.stdout.trim() != host_net,
    );
    checks.exec(
        manager,
        "default_route_present",
        &["/usr/bin/cat", "/proc/net/route"],
        |r| {
            exited_ok(r)
                && r.stdout
                    .lines()
                    .skip(1)
                    .any(|l| l.split_whitespace().nth(1) == Some("00000000"))
        },
    );
    let marker = format!("/workspace/{MARKER}");
    checks.exec(
        manager,
        "workspace_write",
        &["/usr/bin/touch", &marker],
        exited_ok,
    );
    let visible = workspace.join(MARKER).is_file();
    checks.record("workspace_write_visible", visible, json!(null));
}

fn scope_gone(config: &HostConfig) -> Result<bool, String> {
    let plan =
        ScopePlan::new(&realm(), &RealmOptions::default().limits).map_err(|e| e.to_string())?;
    let unit = ScopeUnit::of(&plan).map_err(|e| e.to_string())?;
    let systemd = HostSystemd::new(config.runtime_dir().to_owned());
    let (code, out) = systemd.run(&systemctl_argv(SystemctlOp::Show, &unit))?;
    if code != Some(0) {
        return Err(format!("systemctl show exited {code:?}"));
    }
    Ok(parse_show(&out)?.is_gone())
}

fn live(stop: &Arc<AtomicBool>, gpu: CompositorGpu) -> Result<Value, String> {
    let config = HostConfig::from_env()?.with_compositor_gpu(gpu);
    let signature = env::var("HYPRLAND_INSTANCE_SIGNATURE")
        .map_err(|_| "HYPRLAND_INSTANCE_SIGNATURE is not set")?;
    hypr_ipc::validate_signature(&signature).map_err(|e| e.to_string())?;
    let before = HostSnapshot::capture(config.runtime_dir(), &signature)
        .map_err(|e| format!("host snapshot: {e}"))?;
    let baseline = hyprland_pids();
    let roots_before = owned_roots(config.runtime_dir());
    let workspace = temp_workspace()?;
    let manager = Arc::new(RealmManager::new(HostBackend::new(config.clone())));

    // A signal stops the realm, cancelling a start in progress.
    let done = Arc::new(AtomicBool::new(false));
    let watcher = {
        let (manager, stop, done) = (manager.clone(), stop.clone(), done.clone());
        thread::spawn(move || {
            while !done.load(Ordering::SeqCst) {
                if stop.load(Ordering::SeqCst) {
                    let _ = manager.stop(&realm());
                    return;
                }
                thread::sleep(Duration::from_millis(100));
            }
        })
    };

    let mut checks = Checks {
        results: serde_json::Map::new(),
        pass: true,
    };
    let created = manager.create(realm(), RealmOptions::default(), &workspace);
    checks.record(
        "create_ready",
        created.as_ref().is_ok_and(|s| s.state == RealmState::Ready),
        json!(
            created
                .as_ref()
                .map_err(|e| e.to_string())
                .map(|s| s.state.to_string())
        ),
    );
    if created.is_ok() {
        sandbox_checks(&manager, &config, &workspace, &mut checks);
        let stopped = manager.stop(&realm());
        checks.record(
            "stop_stopped",
            stopped.is_ok(),
            json!(
                stopped
                    .map_err(|e| e.to_string())
                    .map(|s| s.state.to_string())
            ),
        );
    }
    done.store(true, Ordering::SeqCst);
    let _ = watcher.join();
    let final_state = manager.status(&realm()).map(|s| s.state.to_string());
    checks.record(
        "final_state",
        final_state.as_deref() == Ok("stopped"),
        json!(final_state.map_err(|e| e.to_string())),
    );

    match scope_gone(&config) {
        Ok(gone) => checks.record("scope_gone", gone, json!(null)),
        Err(err) => checks.record("scope_gone", false, json!(err)),
    }
    let after_pids = hyprland_pids();
    checks.record(
        "hyprland_pids_match_baseline",
        after_pids == baseline,
        json!({"before": baseline.len(), "after": after_pids.len()}),
    );
    let roots_after = owned_roots(config.runtime_dir());
    let left: Vec<&String> = roots_after.difference(&roots_before).collect();
    checks.record("owned_root_removed", left.is_empty(), json!(left));
    match HostSnapshot::capture(config.runtime_dir(), &signature) {
        Ok(after) => {
            let diff = hypr_ipc::compare(&before, &after);
            checks.record("host_unchanged", diff.is_empty(), json!(diff));
        }
        Err(err) => checks.record("host_unchanged", false, json!(err.to_string())),
    }

    let cleanup = fs::remove_file(workspace.join(MARKER))
        .or_else(|e| match e.kind() {
            std::io::ErrorKind::NotFound => Ok(()),
            _ => Err(e),
        })
        .and_then(|()| fs::remove_dir(&workspace));
    checks.record(
        "workspace_cleanup",
        cleanup.is_ok(),
        json!(cleanup.err().map(|e| e.to_string())),
    );
    Ok(json!({
        "probe": "core",
        "executed": true,
        "pass": checks.pass,
        "interrupted": stop.load(Ordering::SeqCst),
        "compositor_gpu": gpu.as_str(),
        "checks": checks.results,
    }))
}

fn main() -> ExitCode {
    let raw: Vec<String> = env::args().skip(1).collect();
    let args = match parse_args(&raw) {
        Ok(args) => args,
        Err(err) => {
            emit(&json!({"probe": "core", "pass": false, "executed": false, "error": err}));
            return ExitCode::from(2);
        }
    };
    if args.print_plan {
        return match print_plan(&args) {
            Ok(plan) => {
                emit(&plan);
                ExitCode::SUCCESS
            }
            Err(err) => {
                emit(
                    &json!({"probe": "core", "mode": "print_plan", "executed": false, "error": err}),
                );
                ExitCode::FAILURE
            }
        };
    }
    let confirmation = env::var(LIVE_ENV).ok();
    if let Some(refusal) = live_refusal(&args, confirmation.as_deref()) {
        emit(&json!({"probe": "core", "pass": false, "executed": false, "error": refusal}));
        return ExitCode::from(2);
    }

    let stop = Arc::new(AtomicBool::new(false));
    for signal in [
        signal_hook::consts::SIGINT,
        signal_hook::consts::SIGTERM,
        signal_hook::consts::SIGHUP,
        signal_hook::consts::SIGQUIT,
    ] {
        if let Err(err) = signal_hook::flag::register(signal, Arc::clone(&stop)) {
            emit(
                &json!({"probe": "core", "pass": false, "executed": false, "error": format!("signal handler: {err}")}),
            );
            return ExitCode::FAILURE;
        }
    }
    match live(&stop, compositor_gpu(&args, confirmation.as_deref())) {
        Ok(report) => {
            let pass = report["pass"] == json!(true);
            emit(&report);
            if pass {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(err) => {
            emit(&json!({"probe": "core", "pass": false, "executed": false, "error": err}));
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Result<Args, String> {
        parse_args(&list.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>())
    }

    #[test]
    fn default_runs_nothing() {
        assert!(args(&[]).unwrap_err().starts_with("refusing to run"));
        assert!(args(&["--workspace", "/tmp"]).is_err());
        assert!(args(&["--bogus"]).is_err());
        assert!(args(&["--print-plan", "--allow-live"]).is_err());
        assert!(args(&["--allow-live", "--workspace", "/tmp"]).is_err());
        assert!(args(&["--print-plan", "--workspace"]).is_err());
    }

    #[test]
    fn plan_and_live_flags() {
        assert_eq!(
            args(&["--print-plan", "--workspace", "/w"]),
            Ok(Args {
                print_plan: true,
                allow_live: false,
                nvidia_render_bundle: false,
                workspace: Some("/w".into())
            })
        );
        let live = args(&["--allow-live"]).unwrap();
        assert_eq!(
            live_refusal(&live, None),
            Some(format!("live run needs {LIVE_ENV}=1"))
        );
        assert_eq!(
            live_refusal(&live, Some("yes")),
            Some(format!("live run needs {LIVE_ENV}=1"))
        );
        assert_eq!(live_refusal(&live, Some("1")), None);
        let plan = args(&["--print-plan"]).unwrap();
        assert_eq!(
            live_refusal(&plan, Some("1")),
            Some("live run needs --allow-live".into())
        );
    }

    #[test]
    fn nvidia_bundle_needs_the_flag_and_both_live_gates() {
        let software = CompositorGpu::Software;
        let nvidia = CompositorGpu::ApprovedNvidiaBundle;
        let live = args(&["--allow-live"]).unwrap();
        assert_eq!(compositor_gpu(&live, Some("1")), software);
        let flagged = args(&["--allow-live", "--nvidia-render-bundle"]).unwrap();
        assert_eq!(compositor_gpu(&flagged, None), software);
        assert_eq!(compositor_gpu(&flagged, Some("0")), software);
        assert_eq!(compositor_gpu(&flagged, Some("1")), nvidia);
        // The flag alone never runs anything.
        assert!(args(&["--nvidia-render-bundle"]).is_err());
        let unconfirmed_env = Args {
            allow_live: false,
            nvidia_render_bundle: true,
            ..Args::default()
        };
        assert_eq!(compositor_gpu(&unconfirmed_env, Some("1")), software);
        // Plans default to software and only preview the bundle on request.
        let plan = args(&["--print-plan"]).unwrap();
        assert_eq!(compositor_gpu(&plan, None), software);
        let plan = args(&["--print-plan", "--nvidia-render-bundle"]).unwrap();
        assert_eq!(compositor_gpu(&plan, None), nvidia);
    }

    #[test]
    fn owned_root_names() {
        let dir = env::temp_dir().join(format!("cp-roots-{}", std::process::id()));
        fs::create_dir_all(dir.join("mhabc123")).unwrap();
        fs::create_dir_all(dir.join("mhlonger1")).unwrap();
        fs::create_dir_all(dir.join("xxabc123")).unwrap();
        assert_eq!(owned_roots(&dir), BTreeSet::from(["mhabc123".to_owned()]));
        fs::remove_dir_all(&dir).unwrap();
    }
}
