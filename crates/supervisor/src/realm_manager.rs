//! Up to four realms: the state registry plus each realm's live runtime.
//!
//! Every state change goes through [`RealmRegistry`], so callers get its
//! exact [`ProtocolError`]s. Lock order is registry, then runtimes; neither
//! lock is held while a realm starts, stops or forwards a request.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

use crate::capture::CaptureResult;
use crate::hypr_ipc::{NestedCommand, Query};
use crate::protocol::{
    ExecRequest, ExecResult, KeyChord, LaunchRequest, MouseButton, ProtocolError, RealmId,
    RealmOptions, RealmState, RealmSummary, WindowInfo,
};
use crate::realm_registry::RealmRegistry;
use crate::realm_runtime::{
    Backend, Phase, RealmRuntime, RealmSpec, StartFailure, check_features, internal,
};

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

type Runtimes<B> = BTreeMap<RealmId, Arc<RealmRuntime<B>>>;

pub struct RealmManager<B: Backend> {
    backend: Arc<B>,
    registry: Mutex<RealmRegistry>,
    runtimes: Mutex<Runtimes<B>>,
}

impl<B: Backend> RealmManager<B> {
    pub fn new(backend: B) -> Self {
        Self {
            backend: Arc::new(backend),
            registry: Mutex::new(RealmRegistry::new()),
            runtimes: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }

    pub fn status(&self, realm: &RealmId) -> Result<RealmSummary, ProtocolError> {
        lock(&self.registry).status(realm)
    }

    pub fn list(&self) -> Vec<RealmSummary> {
        lock(&self.registry).list()
    }

    /// Creates and starts a realm, returning once it is `ready` or has
    /// failed and been cleaned up. A `stop` that arrives meanwhile cancels
    /// the start; this call then reports the realm as not ready.
    pub fn create(
        &self,
        realm: RealmId,
        options: RealmOptions,
        workspace: &Path,
    ) -> Result<RealmSummary, ProtocolError> {
        let runtime = {
            let mut registry = lock(&self.registry);
            // Options, duplicate and limit errors come first, exactly as the
            // registry reports them, before any host state is touched.
            registry.clone().create(realm.clone(), options)?;
            check_features(&options)?;
            let workspace = self.backend.resolve_workspace(workspace)?;
            registry.create(realm.clone(), options)?;
            let spec = RealmSpec {
                realm: realm.clone(),
                options,
                workspace,
            };
            let runtime = Arc::new(RealmRuntime::new(self.backend.clone(), spec));
            lock(&self.runtimes).insert(realm.clone(), runtime.clone());
            runtime
        };

        let on_phase = |phase: Phase| {
            let mut registry = lock(&self.registry);
            match phase {
                Phase::Starting => registry.transition(&realm, RealmState::Starting).map(drop),
                Phase::CleaningUp => {
                    if registry.status(&realm)?.state != RealmState::Stopping {
                        registry.transition(&realm, RealmState::CleaningUp)?;
                    }
                    Ok(())
                }
            }
        };
        let started = runtime.start(&on_phase);
        let result = match started {
            Ok(()) => {
                let ready = lock(&self.registry).transition(&realm, RealmState::Ready);
                match ready {
                    Ok(summary) => Ok(summary),
                    // A stop arrived after the last cancel check.
                    Err(_) => {
                        let teardown = runtime.teardown(true);
                        let summary = self.finish_stop(&runtime, teardown).ok();
                        Err(not_ready(&realm, summary))
                    }
                }
            }
            Err(StartFailure { error, teardown }) => {
                let mut registry = lock(&self.registry);
                let state = registry.status(&realm).map(|s| s.state);
                if state == Ok(RealmState::Stopping) {
                    drop(registry);
                    let summary = self.finish_stop(&runtime, teardown).ok();
                    Err(not_ready(&realm, summary))
                } else {
                    if let Err(teardown) = &teardown {
                        eprintln!("mini-hypr: realm {realm} cleanup: {teardown}");
                    }
                    if state == Ok(RealmState::Preparing) {
                        let _ = registry.transition(&realm, RealmState::CleaningUp);
                    }
                    let _ = registry.transition(&realm, RealmState::Failed);
                    self.forget(&runtime);
                    Err(error)
                }
            }
        };
        runtime.mark_finished();
        result
    }

    /// Records the end of a stop: `stopped` when teardown proved everything
    /// gone, otherwise `cleaning_up` then `failed`.
    fn finish_stop(
        &self,
        runtime: &Arc<RealmRuntime<B>>,
        teardown: Result<(), String>,
    ) -> Result<RealmSummary, ProtocolError> {
        let realm = &runtime.spec().realm;
        let mut registry = lock(&self.registry);
        let result = match teardown {
            Ok(()) => registry.transition(realm, RealmState::Stopped),
            Err(err) => {
                registry.transition(realm, RealmState::CleaningUp)?;
                registry.transition(realm, RealmState::Failed)?;
                Err(internal(format!(
                    "realm {realm} did not stop cleanly: {err}"
                )))
            }
        };
        self.forget(runtime);
        result
    }

    fn forget(&self, runtime: &Arc<RealmRuntime<B>>) {
        let mut runtimes = lock(&self.runtimes);
        let realm = &runtime.spec().realm;
        if runtimes.get(realm).is_some_and(|r| Arc::ptr_eq(r, runtime)) {
            runtimes.remove(realm);
        }
    }

    fn runtime(&self, realm: &RealmId) -> Result<Arc<RealmRuntime<B>>, ProtocolError> {
        lock(&self.runtimes)
            .get(realm)
            .cloned()
            .ok_or_else(|| internal(format!("realm {realm} has no runtime")))
    }

    /// Stops a realm: realm-init first, then its scope, display listener,
    /// compositor and owned root.
    pub fn stop(&self, realm: &RealmId) -> Result<RealmSummary, ProtocolError> {
        let (prior, runtime) = {
            let mut registry = lock(&self.registry);
            let prior = registry.status(realm)?.state;
            registry.transition(realm, RealmState::Stopping)?;
            (prior, self.runtime(realm)?)
        };
        match prior {
            RealmState::Preparing | RealmState::Starting => {
                runtime.cancel();
                runtime.wait_finished();
                let summary = self.status(realm)?;
                if summary.state == RealmState::Stopped {
                    Ok(summary)
                } else {
                    Err(internal(format!(
                        "realm {realm} ended {} while stopping",
                        summary.state
                    )))
                }
            }
            _ => {
                let teardown = runtime.teardown(true);
                self.finish_stop(&runtime, teardown)
            }
        }
    }

    /// Stops every live realm, returning the first error.
    pub fn stop_all(&self) -> Result<(), ProtocolError> {
        let live: Vec<RealmId> = self
            .list()
            .into_iter()
            .filter(|s| !s.state.is_terminal() && s.state != RealmState::Stopping)
            .map(|s| s.id)
            .collect();
        let mut first = None;
        for realm in live {
            if let Err(err) = self.stop(&realm) {
                first.get_or_insert(err);
            }
        }
        first.map_or(Ok(()), Err)
    }

    /// Blocks agent requests and input without stopping any process.
    pub fn pause(&self, realm: &RealmId) -> Result<RealmSummary, ProtocolError> {
        lock(&self.registry).pause(realm)
    }

    /// Hands the realm to the host user; agent requests stay blocked.
    pub fn takeover(&self, realm: &RealmId) -> Result<RealmSummary, ProtocolError> {
        lock(&self.registry).takeover(realm)
    }

    pub fn resume(&self, realm: &RealmId) -> Result<RealmSummary, ProtocolError> {
        lock(&self.registry).resume(realm)
    }

    fn ready_runtime(&self, realm: &RealmId) -> Result<Arc<RealmRuntime<B>>, ProtocolError> {
        let registry = lock(&self.registry);
        registry.ensure_ready(realm)?;
        self.runtime(realm)
    }

    fn live_runtime(&self, realm: &RealmId) -> Result<Arc<RealmRuntime<B>>, ProtocolError> {
        let registry = lock(&self.registry);
        let summary = registry.status(realm)?;
        if matches!(summary.state, RealmState::Ready | RealmState::Paused) {
            self.runtime(realm)
        } else {
            Err(ProtocolError::RealmNotReady {
                realm: realm.clone(),
                state: summary.state,
            })
        }
    }

    pub fn exec(&self, realm: &RealmId, exec: &ExecRequest) -> Result<ExecResult, ProtocolError> {
        exec.validate()
            .map_err(|detail| ProtocolError::InvalidRequest { detail })?;
        self.ready_runtime(realm)?.exec(exec)
    }

    /// Returns the launched process id inside the sandbox.
    pub fn launch(&self, realm: &RealmId, launch: &LaunchRequest) -> Result<u32, ProtocolError> {
        launch
            .validate()
            .map_err(|detail| ProtocolError::InvalidRequest { detail })?;
        self.ready_runtime(realm)?.launch(launch)
    }

    pub fn windows(&self, realm: &RealmId) -> Result<Vec<WindowInfo>, ProtocolError> {
        self.live_runtime(realm)?.windows()
    }

    pub fn capture(&self, realm: &RealmId) -> Result<CaptureResult, ProtocolError> {
        self.live_runtime(realm)?.capture()
    }

    pub fn click(
        &self,
        realm: &RealmId,
        x: u32,
        y: u32,
        button: MouseButton,
    ) -> Result<(), ProtocolError> {
        self.ready_runtime(realm)?.click(x, y, button)
    }

    pub fn type_text(&self, realm: &RealmId, text: &str) -> Result<(), ProtocolError> {
        self.ready_runtime(realm)?.type_text(text)
    }

    pub fn press_key(&self, realm: &RealmId, chord: &KeyChord) -> Result<(), ProtocolError> {
        chord
            .validate()
            .map_err(|detail| ProtocolError::InvalidRequest { detail })?;
        self.ready_runtime(realm)?.press_key(chord)
    }

    pub fn ctl_query(
        &self,
        realm: &RealmId,
        query: Query,
    ) -> Result<serde_json::Value, ProtocolError> {
        self.live_runtime(realm)?.ctl_query(query)
    }

    pub fn ctl_command(
        &self,
        realm: &RealmId,
        command: &NestedCommand,
    ) -> Result<String, ProtocolError> {
        self.ready_runtime(realm)?.ctl_command(command)
    }

    /// Enables or disables the host-facing `WAYLAND-1` mirror window.
    /// Enabling peek enters `takeover` (if currently `ready`) so synthetic
    /// agent input cannot fight the human user. Disabling peek optionally
    /// resumes the realm if it was paused.
    pub fn peek(
        &self,
        realm: &RealmId,
        enable: bool,
        resume_on_off: bool,
    ) -> Result<RealmSummary, ProtocolError> {
        let runtime = self.live_runtime(realm)?;
        if enable {
            let mut registry = lock(&self.registry);
            if registry.status(realm)?.state == RealmState::Ready {
                registry.takeover(realm)?;
            }
            drop(registry);
            runtime.set_peek(true)?;
            self.status(realm)
        } else {
            runtime.set_peek(false)?;
            let mut registry = lock(&self.registry);
            if resume_on_off && registry.status(realm)?.state == RealmState::Paused {
                registry.resume(realm)?;
            }
            registry.status(realm)
        }
    }
}

impl<B: Backend> Drop for RealmManager<B> {
    fn drop(&mut self) {
        if let Err(err) = self.stop_all() {
            eprintln!("mini-hypr: stopping realms: {err}");
        }
    }
}

fn not_ready(realm: &RealmId, summary: Option<RealmSummary>) -> ProtocolError {
    ProtocolError::RealmNotReady {
        realm: realm.clone(),
        state: summary.map_or(RealmState::Failed, |s| s.state),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{DisplayMode, ResourceLimits};
    use crate::realm_runtime::tests::{FakeBackend, Shared};
    use crate::realm_runtime::{StepError, feature_unavailable};
    use std::path::PathBuf;
    use std::sync::mpsc;
    use std::thread;

    fn id(name: &str) -> RealmId {
        RealmId::new(name).unwrap()
    }

    fn manager() -> (Arc<FakeBackend>, RealmManager<Shared>) {
        let fake = Arc::new(FakeBackend::default());
        (fake.clone(), RealmManager::new(Shared(fake)))
    }

    fn create(m: &RealmManager<Shared>, name: &str) -> Result<RealmSummary, ProtocolError> {
        m.create(id(name), RealmOptions::default(), Path::new("/ws"))
    }

    fn state(m: &RealmManager<Shared>, name: &str) -> RealmState {
        m.status(&id(name)).unwrap().state
    }

    const START: [&str; 5] = [
        "prepare",
        "start_compositor",
        "filter_display",
        "start_sandbox",
        "connect_init",
    ];

    #[test]
    fn create_starts_every_component_and_is_ready() {
        let (fake, m) = manager();
        let summary = create(&m, "dev").unwrap();
        assert_eq!(summary.state, RealmState::Ready);
        assert!(!summary.input_blocked);
        assert_eq!(fake.log(), START);
        let runtime = m.runtime(&id("dev")).unwrap();
        assert_eq!(runtime.spec().workspace, PathBuf::from("/ws/canonical"));
        assert_eq!(m.list(), vec![summary]);
    }

    #[test]
    fn create_errors_are_exact_and_leave_no_state() {
        let (fake, m) = manager();
        let bad = RealmOptions {
            limits: ResourceLimits {
                cpu_percent: 0,
                ..ResourceLimits::default()
            },
            ..RealmOptions::default()
        };
        assert_eq!(
            m.create(id("dev"), bad, Path::new("/ws")),
            Err(ProtocolError::InvalidRequest {
                detail: bad.validate().unwrap_err()
            })
        );
        let gpu = RealmOptions {
            gpu: true,
            ..RealmOptions::default()
        };
        assert_eq!(
            m.create(id("dev"), gpu, Path::new("/ws")),
            Err(feature_unavailable("gpu"))
        );
        let x11 = RealmOptions {
            display: DisplayMode::XwaylandExperimental,
            ..RealmOptions::default()
        };
        assert_eq!(
            m.create(id("dev"), x11, Path::new("/ws")),
            Err(feature_unavailable("xwayland_experimental"))
        );
        assert_eq!(
            m.create(id("dev"), RealmOptions::default(), Path::new("/missing")),
            Err(internal(
                "workspace: No such file or directory (os error 2)"
            ))
        );
        assert_eq!(
            m.status(&id("dev")),
            Err(ProtocolError::RealmNotFound { realm: id("dev") })
        );
        assert!(m.list().is_empty());
        assert!(fake.log().is_empty());

        create(&m, "dev").unwrap();
        assert_eq!(
            create(&m, "dev"),
            Err(ProtocolError::RealmAlreadyExists { realm: id("dev") })
        );
        // Invalid options win over the duplicate check.
        assert!(matches!(
            m.create(id("dev"), bad, Path::new("/ws")),
            Err(ProtocolError::InvalidRequest { .. })
        ));
        for name in ["b", "c", "d"] {
            create(&m, name).unwrap();
        }
        assert_eq!(
            create(&m, "e"),
            Err(ProtocolError::RealmLimitReached { max: 4 })
        );
        // The limit wins over a feature or workspace problem.
        assert_eq!(
            m.create(id("e"), gpu, Path::new("/missing")),
            Err(ProtocolError::RealmLimitReached { max: 4 })
        );
        assert_eq!(fake.log().len(), 20);
        m.stop(&id("b")).unwrap();
        create(&m, "e").unwrap();
    }

    #[test]
    fn failed_start_cleans_up_and_records_failed() {
        let (fake, m) = manager();
        lock(&fake.fail_at).insert("start_sandbox", StepError::contained("scope refused"));
        assert_eq!(create(&m, "dev"), Err(internal("scope refused")));
        assert_eq!(state(&m, "dev"), RealmState::Failed);
        assert_eq!(
            &fake.log()[4..],
            ["revoke_display", "stop_compositor", "remove_root"]
        );
        assert!(m.runtime(&id("dev")).is_err());
        assert_eq!(
            m.stop(&id("dev")),
            Err(ProtocolError::InvalidTransition {
                from: RealmState::Failed,
                to: RealmState::Stopping
            })
        );
        // A failed realm can be created again.
        lock(&fake.fail_at).clear();
        assert_eq!(create(&m, "dev").unwrap().state, RealmState::Ready);
    }

    #[test]
    fn failure_in_prepare_and_uncontained_failures_end_failed() {
        let (fake, m) = manager();
        lock(&fake.fail_at).insert("prepare", StepError::contained("no gpu"));
        assert_eq!(create(&m, "a"), Err(internal("no gpu")));
        assert_eq!(state(&m, "a"), RealmState::Failed);
        assert_eq!(fake.log(), ["prepare"]);

        lock(&fake.fail_at).clear();
        lock(&fake.fail_at).insert("connect_init", StepError::uncontained("peer escaped"));
        assert_eq!(create(&m, "b"), Err(internal("peer escaped")));
        assert_eq!(state(&m, "b"), RealmState::Failed);
        assert!(!fake.log().contains(&"remove_root".to_owned()));
    }

    #[test]
    fn requests_are_gated_by_state() {
        let (fake, m) = manager();
        let dev = id("dev");
        let ls = ExecRequest::new(vec!["ls".into()]);
        assert_eq!(
            m.exec(&dev, &ls),
            Err(ProtocolError::RealmNotFound { realm: dev.clone() })
        );
        let empty = ExecRequest::new(vec![]);
        assert_eq!(
            m.exec(&dev, &empty),
            Err(ProtocolError::InvalidRequest {
                detail: empty.validate().unwrap_err()
            })
        );
        create(&m, "dev").unwrap();
        *lock(&fake.exec_reply) = Some(Ok(ExecResult {
            exit_code: Some(0),
            signal: None,
            stdout: "a\n".into(),
            stderr: String::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            timed_out: false,
            duration_ms: 1,
        }));
        assert_eq!(m.exec(&dev, &ls).unwrap().stdout, "a\n");
        let foot = LaunchRequest {
            argv: vec!["foot".into()],
            cwd: None,
            env: Default::default(),
        };
        assert_eq!(m.launch(&dev, &foot), Ok(42));

        let before = fake.log().len();
        let paused = m.pause(&dev).unwrap();
        assert_eq!(paused.state, RealmState::Paused);
        assert!(paused.input_blocked);
        assert_eq!(
            m.exec(&dev, &ls),
            Err(ProtocolError::InputBlocked { realm: dev.clone() })
        );
        assert_eq!(
            m.launch(&dev, &foot),
            Err(ProtocolError::InputBlocked { realm: dev.clone() })
        );
        assert_eq!(
            m.pause(&dev),
            Err(ProtocolError::InvalidTransition {
                from: RealmState::Paused,
                to: RealmState::Paused
            })
        );
        assert_eq!(m.resume(&dev).unwrap().state, RealmState::Ready);
        assert_eq!(
            m.resume(&dev),
            Err(ProtocolError::InvalidTransition {
                from: RealmState::Ready,
                to: RealmState::Ready
            })
        );
        assert!(m.takeover(&dev).unwrap().input_blocked);
        assert_eq!(
            m.exec(&dev, &ls),
            Err(ProtocolError::InputBlocked { realm: dev.clone() })
        );
        // Host operations never touch processes.
        assert_eq!(fake.log().len(), before);

        m.stop(&dev).unwrap();
        assert_eq!(
            m.exec(&dev, &ls),
            Err(ProtocolError::RealmNotReady {
                realm: dev.clone(),
                state: RealmState::Stopped
            })
        );
        assert_eq!(
            m.takeover(&dev),
            Err(ProtocolError::InvalidTransition {
                from: RealmState::Stopped,
                to: RealmState::Paused
            })
        );
    }

    #[test]
    fn stop_asks_realm_init_first_and_records_stopped() {
        let (fake, m) = manager();
        create(&m, "dev").unwrap();
        m.pause(&id("dev")).unwrap();
        lock(&fake.log).clear();
        let summary = m.stop(&id("dev")).unwrap();
        assert_eq!(summary.state, RealmState::Stopped);
        assert_eq!(
            fake.log(),
            [
                "init_stop",
                "stop_sandbox after init",
                "revoke_display",
                "stop_compositor",
                "remove_root"
            ]
        );
        assert!(m.runtime(&id("dev")).is_err());
        assert_eq!(
            m.stop(&id("dev")),
            Err(ProtocolError::InvalidTransition {
                from: RealmState::Stopped,
                to: RealmState::Stopping
            })
        );
        assert_eq!(
            m.stop(&id("other")),
            Err(ProtocolError::RealmNotFound { realm: id("other") })
        );
    }

    #[test]
    fn unproven_stop_records_failed() {
        let (fake, m) = manager();
        create(&m, "dev").unwrap();
        lock(&fake.stop_fail).insert("stop_compositor", "wrapper still alive".into());
        assert_eq!(
            m.stop(&id("dev")),
            Err(internal(
                "realm dev did not stop cleanly: compositor: wrapper still alive; \
                 owned root kept because teardown was not proven"
            ))
        );
        assert_eq!(state(&m, "dev"), RealmState::Failed);
        assert!(!fake.log().contains(&"remove_root".to_owned()));
    }

    #[test]
    fn stop_during_startup_cancels_and_cleans_up() {
        for (step, cleanup) in [
            ("start_compositor", vec!["remove_root"]),
            ("filter_display", vec!["stop_compositor", "remove_root"]),
            (
                "connect_init",
                vec![
                    "stop_sandbox",
                    "revoke_display",
                    "stop_compositor",
                    "remove_root",
                ],
            ),
        ] {
            let (fake, m) = manager();
            let m = Arc::new(m);
            let (tx, rx) = mpsc::channel();
            *lock(&fake.block_at) = Some((step, tx));
            let creator = {
                let m = m.clone();
                thread::spawn(move || create(&m, "dev"))
            };
            rx.recv().unwrap();
            assert_eq!(state(&m, "dev"), RealmState::Starting);
            let dev = id("dev");
            assert_eq!(
                m.exec(&dev, &ExecRequest::new(vec!["ls".into()])),
                Err(ProtocolError::RealmNotReady {
                    realm: dev.clone(),
                    state: RealmState::Starting
                })
            );
            assert_eq!(
                m.pause(&dev),
                Err(ProtocolError::InvalidTransition {
                    from: RealmState::Starting,
                    to: RealmState::Paused
                })
            );
            assert_eq!(m.stop(&dev).unwrap().state, RealmState::Stopped);
            assert_eq!(
                creator.join().unwrap(),
                Err(ProtocolError::RealmNotReady {
                    realm: dev.clone(),
                    state: RealmState::Stopped
                })
            );
            let log = fake.log();
            let at = START.iter().position(|s| *s == step).unwrap();
            assert_eq!(&log[..=at], &START[..=at], "{step}");
            assert_eq!(log[at + 1..], cleanup, "{step}");
            assert!(m.runtime(&dev).is_err());
        }
    }

    #[test]
    fn stop_all_stops_live_realms_only() {
        let (fake, m) = manager();
        create(&m, "a").unwrap();
        create(&m, "b").unwrap();
        m.stop(&id("a")).unwrap();
        lock(&fake.log).clear();
        m.stop_all().unwrap();
        assert_eq!(state(&m, "a"), RealmState::Stopped);
        assert_eq!(state(&m, "b"), RealmState::Stopped);
        assert_eq!(fake.log()[0], "init_stop");
        assert_eq!(fake.log().len(), 5);
    }

    #[test]
    fn dropping_the_manager_stops_realms() {
        let (fake, m) = manager();
        create(&m, "a").unwrap();
        drop(m);
        assert_eq!(fake.log().last().unwrap(), "remove_root");
        assert!(fake.log().contains(&"init_stop".to_owned()));
    }
}
