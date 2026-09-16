//! Blind contract for `mini_hypr_supervisor::realm_registry`.
//!
//! Written from docs/SPEC.md (D7, section 4), docs/PROTOCOL.md and
//! tests/acceptance/README.md before the module existed. The registry is the
//! synchronous state core only: it does no I/O and starts no processes.

use mini_hypr_supervisor::protocol::{
    DisplayMode, MAX_REALMS, ProtocolError, RangeField, RealmId, RealmOptions, RealmState,
    RealmSummary, ResourceLimits, ValidationError,
};
use mini_hypr_supervisor::realm_registry::RealmRegistry;

use RealmState::*;

fn id(s: &str) -> RealmId {
    RealmId::new(s).unwrap()
}

fn summary(realm: &str, state: RealmState, input_blocked: bool) -> RealmSummary {
    RealmSummary {
        id: id(realm),
        state,
        options: RealmOptions::default(),
        input_blocked,
    }
}

fn not_found(realm: &str) -> ProtocolError {
    ProtocolError::RealmNotFound { realm: id(realm) }
}

fn invalid(from: RealmState, to: RealmState) -> ProtocolError {
    ProtocolError::InvalidTransition { from, to }
}

/// Drive a fresh realm to `state` along the permitted path.
fn registry_with(realm: &str, state: RealmState) -> RealmRegistry {
    let mut reg = RealmRegistry::new();
    reg.create(id(realm), RealmOptions::default()).unwrap();
    let path: &[RealmState] = match state {
        Preparing => &[],
        Starting => &[Starting],
        Ready => &[Starting, Ready],
        Paused => &[Starting, Ready, Paused],
        Stopping => &[Starting, Ready, Stopping],
        Stopped => &[Starting, Ready, Stopping, Stopped],
        CleaningUp => &[Starting, CleaningUp],
        Failed => &[Starting, CleaningUp, Failed],
    };
    for &to in path {
        reg.transition(&id(realm), to).unwrap();
    }
    assert_eq!(reg.status(&id(realm)).unwrap().state, state);
    reg
}

const PERMITTED: [(RealmState, RealmState); 15] = [
    (Preparing, Starting),
    (Preparing, Stopping),
    (Preparing, CleaningUp),
    (Starting, Ready),
    (Starting, Stopping),
    (Starting, CleaningUp),
    (Ready, Paused),
    (Ready, Stopping),
    (Ready, CleaningUp),
    (Paused, Ready),
    (Paused, Stopping),
    (Paused, CleaningUp),
    (Stopping, Stopped),
    (Stopping, CleaningUp),
    (CleaningUp, Failed),
];

#[test]
fn new_registry_is_empty() {
    let reg = RealmRegistry::new();
    assert_eq!(reg.list(), Vec::<RealmSummary>::new());
    assert_eq!(reg.status(&id("dev")).unwrap_err(), not_found("dev"));
}

#[test]
fn create_starts_in_preparing_with_given_options() {
    let mut reg = RealmRegistry::new();
    let options = RealmOptions {
        display: DisplayMode::Wayland,
        gpu: false,
        limits: ResourceLimits {
            cpu_percent: 100,
            memory_mib: 1024,
            pids_max: 128,
        },
        ..RealmOptions::default()
    };
    let created = reg.create(id("dev"), options).unwrap();
    let expected = RealmSummary {
        id: id("dev"),
        state: Preparing,
        options,
        input_blocked: false,
    };
    assert_eq!(created, expected);
    assert_eq!(reg.status(&id("dev")).unwrap(), expected);
    assert_eq!(reg.list(), vec![expected]);
}

#[test]
fn create_rejects_invalid_options_before_other_checks() {
    let mut reg = registry_with("dev", Ready);
    let bad = RealmOptions {
        limits: ResourceLimits {
            memory_mib: 100,
            ..ResourceLimits::default()
        },
        ..RealmOptions::default()
    };
    assert_eq!(
        reg.create(id("dev"), bad).unwrap_err(),
        ProtocolError::InvalidRequest {
            detail: ValidationError::OutOfRange {
                field: RangeField::MemoryMib,
                min: 256,
                max: 16384,
                actual: 100,
            }
        }
    );
    assert_eq!(reg.list(), vec![summary("dev", Ready, false)]);
}

#[test]
fn duplicate_live_realm_is_rejected_and_unchanged() {
    for state in [Preparing, Starting, Ready, Paused, Stopping, CleaningUp] {
        let mut reg = registry_with("dev", state);
        let before = reg.list();
        assert_eq!(
            reg.create(id("dev"), RealmOptions::default()).unwrap_err(),
            ProtocolError::RealmAlreadyExists { realm: id("dev") },
            "{state:?}"
        );
        assert_eq!(reg.list(), before);
    }
}

#[test]
fn terminal_realm_is_replaced_by_create() {
    for state in [Stopped, Failed] {
        let mut reg = registry_with("dev", state);
        let created = reg.create(id("dev"), RealmOptions::default()).unwrap();
        assert_eq!(created, summary("dev", Preparing, false));
        assert_eq!(reg.list(), vec![summary("dev", Preparing, false)]);
    }
}

#[test]
fn at_most_four_non_terminal_realms() {
    assert_eq!(MAX_REALMS, 4);
    let mut reg = RealmRegistry::new();
    for name in ["a", "b", "c", "d"] {
        reg.create(id(name), RealmOptions::default()).unwrap();
    }
    assert_eq!(
        reg.create(id("e"), RealmOptions::default()).unwrap_err(),
        ProtocolError::RealmLimitReached { max: 4 }
    );
    assert_eq!(reg.status(&id("e")).unwrap_err(), not_found("e"));
    // Duplicate is reported before the limit.
    assert_eq!(
        reg.create(id("a"), RealmOptions::default()).unwrap_err(),
        ProtocolError::RealmAlreadyExists { realm: id("a") }
    );
    assert_eq!(reg.list().len(), 4);
}

#[test]
fn terminal_realms_do_not_count_toward_limit_and_are_retained() {
    let mut reg = RealmRegistry::new();
    for name in ["a", "b", "c", "d"] {
        reg.create(id(name), RealmOptions::default()).unwrap();
    }
    reg.transition(&id("b"), Stopping).unwrap();
    reg.transition(&id("b"), Stopped).unwrap();
    reg.transition(&id("d"), CleaningUp).unwrap();
    reg.transition(&id("d"), Failed).unwrap();

    reg.create(id("e"), RealmOptions::default()).unwrap();
    reg.create(id("f"), RealmOptions::default()).unwrap();
    assert_eq!(
        reg.create(id("g"), RealmOptions::default()).unwrap_err(),
        ProtocolError::RealmLimitReached { max: 4 }
    );
    // Stopping and cleaning_up still count.
    reg.transition(&id("a"), Stopping).unwrap();
    reg.transition(&id("c"), CleaningUp).unwrap();
    assert_eq!(
        reg.create(id("g"), RealmOptions::default()).unwrap_err(),
        ProtocolError::RealmLimitReached { max: 4 }
    );

    assert_eq!(
        reg.list(),
        vec![
            summary("a", Stopping, false),
            summary("b", Stopped, false),
            summary("c", CleaningUp, false),
            summary("d", Failed, false),
            summary("e", Preparing, false),
            summary("f", Preparing, false),
        ]
    );
    assert_eq!(reg.status(&id("b")).unwrap(), summary("b", Stopped, false));
    assert_eq!(reg.status(&id("d")).unwrap(), summary("d", Failed, false));
}

#[test]
fn list_is_sorted_by_id() {
    let mut reg = RealmRegistry::new();
    for name in ["zeta", "alpha", "m-1", "beta"] {
        reg.create(id(name), RealmOptions::default()).unwrap();
    }
    let ids: Vec<String> = reg.list().into_iter().map(|s| s.id.to_string()).collect();
    assert_eq!(ids, ["alpha", "beta", "m-1", "zeta"]);
}

#[test]
fn transition_table_is_exact() {
    for from in RealmState::ALL {
        for to in RealmState::ALL {
            let mut reg = registry_with("dev", from);
            let result = reg.transition(&id("dev"), to);
            if PERMITTED.contains(&(from, to)) {
                assert_eq!(
                    result.unwrap(),
                    summary("dev", to, to == Paused),
                    "{from:?} -> {to:?}"
                );
                assert_eq!(reg.status(&id("dev")).unwrap().state, to);
            } else {
                assert_eq!(result.unwrap_err(), invalid(from, to), "{from:?} -> {to:?}");
                assert_eq!(
                    reg.status(&id("dev")).unwrap(),
                    summary("dev", from, from == Paused),
                    "state changed on rejected {from:?} -> {to:?}"
                );
            }
        }
    }
}

#[test]
fn operations_on_unknown_realm_are_not_found() {
    let mut reg = registry_with("dev", Ready);
    let ghost = id("ghost");
    assert_eq!(reg.status(&ghost).unwrap_err(), not_found("ghost"));
    assert_eq!(
        reg.transition(&ghost, Stopping).unwrap_err(),
        not_found("ghost")
    );
    assert_eq!(reg.pause(&ghost).unwrap_err(), not_found("ghost"));
    assert_eq!(reg.takeover(&ghost).unwrap_err(), not_found("ghost"));
    assert_eq!(reg.resume(&ghost).unwrap_err(), not_found("ghost"));
    assert_eq!(reg.ensure_ready(&ghost).unwrap_err(), not_found("ghost"));
    assert_eq!(reg.list(), vec![summary("dev", Ready, false)]);
}

#[test]
fn only_ready_accepts_work() {
    for state in RealmState::ALL {
        let reg = registry_with("dev", state);
        let result = reg.ensure_ready(&id("dev"));
        match state {
            Ready => assert_eq!(result, Ok(())),
            Paused => assert_eq!(
                result.unwrap_err(),
                ProtocolError::InputBlocked { realm: id("dev") }
            ),
            other => assert_eq!(
                result.unwrap_err(),
                ProtocolError::RealmNotReady {
                    realm: id("dev"),
                    state: other
                },
                "{other:?}"
            ),
        }
    }
}

#[test]
fn pause_and_takeover_block_input_until_resume() {
    type HostOp = fn(&mut RealmRegistry, &RealmId) -> Result<RealmSummary, ProtocolError>;
    let ops: [(&str, HostOp); 2] = [
        ("pause", RealmRegistry::pause),
        ("takeover", RealmRegistry::takeover),
    ];
    for (name, op) in ops {
        let mut reg = registry_with("dev", Ready);
        let dev = id("dev");
        assert_eq!(
            op(&mut reg, &dev).unwrap(),
            summary("dev", Paused, true),
            "{name}"
        );
        assert_eq!(reg.status(&dev).unwrap(), summary("dev", Paused, true));
        assert_eq!(
            reg.ensure_ready(&dev).unwrap_err(),
            ProtocolError::InputBlocked { realm: dev.clone() }
        );
        // Repeating the host op is an invalid paused -> paused transition.
        assert_eq!(
            op(&mut reg, &dev).unwrap_err(),
            invalid(Paused, Paused),
            "{name}"
        );
        assert_eq!(
            reg.pause(&dev).unwrap_err(),
            invalid(Paused, Paused),
            "{name}"
        );
        assert_eq!(
            reg.takeover(&dev).unwrap_err(),
            invalid(Paused, Paused),
            "{name}"
        );

        assert_eq!(reg.resume(&dev).unwrap(), summary("dev", Ready, false));
        assert_eq!(reg.ensure_ready(&dev), Ok(()));
        assert_eq!(reg.resume(&dev).unwrap_err(), invalid(Ready, Ready));
    }
}

#[test]
fn host_ops_outside_ready_or_paused_are_invalid_transitions() {
    for state in [Preparing, Starting, Stopping, Stopped, CleaningUp, Failed] {
        let mut reg = registry_with("dev", state);
        let dev = id("dev");
        assert_eq!(reg.pause(&dev).unwrap_err(), invalid(state, Paused));
        assert_eq!(reg.takeover(&dev).unwrap_err(), invalid(state, Paused));
        assert_eq!(reg.resume(&dev).unwrap_err(), invalid(state, Ready));
        assert_eq!(reg.status(&dev).unwrap(), summary("dev", state, false));
    }
}

#[test]
fn stopped_realm_stays_visible_and_refuses_everything() {
    let mut reg = registry_with("dev", Ready);
    let dev = id("dev");
    reg.pause(&dev).unwrap();
    assert_eq!(
        reg.transition(&dev, Stopping).unwrap(),
        summary("dev", Stopping, false)
    );
    assert_eq!(
        reg.transition(&dev, Stopped).unwrap(),
        summary("dev", Stopped, false)
    );
    assert_eq!(reg.status(&dev).unwrap(), summary("dev", Stopped, false));
    assert_eq!(
        reg.ensure_ready(&dev).unwrap_err(),
        ProtocolError::RealmNotReady {
            realm: dev.clone(),
            state: Stopped
        }
    );
    assert_eq!(reg.resume(&dev).unwrap_err(), invalid(Stopped, Ready));
    for to in RealmState::ALL {
        assert_eq!(reg.transition(&dev, to).unwrap_err(), invalid(Stopped, to));
    }
}

#[test]
fn failure_goes_through_cleaning_up_and_is_retained() {
    let mut reg = registry_with("dev", Paused);
    let dev = id("dev");
    assert_eq!(
        reg.transition(&dev, Failed).unwrap_err(),
        invalid(Paused, Failed)
    );
    assert_eq!(
        reg.transition(&dev, CleaningUp).unwrap(),
        summary("dev", CleaningUp, false)
    );
    assert_eq!(
        reg.transition(&dev, Failed).unwrap(),
        summary("dev", Failed, false)
    );
    assert_eq!(reg.list(), vec![summary("dev", Failed, false)]);
    for to in RealmState::ALL {
        assert_eq!(reg.transition(&dev, to).unwrap_err(), invalid(Failed, to));
    }
}

#[test]
fn realms_are_independent() {
    let mut reg = RealmRegistry::new();
    reg.create(id("a"), RealmOptions::default()).unwrap();
    reg.create(id("b"), RealmOptions::default()).unwrap();
    reg.transition(&id("a"), Starting).unwrap();
    reg.transition(&id("a"), Ready).unwrap();
    reg.pause(&id("a")).unwrap();
    assert_eq!(
        reg.status(&id("b")).unwrap(),
        summary("b", Preparing, false)
    );
    assert_eq!(
        reg.ensure_ready(&id("b")).unwrap_err(),
        ProtocolError::RealmNotReady {
            realm: id("b"),
            state: Preparing
        }
    );
}

#[test]
fn default_registry_matches_new() {
    assert_eq!(RealmRegistry::default().list(), RealmRegistry::new().list());
}
