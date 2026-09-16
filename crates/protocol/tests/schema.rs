use std::collections::BTreeMap;

use mini_hypr_protocol::*;
use serde_json::{Value, json};

fn realm(s: &str) -> RealmId {
    RealmId::new(s).unwrap()
}

fn exec(argv: &[&str]) -> ExecRequest {
    ExecRequest::new(argv.iter().map(|s| s.to_string()).collect())
}

fn invalid(detail: ValidationError) -> Result<(), ProtocolError> {
    Err(ProtocolError::InvalidRequest { detail })
}

// --- constants -------------------------------------------------------------

#[test]
fn frozen_constants() {
    assert_eq!(PROTOCOL_VERSION, 1);
    assert_eq!(MAX_REALMS, 4);
    assert_eq!(REALM_ID_MAX_LEN, 32);
    assert_eq!(EXEC_MAX_TIMEOUT_MS, 600_000);
    assert_eq!(EXEC_DEFAULT_TIMEOUT_MS, 30_000);
    assert_eq!(EXEC_MAX_OUTPUT_BYTES, 16_777_216);
    assert_eq!(EXEC_DEFAULT_OUTPUT_BYTES, 1_048_576);
    let mut sorted = RESERVED_ENV_NAMES.to_vec();
    sorted.sort_unstable();
    assert_eq!(sorted, RESERVED_ENV_NAMES);
}

// --- realm id --------------------------------------------------------------

#[test]
fn realm_id_accepts_valid() {
    for ok in ["a", "dev", "web-1", "a1b2", &"a".repeat(32)] {
        assert_eq!(RealmId::new(ok).unwrap().as_str(), ok);
    }
}

#[test]
fn realm_id_rejections_are_exact() {
    let cases = [
        ("", RealmIdError::Empty),
        (&"a".repeat(33) as &str, RealmIdError::TooLong),
        ("1abc", RealmIdError::InvalidStart),
        ("-abc", RealmIdError::InvalidStart),
        ("Abc", RealmIdError::InvalidStart),
        ("a_b", RealmIdError::InvalidChar),
        ("a/b", RealmIdError::InvalidChar),
        ("aB", RealmIdError::InvalidChar),
        ("a.b", RealmIdError::InvalidChar),
        ("ab-", RealmIdError::TrailingHyphen),
        ("a--b", RealmIdError::ConsecutiveHyphens),
    ];
    for (input, expected) in cases {
        assert_eq!(RealmId::new(input), Err(expected), "input {input:?}");
    }
    // Multibyte: 11 chars but 33 bytes is too long; short non-ASCII is invalid char.
    assert_eq!(RealmId::new("é".repeat(17)), Err(RealmIdError::TooLong));
    assert_eq!(RealmId::new("aé"), Err(RealmIdError::InvalidChar));
}

#[test]
fn realm_id_serde_is_plain_string_and_validates() {
    assert_eq!(serde_json::to_value(realm("dev")).unwrap(), json!("dev"));
    assert_eq!(
        serde_json::from_value::<RealmId>(json!("dev")).unwrap(),
        realm("dev")
    );
    let err = serde_json::from_value::<RealmId>(json!("../etc")).unwrap_err();
    assert_eq!(
        err.to_string(),
        "realm id must start with a lowercase ASCII letter"
    );
    assert!(serde_json::from_value::<RealmId>(json!(5)).is_err());
}

// --- lifecycle -------------------------------------------------------------

#[test]
fn transition_table_is_exact() {
    use RealmState::*;
    let allowed = [
        (Preparing, Starting),
        (Starting, Ready),
        (Ready, Paused),
        (Paused, Ready),
        (Preparing, Stopping),
        (Starting, Stopping),
        (Ready, Stopping),
        (Paused, Stopping),
        (Stopping, Stopped),
        (Preparing, CleaningUp),
        (Starting, CleaningUp),
        (Ready, CleaningUp),
        (Paused, CleaningUp),
        (Stopping, CleaningUp),
        (CleaningUp, Failed),
    ];
    let mut count = 0;
    for from in RealmState::ALL {
        for to in RealmState::ALL {
            let expected = allowed.contains(&(from, to));
            assert_eq!(from.can_transition_to(to), expected, "{from} -> {to}");
            if expected {
                count += 1;
                assert_eq!(from.transition_to(to), Ok(to));
            } else {
                assert_eq!(
                    from.transition_to(to),
                    Err(ProtocolError::InvalidTransition { from, to })
                );
            }
        }
    }
    assert_eq!(count, 15);
}

#[test]
fn terminal_and_work_states() {
    use RealmState::*;
    let terminal: Vec<_> = RealmState::ALL
        .into_iter()
        .filter(|s| s.is_terminal())
        .collect();
    assert_eq!(terminal, [Stopped, Failed]);
    let working: Vec<_> = RealmState::ALL
        .into_iter()
        .filter(|s| s.accepts_work())
        .collect();
    assert_eq!(working, [Ready]);
    assert!(!Failed.can_transition_to(CleaningUp));
    assert!(!CleaningUp.can_transition_to(CleaningUp));
    assert!(!Stopped.can_transition_to(Preparing));
}

#[test]
fn state_serde_names() {
    let names: Vec<Value> = RealmState::ALL
        .iter()
        .map(|s| serde_json::to_value(s).unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "preparing",
            "starting",
            "ready",
            "paused",
            "stopping",
            "stopped",
            "cleaning_up",
            "failed"
        ]
        .map(|s| json!(s))
    );
    for s in RealmState::ALL {
        assert_eq!(serde_json::to_value(s).unwrap(), json!(s.to_string()));
    }
}

// --- exec validation -------------------------------------------------------

#[test]
fn exec_defaults_and_valid() {
    let req = exec(&["ls", "-la"]);
    assert_eq!(req.timeout_ms, 30_000);
    assert_eq!(req.max_output_bytes, 1_048_576);
    assert_eq!(req.validate(), Ok(()));

    let mut req = exec(&["python3", "x.py"]);
    req.cwd = Some("work/./sub".into());
    req.env.insert("PATH".into(), "/usr/bin".into());
    req.env.insert("_x9".into(), String::new());
    req.timeout_ms = EXEC_MAX_TIMEOUT_MS;
    req.max_output_bytes = EXEC_MAX_OUTPUT_BYTES;
    assert_eq!(req.validate(), Ok(()));
}

#[test]
fn exec_argv_rejections() {
    assert_eq!(exec(&[]).validate(), Err(ValidationError::EmptyArgv));
    assert_eq!(
        exec(&["", "x"]).validate(),
        Err(ValidationError::EmptyProgram)
    );
    let many = vec!["a"; 257];
    assert_eq!(
        exec(&many).validate(),
        Err(ValidationError::TooManyArgs { max: 256 })
    );
    assert_eq!(exec(&vec!["a"; 256]).validate(), Ok(()));
    let long = "x".repeat(4097);
    assert_eq!(
        exec(&["echo", "ok", &long]).validate(),
        Err(ValidationError::ArgTooLong {
            index: 2,
            max: 4096
        })
    );
    assert_eq!(exec(&["echo", &"x".repeat(4096)]).validate(), Ok(()));
    assert_eq!(
        exec(&["echo", "a\0b"]).validate(),
        Err(ValidationError::ArgContainsNul { index: 1 })
    );
}

#[test]
fn exec_cwd_rejections() {
    let cases: [(String, Result<(), ValidationError>); 9] = [
        (String::new(), Err(ValidationError::CwdEmpty)),
        ("/tmp".into(), Err(ValidationError::CwdAbsolute)),
        ("..".into(), Err(ValidationError::CwdParentTraversal)),
        ("a/../b".into(), Err(ValidationError::CwdParentTraversal)),
        ("a/..".into(), Err(ValidationError::CwdParentTraversal)),
        ("a\0b".into(), Err(ValidationError::CwdContainsNul)),
        (
            "d".repeat(1025),
            Err(ValidationError::CwdTooLong { max: 1024 }),
        ),
        ("..foo/bar..".into(), Ok(())),
        (".".into(), Ok(())),
    ];
    for (cwd, expected) in cases {
        let mut req = exec(&["true"]);
        req.cwd = Some(cwd.clone());
        assert_eq!(req.validate(), expected, "cwd {cwd:?}");
    }
}

#[test]
fn exec_env_rejections() {
    let check = |name: &str, value: &str| {
        let mut req = exec(&["true"]);
        req.env.insert(name.into(), value.into());
        req.validate()
    };
    for bad in ["", "1A", "A-B", "A B", "A=B", "É"] {
        assert_eq!(
            check(bad, "v"),
            Err(ValidationError::InvalidEnvName { name: bad.into() }),
            "name {bad:?}"
        );
    }
    let long_name = "A".repeat(129);
    assert_eq!(
        check(&long_name, "v"),
        Err(ValidationError::InvalidEnvName {
            name: long_name.clone()
        })
    );
    assert_eq!(check(&"A".repeat(128), "v"), Ok(()));
    for reserved in RESERVED_ENV_NAMES {
        assert_eq!(
            check(reserved, "v"),
            Err(ValidationError::ReservedEnvName {
                name: reserved.to_string()
            })
        );
    }
    // Reserved match is exact and case-sensitive.
    assert_eq!(check("wayland_display", "v"), Ok(()));
    assert_eq!(
        check("FOO", &"v".repeat(4097)),
        Err(ValidationError::EnvValueTooLong {
            name: "FOO".into(),
            max: 4096
        })
    );
    assert_eq!(
        check("FOO", "a\0"),
        Err(ValidationError::EnvValueContainsNul { name: "FOO".into() })
    );

    let mut req = exec(&["true"]);
    req.env = (0..65).map(|i| (format!("V{i}"), String::new())).collect();
    assert_eq!(req.validate(), Err(ValidationError::TooManyEnv { max: 64 }));
    req.env.remove("V0");
    assert_eq!(req.validate(), Ok(()));
}

#[test]
fn exec_range_rejections() {
    let mut req = exec(&["true"]);
    req.timeout_ms = 0;
    assert_eq!(
        req.validate(),
        Err(ValidationError::OutOfRange {
            field: RangeField::TimeoutMs,
            min: 1,
            max: 600_000,
            actual: 0
        })
    );
    req.timeout_ms = 600_001;
    assert_eq!(
        req.validate(),
        Err(ValidationError::OutOfRange {
            field: RangeField::TimeoutMs,
            min: 1,
            max: 600_000,
            actual: 600_001
        })
    );
    req.timeout_ms = 1;
    req.max_output_bytes = 16_777_217;
    assert_eq!(
        req.validate(),
        Err(ValidationError::OutOfRange {
            field: RangeField::MaxOutputBytes,
            min: 1,
            max: 16_777_216,
            actual: 16_777_217
        })
    );
    req.max_output_bytes = 0;
    assert_eq!(
        req.validate().unwrap_err().to_string(),
        "max_output_bytes is 0, allowed 1..=16777216"
    );
}

#[test]
fn launch_shares_command_rules() {
    let launch = LaunchRequest {
        argv: vec!["foot".into()],
        cwd: Some("/".into()),
        env: BTreeMap::new(),
    };
    assert_eq!(launch.validate(), Err(ValidationError::CwdAbsolute));
    let req = Request::Launch {
        realm: realm("dev"),
        launch: LaunchRequest {
            argv: vec!["foot".into()],
            cwd: None,
            env: BTreeMap::new(),
        },
    };
    assert_eq!(req.validate(), Ok(()));
}

// --- other request validation ---------------------------------------------

#[test]
fn resource_limits_validation() {
    assert_eq!(ResourceLimits::default().validate(), Ok(()));
    assert_eq!(
        ResourceLimits::default(),
        ResourceLimits {
            cpu_percent: 200,
            memory_mib: 2048,
            pids_max: 512
        }
    );
    let cases = [
        (
            ResourceLimits {
                cpu_percent: 9,
                ..Default::default()
            },
            (RangeField::CpuPercent, 10, 400, 9),
        ),
        (
            ResourceLimits {
                cpu_percent: 401,
                ..Default::default()
            },
            (RangeField::CpuPercent, 10, 400, 401),
        ),
        (
            ResourceLimits {
                memory_mib: 255,
                ..Default::default()
            },
            (RangeField::MemoryMib, 256, 16_384, 255),
        ),
        (
            ResourceLimits {
                memory_mib: 16_385,
                ..Default::default()
            },
            (RangeField::MemoryMib, 256, 16_384, 16_385),
        ),
        (
            ResourceLimits {
                pids_max: 31,
                ..Default::default()
            },
            (RangeField::PidsMax, 32, 4096, 31),
        ),
        (
            ResourceLimits {
                pids_max: 4097,
                ..Default::default()
            },
            (RangeField::PidsMax, 32, 4096, 4097),
        ),
    ];
    for (limits, (field, min, max, actual)) in cases {
        let req = Request::Create {
            realm: realm("dev"),
            options: RealmOptions {
                limits,
                ..Default::default()
            },
        };
        assert_eq!(
            req.validate(),
            invalid(ValidationError::OutOfRange {
                field,
                min,
                max,
                actual
            })
        );
    }
}

#[test]
fn input_validation() {
    let click = |x, y| Request::Click {
        realm: realm("dev"),
        x,
        y,
        button: MouseButton::Left,
    };
    assert_eq!(click(0, 16_383).validate(), Ok(()));
    assert_eq!(
        click(16_384, 0).validate(),
        invalid(ValidationError::OutOfRange {
            field: RangeField::X,
            min: 0,
            max: 16_383,
            actual: 16_384
        })
    );
    assert_eq!(
        click(0, u32::MAX).validate(),
        invalid(ValidationError::OutOfRange {
            field: RangeField::Y,
            min: 0,
            max: 16_383,
            actual: u64::from(u32::MAX)
        })
    );

    let ty = |text: String| Request::Type {
        realm: realm("dev"),
        text,
    };
    assert_eq!(ty("hello\n".into()).validate(), Ok(()));
    assert_eq!(
        ty(String::new()).validate(),
        invalid(ValidationError::TextEmpty)
    );
    assert_eq!(ty("x".repeat(4096)).validate(), Ok(()));
    assert_eq!(
        ty("x".repeat(4097)).validate(),
        invalid(ValidationError::TextTooLong { max: 4096 })
    );
    assert_eq!(
        ty("a\0".into()).validate(),
        invalid(ValidationError::TextContainsNul)
    );

    let key = |modifiers: Vec<Modifier>, k: &str| Request::Key {
        realm: realm("dev"),
        chord: KeyChord {
            modifiers,
            key: k.into(),
        },
    };
    assert_eq!(
        key(vec![Modifier::Ctrl, Modifier::Shift], "Return").validate(),
        Ok(())
    );
    assert_eq!(key(vec![], "F12").validate(), Ok(()));
    for bad in ["", "a b", "ctrl+c", &"K".repeat(33)] {
        assert_eq!(
            key(vec![], bad).validate(),
            invalid(ValidationError::InvalidKey { key: bad.into() })
        );
    }
    assert_eq!(
        key(vec![Modifier::Alt, Modifier::Super, Modifier::Alt], "a").validate(),
        invalid(ValidationError::DuplicateModifier {
            modifier: Modifier::Alt
        })
    );
}

#[test]
fn envelope_checks_version_before_request() {
    let bad = Request::Type {
        realm: realm("dev"),
        text: String::new(),
    };
    let mut env = RequestEnvelope::new(7, bad);
    assert_eq!(env.version, 1);
    assert_eq!(env.validate(), invalid(ValidationError::TextEmpty));
    env.version = 2;
    assert_eq!(
        env.validate(),
        Err(ProtocolError::UnsupportedVersion {
            expected: 1,
            actual: 2
        })
    );
    assert_eq!(check_version(1), Ok(()));
    assert_eq!(
        check_version(0).unwrap_err().to_string(),
        "unsupported protocol version 0, expected 1"
    );
}

#[test]
fn request_realm_accessor() {
    assert_eq!(Request::List.realm(), None);
    assert_eq!(
        Request::Stop { realm: realm("x1") }.realm(),
        Some(&realm("x1"))
    );
}

// --- serde wire format -----------------------------------------------------

#[test]
fn create_request_wire_format_and_defaults() {
    let env = RequestEnvelope::new(
        1,
        Request::Create {
            realm: realm("dev"),
            options: RealmOptions::default(),
        },
    );
    let v = serde_json::to_value(&env).unwrap();
    assert_eq!(
        v,
        json!({
            "version": 1,
            "id": 1,
            "request": {
                "op": "create",
                "realm": "dev",
                "options": {
                    "display": "wayland",
                    "network": "pasta_nat",
                    "gpu": false,
                    "limits": {"cpu_percent": 200, "memory_mib": 2048, "pids_max": 512}
                }
            }
        })
    );
    let minimal: RequestEnvelope = serde_json::from_value(json!({
        "version": 1, "id": 1, "request": {"op": "create", "realm": "dev"}
    }))
    .unwrap();
    assert_eq!(minimal, env);

    let x11: Request = serde_json::from_value(json!({
        "op": "create", "realm": "x",
        "options": {"display": "xwayland_experimental", "gpu": true, "limits": {"pids_max": 64}}
    }))
    .unwrap();
    assert_eq!(
        x11,
        Request::Create {
            realm: realm("x"),
            options: RealmOptions {
                display: DisplayMode::XwaylandExperimental,
                network: NetworkMode::PastaNat,
                gpu: true,
                limits: ResourceLimits {
                    pids_max: 64,
                    ..Default::default()
                },
            }
        }
    );
}

#[test]
fn exec_request_wire_format() {
    let mut e = exec(&["sh-free", "arg"]);
    e.cwd = Some("proj".into());
    e.env.insert("LANG".into(), "C.UTF-8".into());
    let req = Request::Exec {
        realm: realm("dev"),
        exec: e.clone(),
    };
    assert_eq!(
        serde_json::to_value(&req).unwrap(),
        json!({
            "op": "exec",
            "realm": "dev",
            "exec": {
                "argv": ["sh-free", "arg"],
                "cwd": "proj",
                "env": {"LANG": "C.UTF-8"},
                "timeout_ms": 30000,
                "max_output_bytes": 1048576
            }
        })
    );
    let parsed: Request = serde_json::from_value(json!({
        "op": "exec", "realm": "dev", "exec": {"argv": ["ls"]}
    }))
    .unwrap();
    assert_eq!(
        parsed,
        Request::Exec {
            realm: realm("dev"),
            exec: exec(&["ls"])
        }
    );
    // Omitted optional fields stay omitted on output.
    assert_eq!(
        serde_json::to_value(exec(&["ls"])).unwrap(),
        json!({"argv": ["ls"], "timeout_ms": 30000, "max_output_bytes": 1048576})
    );
}

#[test]
fn every_request_op_name() {
    let r = || realm("dev");
    let cases = [
        (Request::List, json!({"op": "list"})),
        (
            Request::Status { realm: r() },
            json!({"op": "status", "realm": "dev"}),
        ),
        (
            Request::Windows { realm: r() },
            json!({"op": "windows", "realm": "dev"}),
        ),
        (
            Request::Capture { realm: r() },
            json!({"op": "capture", "realm": "dev"}),
        ),
        (
            Request::Click {
                realm: r(),
                x: 3,
                y: 4,
                button: MouseButton::Middle,
            },
            json!({"op": "click", "realm": "dev", "x": 3, "y": 4, "button": "middle"}),
        ),
        (
            Request::Type {
                realm: r(),
                text: "hi".into(),
            },
            json!({"op": "type", "realm": "dev", "text": "hi"}),
        ),
        (
            Request::Key {
                realm: r(),
                chord: KeyChord {
                    modifiers: vec![Modifier::Super],
                    key: "q".into(),
                },
            },
            json!({"op": "key", "realm": "dev", "chord": {"modifiers": ["super"], "key": "q"}}),
        ),
        (
            Request::Launch {
                realm: r(),
                launch: LaunchRequest {
                    argv: vec!["foot".into()],
                    cwd: None,
                    env: BTreeMap::new(),
                },
            },
            json!({"op": "launch", "realm": "dev", "launch": {"argv": ["foot"]}}),
        ),
        (
            Request::Pause { realm: r() },
            json!({"op": "pause", "realm": "dev"}),
        ),
        (
            Request::Resume { realm: r() },
            json!({"op": "resume", "realm": "dev"}),
        ),
        (
            Request::Takeover { realm: r() },
            json!({"op": "takeover", "realm": "dev"}),
        ),
        (
            Request::Stop { realm: r() },
            json!({"op": "stop", "realm": "dev"}),
        ),
    ];
    for (req, expected) in cases {
        assert_eq!(serde_json::to_value(&req).unwrap(), expected);
        assert_eq!(serde_json::from_value::<Request>(expected).unwrap(), req);
    }
}

#[test]
fn request_deserialization_rejections() {
    let reject = |v: Value| serde_json::from_value::<RequestEnvelope>(v).is_err();
    // unknown op, e.g. a host shell escape hatch
    assert!(reject(
        json!({"version": 1, "id": 1, "request": {"op": "shell", "cmd": "ls"}})
    ));
    // exec given as a string instead of argv
    assert!(reject(json!({"version": 1, "id": 1,
        "request": {"op": "exec", "realm": "dev", "exec": {"argv": "ls -la"}}})));
    // unknown fields
    assert!(reject(
        json!({"version": 1, "id": 1, "extra": 0, "request": {"op": "list"}})
    ));
    assert!(reject(json!({"version": 1, "id": 1,
        "request": {"op": "exec", "realm": "dev", "exec": {"argv": ["ls"], "shell": true}}})));
    assert!(reject(json!({"version": 1, "id": 1,
        "request": {"op": "status", "realm": "dev", "host": true}})));
    assert!(reject(json!({"version": 1, "id": 1,
        "request": {"op": "create", "realm": "dev", "options": {"network": "host"}}})));
    assert!(reject(json!({"version": 1, "id": 1,
        "request": {"op": "create", "realm": "dev", "options": {"display": "x11"}}})));
    // invalid realm id rejected during deserialization
    assert!(reject(json!({"version": 1, "id": 1,
        "request": {"op": "status", "realm": "Dev"}})));
    // missing version
    assert!(reject(json!({"id": 1, "request": {"op": "list"}})));
    // negative timeout
    assert!(reject(json!({"version": 1, "id": 1,
        "request": {"op": "exec", "realm": "dev", "exec": {"argv": ["ls"], "timeout_ms": -1}}})));
}

#[test]
fn response_wire_format() {
    let summary = RealmSummary {
        id: realm("dev"),
        state: RealmState::Paused,
        options: RealmOptions::default(),
        input_blocked: true,
    };
    let ok = ResponseEnvelope::ok(
        9,
        Response::Realms {
            realms: vec![summary.clone()],
        },
    );
    let v = serde_json::to_value(&ok).unwrap();
    assert_eq!(
        v,
        json!({
            "version": 1,
            "id": 9,
            "outcome": {"ok": {"kind": "realms", "realms": [{
                "id": "dev",
                "state": "paused",
                "options": {
                    "display": "wayland",
                    "network": "pasta_nat",
                    "gpu": false,
                    "limits": {"cpu_percent": 200, "memory_mib": 2048, "pids_max": 512}
                },
                "input_blocked": true
            }]}}
        })
    );
    assert_eq!(serde_json::from_value::<ResponseEnvelope>(v).unwrap(), ok);

    let result = ExecResult {
        exit_code: None,
        signal: Some(9),
        timed_out: true,
        duration_ms: 1000,
        stdout: "partial".into(),
        stderr: String::new(),
        stdout_truncated: true,
        stderr_truncated: false,
    };
    let cases = [
        (
            Response::Exec { result },
            json!({"kind": "exec", "result": {
                "exit_code": null, "signal": 9, "timed_out": true, "duration_ms": 1000,
                "stdout": "partial", "stderr": "", "stdout_truncated": true, "stderr_truncated": false
            }}),
        ),
        (
            Response::Realm {
                realm: RealmSummary {
                    state: RealmState::Ready,
                    input_blocked: false,
                    ..summary
                },
            },
            json!({"kind": "realm", "realm": {
                "id": "dev",
                "state": "ready",
                "options": {
                    "display": "wayland",
                    "network": "pasta_nat",
                    "gpu": false,
                    "limits": {"cpu_percent": 200, "memory_mib": 2048, "pids_max": 512}
                },
                "input_blocked": false
            }}),
        ),
        (
            Response::Launched { pid: 42 },
            json!({"kind": "launched", "pid": 42}),
        ),
        (
            Response::Windows {
                windows: vec![WindowInfo {
                    address: "0xabc".into(),
                    class: "foot".into(),
                    title: "t".into(),
                    x: -1,
                    y: 2,
                    width: 800,
                    height: 600,
                }],
            },
            json!({"kind": "windows", "windows": [{
                "address": "0xabc", "class": "foot", "title": "t",
                "x": -1, "y": 2, "width": 800, "height": 600
            }]}),
        ),
        (
            Response::Captured {
                width: 1280,
                height: 720,
                png_path: "/s/c.png".into(),
            },
            json!({"kind": "captured", "width": 1280, "height": 720, "png_path": "/s/c.png"}),
        ),
        (Response::Ack, json!({"kind": "ack"})),
    ];
    for (resp, expected) in cases {
        assert_eq!(serde_json::to_value(&resp).unwrap(), expected);
        assert_eq!(serde_json::from_value::<Response>(expected).unwrap(), resp);
    }
}

#[test]
fn error_wire_format() {
    let cases = [
        (
            ProtocolError::UnsupportedVersion {
                expected: 1,
                actual: 3,
            },
            json!({"code": "unsupported_version", "expected": 1, "actual": 3}),
            "unsupported protocol version 3, expected 1",
        ),
        (
            ProtocolError::InvalidRealmId {
                reason: RealmIdError::ConsecutiveHyphens,
            },
            json!({"code": "invalid_realm_id", "reason": "consecutive_hyphens"}),
            "realm id must not contain \"--\"",
        ),
        (
            ProtocolError::InvalidRequest {
                detail: ValidationError::ReservedEnvName {
                    name: "SSH_AUTH_SOCK".into(),
                },
            },
            json!({"code": "invalid_request",
                   "detail": {"reason": "reserved_env_name", "name": "SSH_AUTH_SOCK"}}),
            "invalid request: env name SSH_AUTH_SOCK is reserved",
        ),
        (
            ProtocolError::InvalidRequest {
                detail: ValidationError::OutOfRange {
                    field: RangeField::TimeoutMs,
                    min: 1,
                    max: 600_000,
                    actual: 0,
                },
            },
            json!({"code": "invalid_request", "detail": {
                "reason": "out_of_range", "field": "timeout_ms", "min": 1, "max": 600000, "actual": 0
            }}),
            "invalid request: timeout_ms is 0, allowed 1..=600000",
        ),
        (
            ProtocolError::RealmLimitReached { max: 4 },
            json!({"code": "realm_limit_reached", "max": 4}),
            "at most 4 realms may exist",
        ),
        (
            ProtocolError::InvalidTransition {
                from: RealmState::Stopped,
                to: RealmState::Ready,
            },
            json!({"code": "invalid_transition", "from": "stopped", "to": "ready"}),
            "invalid transition stopped -> ready",
        ),
        (
            ProtocolError::RealmNotReady {
                realm: realm("dev"),
                state: RealmState::Starting,
            },
            json!({"code": "realm_not_ready", "realm": "dev", "state": "starting"}),
            "realm dev is starting, not ready",
        ),
        (
            ProtocolError::InputBlocked {
                realm: realm("dev"),
            },
            json!({"code": "input_blocked", "realm": "dev"}),
            "input to realm dev is blocked",
        ),
        (
            ProtocolError::RealmNotFound { realm: realm("a") },
            json!({"code": "realm_not_found", "realm": "a"}),
            "realm a not found",
        ),
        (
            ProtocolError::RealmAlreadyExists { realm: realm("a") },
            json!({"code": "realm_already_exists", "realm": "a"}),
            "realm a already exists",
        ),
        (
            ProtocolError::FeatureUnavailable {
                feature: "xwayland_experimental".into(),
                message: "probe failed".into(),
            },
            json!({"code": "feature_unavailable",
                   "feature": "xwayland_experimental", "message": "probe failed"}),
            "xwayland_experimental unavailable: probe failed",
        ),
        (
            ProtocolError::FrameTooLarge { max: 1, actual: 2 },
            json!({"code": "frame_too_large", "max": 1, "actual": 2}),
            "frame of 2 bytes exceeds 1",
        ),
        (
            ProtocolError::Malformed {
                message: "eof".into(),
            },
            json!({"code": "malformed", "message": "eof"}),
            "malformed message: eof",
        ),
        (
            ProtocolError::Internal {
                message: "boom".into(),
            },
            json!({"code": "internal", "message": "boom"}),
            "internal error: boom",
        ),
    ];
    for (err, expected, display) in cases {
        assert_eq!(serde_json::to_value(&err).unwrap(), expected);
        assert_eq!(err.to_string(), display);
        let env = ResponseEnvelope::error(3, err.clone());
        let v = serde_json::to_value(&env).unwrap();
        assert_eq!(
            v,
            json!({"version": 1, "id": 3, "outcome": {"error": expected}})
        );
        assert_eq!(serde_json::from_value::<ResponseEnvelope>(v).unwrap(), env);
    }
    assert_eq!(
        ProtocolError::from(RealmIdError::Empty),
        ProtocolError::InvalidRealmId {
            reason: RealmIdError::Empty
        }
    );
}

// --- framing ---------------------------------------------------------------

#[test]
fn framing_round_trip_and_limits() {
    assert_eq!(encode_frame(b"").unwrap(), vec![0, 0, 0, 0]);
    assert_eq!(encode_frame(b"{}").unwrap(), vec![0, 0, 0, 2, b'{', b'}']);
    assert_eq!(decode_frame_len([0, 0, 1, 0]), Ok(256));
    assert_eq!(decode_frame_len([0x02, 0, 0, 0]), Ok(MAX_FRAME_BYTES));
    assert_eq!(
        decode_frame_len([0x02, 0, 0, 1]),
        Err(ProtocolError::FrameTooLarge {
            max: 33_554_432,
            actual: 33_554_433
        })
    );
    assert_eq!(
        decode_frame_len([0xff; 4]),
        Err(ProtocolError::FrameTooLarge {
            max: 33_554_432,
            actual: 4_294_967_295
        })
    );
    let big = vec![0u8; MAX_FRAME_BYTES + 1];
    assert_eq!(
        encode_frame(&big),
        Err(ProtocolError::FrameTooLarge {
            max: 33_554_432,
            actual: 33_554_433
        })
    );

    let env = RequestEnvelope::new(5, Request::List);
    let payload = serde_json::to_vec(&env).unwrap();
    let frame = encode_frame(&payload).unwrap();
    let len = decode_frame_len(frame[..4].try_into().unwrap()).unwrap();
    assert_eq!(len, payload.len());
    let back: RequestEnvelope = serde_json::from_slice(&frame[4..4 + len]).unwrap();
    assert_eq!(back, env);
}
