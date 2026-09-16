//! Blind contract for `mini_hypr_supervisor::resource_scope`.
//!
//! Written from docs/SPEC.md (D10, section 6) and tests/core/README.md before
//! the module existed. The plan is pure: it names the per-realm systemd scope
//! and renders its resource properties, it never talks to systemd.

use mini_hypr_supervisor::protocol::{
    RangeField, RealmId, RealmIdError, ResourceLimits, ValidationError,
};
use mini_hypr_supervisor::resource_scope::{ScopeError, ScopePlan, parse_unit_name, unit_name};

fn id(s: &str) -> RealmId {
    RealmId::new(s).unwrap()
}

#[test]
fn default_limits_render_exact_properties() {
    let plan = ScopePlan::new(&id("dev"), &ResourceLimits::default()).unwrap();
    assert_eq!(plan.unit_name(), "mini-hypr-dev.scope");
    assert_eq!(plan.realm(), &id("dev"));
    assert_eq!(
        plan.properties(),
        vec![
            "CPUQuota=200%".to_owned(),
            "MemoryMax=2147483648".to_owned(),
            "TasksMax=512".to_owned(),
        ]
    );
}

#[test]
fn boundary_limits_render_exact_properties() {
    let low = ResourceLimits {
        cpu_percent: 10,
        memory_mib: 256,
        pids_max: 32,
    };
    let plan = ScopePlan::new(&id("a"), &low).unwrap();
    assert_eq!(plan.unit_name(), "mini-hypr-a.scope");
    assert_eq!(
        plan.properties(),
        ["CPUQuota=10%", "MemoryMax=268435456", "TasksMax=32"]
    );

    let high = ResourceLimits {
        cpu_percent: 400,
        memory_mib: 16384,
        pids_max: 4096,
    };
    let long = "a".repeat(32);
    let plan = ScopePlan::new(&id(&long), &high).unwrap();
    assert_eq!(plan.unit_name(), format!("mini-hypr-{long}.scope"));
    assert_eq!(
        plan.properties(),
        ["CPUQuota=400%", "MemoryMax=17179869184", "TasksMax=4096"]
    );
}

#[test]
fn hyphenated_realm_keeps_its_id_in_the_unit() {
    let plan = ScopePlan::new(&id("agent-2-b"), &ResourceLimits::default()).unwrap();
    assert_eq!(plan.unit_name(), "mini-hypr-agent-2-b.scope");
}

#[test]
fn out_of_range_limits_are_rejected_with_protocol_detail() {
    let cases = [
        (
            ResourceLimits {
                cpu_percent: 9,
                ..ResourceLimits::default()
            },
            RangeField::CpuPercent,
            10,
            400,
            9,
        ),
        (
            ResourceLimits {
                cpu_percent: 401,
                ..ResourceLimits::default()
            },
            RangeField::CpuPercent,
            10,
            400,
            401,
        ),
        (
            ResourceLimits {
                memory_mib: 255,
                ..ResourceLimits::default()
            },
            RangeField::MemoryMib,
            256,
            16384,
            255,
        ),
        (
            ResourceLimits {
                memory_mib: u32::MAX,
                ..ResourceLimits::default()
            },
            RangeField::MemoryMib,
            256,
            16384,
            u64::from(u32::MAX),
        ),
        (
            ResourceLimits {
                pids_max: 0,
                ..ResourceLimits::default()
            },
            RangeField::PidsMax,
            32,
            4096,
            0,
        ),
        (
            ResourceLimits {
                pids_max: 4097,
                ..ResourceLimits::default()
            },
            RangeField::PidsMax,
            32,
            4096,
            4097,
        ),
    ];
    for (limits, field, min, max, actual) in cases {
        assert_eq!(
            ScopePlan::new(&id("dev"), &limits).unwrap_err(),
            ScopeError::InvalidLimits(ValidationError::OutOfRange {
                field,
                min,
                max,
                actual
            }),
            "{limits:?}"
        );
    }
}

#[test]
fn unit_name_from_raw_string_accepts_only_realm_ids() {
    assert_eq!(unit_name("dev").unwrap(), "mini-hypr-dev.scope");
    assert_eq!(unit_name("x1-y2").unwrap(), "mini-hypr-x1-y2.scope");
    let cases = [
        ("", RealmIdError::Empty),
        ("a".repeat(33).leak() as &str, RealmIdError::TooLong),
        ("1dev", RealmIdError::InvalidStart),
        ("-dev", RealmIdError::InvalidStart),
        ("../dev", RealmIdError::InvalidStart),
        ("Dev", RealmIdError::InvalidStart),
        ("dev.scope", RealmIdError::InvalidChar),
        ("dev/x", RealmIdError::InvalidChar),
        ("dev@1", RealmIdError::InvalidChar),
        ("dev\\x2d", RealmIdError::InvalidChar),
        ("dev x", RealmIdError::InvalidChar),
        ("dev\n", RealmIdError::InvalidChar),
        ("dev\0", RealmIdError::InvalidChar),
        ("devé", RealmIdError::InvalidChar),
        ("dev-", RealmIdError::TrailingHyphen),
        ("a--b", RealmIdError::ConsecutiveHyphens),
    ];
    for (raw, reason) in cases {
        assert_eq!(
            unit_name(raw).unwrap_err(),
            ScopeError::InvalidRealmId(reason),
            "{raw:?}"
        );
    }
}

#[test]
fn parse_unit_name_round_trips_owned_units() {
    for realm in ["dev", "a", "agent-2-b", "z9"] {
        let unit = unit_name(realm).unwrap();
        assert_eq!(parse_unit_name(&unit).unwrap(), id(realm));
    }
}

#[test]
fn parse_unit_name_rejects_foreign_or_unsafe_units() {
    for raw in [
        "",
        "dev.scope",
        "mini-hypr-dev",
        "mini-hypr-dev.service",
        "mini-hypr-dev.slice",
        "mini-hypr-dev.scope.d",
        "mini-hypr-dev.scope ",
        " mini-hypr-dev.scope",
        "Mini-hypr-dev.scope",
        "mini-hyprdev.scope",
        "app-mini-hypr-dev.scope",
        "user@1000.service",
        "init.scope",
        "mini-hypr-.scope",
    ] {
        let err = parse_unit_name(raw).unwrap_err();
        let expected = if raw == "mini-hypr-.scope" {
            ScopeError::InvalidRealmId(RealmIdError::Empty)
        } else {
            ScopeError::NotRealmUnit
        };
        assert_eq!(err, expected, "{raw:?}");
    }
    for (raw, reason) in [
        ("mini-hypr-Dev.scope", RealmIdError::InvalidStart),
        ("mini-hypr-../x.scope", RealmIdError::InvalidStart),
        ("mini-hypr--dev.scope", RealmIdError::InvalidStart),
        ("mini-hypr-dev@x.scope", RealmIdError::InvalidChar),
        ("mini-hypr-dev.x.scope", RealmIdError::InvalidChar),
        ("mini-hypr-dev\n.scope", RealmIdError::InvalidChar),
        ("mini-hypr-dev-.scope", RealmIdError::TrailingHyphen),
        ("mini-hypr-a--b.scope", RealmIdError::ConsecutiveHyphens),
    ] {
        assert_eq!(
            parse_unit_name(raw).unwrap_err(),
            ScopeError::InvalidRealmId(reason),
            "{raw:?}"
        );
    }
    let long = format!("mini-hypr-{}.scope", "a".repeat(33));
    assert_eq!(
        parse_unit_name(&long).unwrap_err(),
        ScopeError::InvalidRealmId(RealmIdError::TooLong)
    );
}

#[test]
fn every_rendered_property_is_a_single_safe_token() {
    let plan = ScopePlan::new(&id("dev"), &ResourceLimits::default()).unwrap();
    for prop in plan.properties() {
        assert!(
            prop.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'=' || b == b'%'),
            "{prop:?}"
        );
    }
    assert!(
        plan.unit_name()
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
    );
}
