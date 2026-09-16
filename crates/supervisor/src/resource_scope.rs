//! Pure plan for the per-realm systemd scope that enforces CPU, memory and
//! PID limits (SPEC D10). It names the unit and renders its properties; it
//! never talks to systemd and never builds a shell command.

use crate::protocol::{RealmId, RealmIdError, ResourceLimits, ValidationError};

const UNIT_PREFIX: &str = "mini-hypr-";
const UNIT_SUFFIX: &str = ".scope";
const BYTES_PER_MIB: u64 = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopeError {
    InvalidRealmId(RealmIdError),
    InvalidLimits(ValidationError),
    /// The unit name does not have the `mini-hypr-<realm>.scope` shape.
    NotRealmUnit,
}

impl std::fmt::Display for ScopeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidRealmId(reason) => write!(f, "invalid realm id: {reason}"),
            Self::InvalidLimits(detail) => write!(f, "invalid resource limits: {detail}"),
            Self::NotRealmUnit => f.write_str("not a mini-hypr realm scope"),
        }
    }
}

impl std::error::Error for ScopeError {}

/// `mini-hypr-<realm>.scope` for a raw realm id string.
pub fn unit_name(realm: &str) -> Result<String, ScopeError> {
    let id = RealmId::new(realm).map_err(ScopeError::InvalidRealmId)?;
    Ok(unit_for(&id))
}

/// Realm id of a unit this supervisor owns.
pub fn parse_unit_name(unit: &str) -> Result<RealmId, ScopeError> {
    let realm = unit
        .strip_prefix(UNIT_PREFIX)
        .and_then(|rest| rest.strip_suffix(UNIT_SUFFIX))
        .ok_or(ScopeError::NotRealmUnit)?;
    RealmId::new(realm).map_err(ScopeError::InvalidRealmId)
}

fn unit_for(realm: &RealmId) -> String {
    format!("{UNIT_PREFIX}{realm}{UNIT_SUFFIX}")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopePlan {
    realm: RealmId,
    unit: String,
    limits: ResourceLimits,
}

impl ScopePlan {
    pub fn new(realm: &RealmId, limits: &ResourceLimits) -> Result<Self, ScopeError> {
        limits.validate().map_err(ScopeError::InvalidLimits)?;
        Ok(Self {
            realm: realm.clone(),
            unit: unit_for(realm),
            limits: *limits,
        })
    }

    pub fn realm(&self) -> &RealmId {
        &self.realm
    }

    pub fn unit_name(&self) -> &str {
        &self.unit
    }

    /// systemd unit properties, one `Name=value` token each.
    pub fn properties(&self) -> Vec<String> {
        vec![
            format!("CPUQuota={}%", self.limits.cpu_percent),
            format!(
                "MemoryMax={}",
                u64::from(self.limits.memory_mib) * BYTES_PER_MIB
            ),
            format!("TasksMax={}", self.limits.pids_max),
        ]
    }
}
