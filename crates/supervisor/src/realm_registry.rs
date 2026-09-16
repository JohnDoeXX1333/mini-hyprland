//! Synchronous realm state core (SPEC D7, section 4). No I/O, no processes.

use std::collections::BTreeMap;

use crate::protocol::{MAX_REALMS, ProtocolError, RealmId, RealmOptions, RealmState, RealmSummary};

#[derive(Debug, Clone)]
struct Entry {
    state: RealmState,
    options: RealmOptions,
}

/// Every known realm, including terminal ones, keyed and listed by id.
#[derive(Debug, Clone, Default)]
pub struct RealmRegistry {
    realms: BTreeMap<RealmId, Entry>,
}

impl RealmRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a realm in `preparing`. A terminal realm with the same id is
    /// replaced.
    pub fn create(
        &mut self,
        id: RealmId,
        options: RealmOptions,
    ) -> Result<RealmSummary, ProtocolError> {
        options
            .validate()
            .map_err(|detail| ProtocolError::InvalidRequest { detail })?;
        if self
            .realms
            .get(&id)
            .is_some_and(|entry| !entry.state.is_terminal())
        {
            return Err(ProtocolError::RealmAlreadyExists { realm: id });
        }
        let live = self
            .realms
            .values()
            .filter(|entry| !entry.state.is_terminal())
            .count();
        if live >= MAX_REALMS {
            return Err(ProtocolError::RealmLimitReached { max: MAX_REALMS });
        }
        let entry = Entry {
            state: RealmState::Preparing,
            options,
        };
        let summary = summarize(&id, &entry);
        self.realms.insert(id, entry);
        Ok(summary)
    }

    pub fn status(&self, id: &RealmId) -> Result<RealmSummary, ProtocolError> {
        self.get(id).map(|entry| summarize(id, entry))
    }

    pub fn list(&self) -> Vec<RealmSummary> {
        self.realms
            .iter()
            .map(|(id, entry)| summarize(id, entry))
            .collect()
    }

    /// Moves a realm along the SPEC section 4 table. A rejected transition
    /// leaves the state unchanged.
    pub fn transition(
        &mut self,
        id: &RealmId,
        to: RealmState,
    ) -> Result<RealmSummary, ProtocolError> {
        let entry = self.get_mut(id)?;
        entry.state = entry.state.transition_to(to)?;
        Ok(summarize(id, entry))
    }

    pub fn pause(&mut self, id: &RealmId) -> Result<RealmSummary, ProtocolError> {
        self.host_op(id, RealmState::Ready, RealmState::Paused)
    }

    pub fn takeover(&mut self, id: &RealmId) -> Result<RealmSummary, ProtocolError> {
        self.host_op(id, RealmState::Ready, RealmState::Paused)
    }

    pub fn resume(&mut self, id: &RealmId) -> Result<RealmSummary, ProtocolError> {
        self.host_op(id, RealmState::Paused, RealmState::Ready)
    }

    /// Gate for `exec`, `launch` and synthetic input.
    pub fn ensure_ready(&self, id: &RealmId) -> Result<(), ProtocolError> {
        match self.get(id)?.state {
            RealmState::Ready => Ok(()),
            RealmState::Paused => Err(ProtocolError::InputBlocked { realm: id.clone() }),
            state => Err(ProtocolError::RealmNotReady {
                realm: id.clone(),
                state,
            }),
        }
    }

    /// Host operations are only valid from `from`, even where the general
    /// table would allow `to` from elsewhere (e.g. `starting -> ready`).
    fn host_op(
        &mut self,
        id: &RealmId,
        from: RealmState,
        to: RealmState,
    ) -> Result<RealmSummary, ProtocolError> {
        let entry = self.get_mut(id)?;
        if entry.state != from {
            return Err(ProtocolError::InvalidTransition {
                from: entry.state,
                to,
            });
        }
        entry.state = entry.state.transition_to(to)?;
        Ok(summarize(id, entry))
    }

    fn get(&self, id: &RealmId) -> Result<&Entry, ProtocolError> {
        self.realms
            .get(id)
            .ok_or_else(|| ProtocolError::RealmNotFound { realm: id.clone() })
    }

    fn get_mut(&mut self, id: &RealmId) -> Result<&mut Entry, ProtocolError> {
        self.realms
            .get_mut(id)
            .ok_or_else(|| ProtocolError::RealmNotFound { realm: id.clone() })
    }
}

fn summarize(id: &RealmId, entry: &Entry) -> RealmSummary {
    RealmSummary {
        id: id.clone(),
        state: entry.state,
        options: entry.options,
        input_blocked: entry.state == RealmState::Paused,
    }
}
