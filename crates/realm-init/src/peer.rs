//! Who may talk to realm-init.
//!
//! The control directory is mounted read-write inside the sandbox, so
//! workloads can reach the socket. `SO_PEERCRED` tells them apart from the
//! host supervisor: the kernel translates the peer PID into realm-init's PID
//! namespace, and a process outside it (the supervisor) has no PID there and
//! is reported as 0. Every workload has a visible, positive PID.

use std::io;
use std::os::unix::net::UnixStream;

use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};

/// Credentials of a connected peer as seen from realm-init's namespaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCred {
    pub pid: i32,
    pub uid: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerRejection {
    WrongUid {
        expected: u32,
        actual: u32,
    },
    /// The peer is visible in realm-init's PID namespace, so it runs inside
    /// the sandbox.
    InsideSandbox {
        pid: i32,
    },
}

impl std::fmt::Display for PeerRejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::WrongUid { expected, actual } => {
                write!(f, "peer uid {actual} is not the realm user {expected}")
            }
            Self::InsideSandbox { pid } => write!(f, "peer pid {pid} runs inside the sandbox"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerPolicy {
    uid: u32,
    require_outside: bool,
}

impl PeerPolicy {
    /// Production policy: the realm user, from outside the PID namespace.
    pub fn host_supervisor() -> Self {
        Self {
            uid: rustix::process::getuid().as_raw(),
            require_outside: true,
        }
    }

    /// For library tests that run client and server in one namespace:
    /// only the UID is checked. The `realm-init` binary never uses it.
    pub fn same_namespace_for_tests() -> Self {
        Self {
            uid: rustix::process::getuid().as_raw(),
            require_outside: false,
        }
    }

    /// Production policy for an explicit realm UID.
    pub fn host_supervisor_with_uid(uid: u32) -> Self {
        Self {
            uid,
            require_outside: true,
        }
    }

    pub fn check(&self, peer: PeerCred) -> Result<(), PeerRejection> {
        if peer.uid != self.uid {
            return Err(PeerRejection::WrongUid {
                expected: self.uid,
                actual: peer.uid,
            });
        }
        if self.require_outside && peer.pid != 0 {
            return Err(PeerRejection::InsideSandbox { pid: peer.pid });
        }
        Ok(())
    }
}

/// `SO_PEERCRED` of a connected stream, captured by the kernel at connect.
pub fn peer_cred(stream: &UnixStream) -> io::Result<PeerCred> {
    let cred = getsockopt(stream, PeerCredentials).map_err(io::Error::from)?;
    Ok(PeerCred {
        pid: cred.pid(),
        uid: cred.uid(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const UID: u32 = 1000;

    #[test]
    fn outside_peer_of_the_realm_user_is_accepted() {
        let policy = PeerPolicy::host_supervisor_with_uid(UID);
        assert_eq!(policy.check(PeerCred { pid: 0, uid: UID }), Ok(()));
    }

    #[test]
    fn peer_inside_the_namespace_is_rejected() {
        let policy = PeerPolicy::host_supervisor_with_uid(UID);
        for pid in [1, 2, 4_194_304] {
            assert_eq!(
                policy.check(PeerCred { pid, uid: UID }),
                Err(PeerRejection::InsideSandbox { pid })
            );
        }
    }

    #[test]
    fn wrong_uid_is_rejected_by_every_policy() {
        let test_policy = PeerPolicy {
            uid: UID,
            require_outside: false,
        };
        for policy in [PeerPolicy::host_supervisor_with_uid(UID), test_policy] {
            for (pid, uid) in [(0, 0), (0, 1001), (7, 65534)] {
                assert_eq!(
                    policy.check(PeerCred { pid, uid }),
                    Err(PeerRejection::WrongUid {
                        expected: UID,
                        actual: uid
                    })
                );
            }
        }
    }

    #[test]
    fn production_policy_uses_own_uid_and_requires_outside() {
        let policy = PeerPolicy::host_supervisor();
        let uid = rustix::process::getuid().as_raw();
        assert_eq!(policy, PeerPolicy::host_supervisor_with_uid(uid));
        assert!(policy.check(PeerCred { pid: 0, uid }).is_ok());
        assert!(policy.check(PeerCred { pid: 1, uid }).is_err());
    }

    #[test]
    fn real_same_namespace_peer_has_a_positive_pid() {
        let (a, _b) = UnixStream::pair().unwrap();
        let cred = peer_cred(&a).unwrap();
        assert_eq!(cred.pid, i32::try_from(std::process::id()).unwrap());
        assert_eq!(cred.uid, rustix::process::getuid().as_raw());
        assert_eq!(
            PeerPolicy::host_supervisor().check(cred),
            Err(PeerRejection::InsideSandbox { pid: cred.pid })
        );
        assert_eq!(PeerPolicy::same_namespace_for_tests().check(cred), Ok(()));
    }
}
