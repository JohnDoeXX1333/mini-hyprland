//! `realm-init`: PID 1 inside an agent realm sandbox.
//!
//! It serves the versioned control protocol on a Unix socket in the private
//! control directory to the host supervisor only, and is the only process
//! that starts sandbox workloads.
//! It accepts `exec`, `launch` and `stop` only, validates every request again,
//! runs argv directly (never a shell), reaps every child including orphans,
//! and on shutdown sends SIGTERM to every process group it started, then
//! SIGKILL after a bounded grace period.

pub mod bus;
pub mod children;
pub mod control_socket;
pub mod peer;
pub mod policy;
pub mod server;
pub mod workload;

pub use mini_hypr_supervisor::protocol;
