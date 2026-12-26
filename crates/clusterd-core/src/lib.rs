//! Agent runtime and supporting logic for `clusterd`. The `clusterd` bin
//! crate is a thin CLI shell over what's exposed here.

pub mod agent;
pub mod config;
pub mod enroll;
pub mod error;
pub mod heads;
pub mod identity;
mod in_place;
pub mod ipc;
pub mod jobs;
pub mod nodes;
mod oom;
mod repeated;
pub mod resources;
pub mod revocation;
pub mod tls;
pub mod upgrade;

pub use error::{Error, Result};
