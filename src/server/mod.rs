//! Game server lifecycle, filesystem, console, installer, backup, and transfer modules.

pub mod activity;
pub mod backup;
pub mod configuration;
pub mod console;
pub mod crash;
pub mod errors;
pub mod filesystem;
pub mod installer;
pub mod manager;
pub mod power;
pub mod resources;
pub mod transfer;

pub use manager::{
    BeforeStartHook, BoxFuture, Server, ServerEnvironment, ServerManager, ServerRecord, WsCanceller,
};
pub use power::PowerAction;
