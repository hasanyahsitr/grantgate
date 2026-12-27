//! Core gateway library for `grantgate`.
//!
//! Step 1 defines module boundaries and the embedded SQLite schema migration.
//! Step 2 implements runtime logic and the 10 automated acceptance tests.

pub mod approval;
pub mod audit;
pub mod bridge;
pub mod config;
pub mod db;
pub mod desktop;
pub mod git_proxy;
pub mod github_app;
pub mod launcher;
pub mod mcp_proxy;
pub mod policy;
pub mod repositories;
pub mod secrets;
pub mod server;
pub mod session;

/// Initial SQLite schema migration DDL.
pub const MIGRATION_0001_INITIAL: &str = include_str!("../migrations/0001_initial.sql");
