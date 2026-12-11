//! ferrixd — library surface.
//!
//! The daemon's building blocks live here so that both the `ferrixd` binary
//! and the integration tests (`tests/`) can drive them. See the binary
//! (`src/main.rs`) for the process entrypoint.

pub mod account;
pub mod acme;
pub mod admin;
pub mod authlimit;
pub mod backup;
pub mod bot;
pub mod calls;
pub mod cap;
pub mod casemap;
pub mod chanreg;
pub mod cli;
pub mod cloak;
pub mod codec;
pub mod command;
pub mod config;
pub mod connection;
pub mod control;
pub mod deliver;
pub mod dnsbl;
pub mod e2ee;
pub mod filehost;
pub mod history;
pub mod httpd;
pub mod link;
pub mod listener;
pub mod logctl;
pub mod mail;
pub mod mask;
pub mod metrics;
pub mod netclient;
pub mod nickhold;
pub mod numeric;
pub mod overrides;
pub mod passkey;
pub mod persist;
pub mod plugin;
pub mod pluginpkg;
pub mod pqtls;
pub mod s2s;
pub mod sasl;
pub mod scram;
pub mod search;
pub mod service;
pub mod session;
pub mod state;
pub mod tls;
pub mod ts6;
pub mod verify;
pub mod web;
pub mod webpush;
pub mod websocket;
pub mod wire;
