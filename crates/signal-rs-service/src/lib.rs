//! Signal service communication layer.
//!
//! This crate handles all communication with Signal servers, including:
//!
//! - HTTP REST API calls (registration, keys, messages, profiles, etc.)
//! - WebSocket connections (message receiving, keep-alive)
//! - Attachment upload/download
//! - Group operations (Groups v2)
//!
//! Network-facing methods are implemented using HTTP REST and WebSocket
//! connections to the Signal servers.

pub mod api;
pub mod attachment;
pub mod config;
pub mod content;
pub mod credentials;
pub mod error;
pub mod groups;
pub mod net;
