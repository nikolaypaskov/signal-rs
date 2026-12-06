//! Helper modules — each encapsulates a domain of manager functionality.
//!
//! Helpers are stateless or lazily-initialized objects that implement the
//! actual business logic. They are accessed through the [`Context`](crate::context::Context) struct.

pub mod attachment;
pub mod contact;
pub mod group;
pub mod identity;
pub mod pin;
pub mod pre_key;
pub mod profile;
pub mod receive;
pub mod recipient;
pub mod send;
pub mod sticker;
pub mod storage;
pub mod sync;
pub mod unidentified_access;
