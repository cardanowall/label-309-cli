//! Inbox subsystem helpers: identity resolution and envelope projection. The
//! command handlers live in [`crate::commands::inbox`].

pub mod envelope;
pub mod identity;

pub use envelope::envelope_from_item;
pub use identity::{IdentitySource, ResolvedIdentity};
