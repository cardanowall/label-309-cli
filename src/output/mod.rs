//! Output: the single stdout and stderr writers, the wrapper that makes
//! foreign text safe to show a person, and the human renderers (the verify
//! transcript and the inbox-list table).

pub mod foreign;
pub mod render_human;
pub mod render_inbox_list;
pub mod stream;

pub use foreign::Foreign;
pub use render_human::{render_human_bare_record, render_human_report, BareRecordHead};
pub use render_inbox_list::{render_inbox_list_human, InboxRow};
pub use stream::{json_text, stdout_block, stdout_bytes, stdout_json};
