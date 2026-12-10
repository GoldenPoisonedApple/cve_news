//! Discord webhook による配信。

mod message;
mod notifier;
mod truncate;

pub use message::build_message;
pub use notifier::{DiscordNotifier, SendError};
