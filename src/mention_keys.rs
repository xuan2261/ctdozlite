//! Keyboard navigation of the `@mention` suggestion popup.
//!
//! The composer `TextEdit` consumes Tab (inserts `\t`) and the arrow keys (moves the caret)
//! while it has focus. Reading `key_pressed` after the editor ran therefore sees keys that were
//! already acted upon. The popup must claim its keys *before* the `TextEdit` is added.
use eframe::egui::{InputState, Key, Modifiers};

/// Navigation keys claimed for the suggestion popup during the current frame.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MentionNavKeys {
    pub up: bool,
    pub down: bool,
    pub tab: bool,
    pub escape: bool,
}

/// Removes the popup's navigation keys from `input` so the text editor never sees them.
/// Call this before the composer is rendered and only while the popup is open.
pub fn consume_mention_nav_keys(input: &mut InputState) -> MentionNavKeys {
    MentionNavKeys {
        up: input.consume_key(Modifiers::NONE, Key::ArrowUp),
        down: input.consume_key(Modifiers::NONE, Key::ArrowDown),
        tab: input.consume_key(Modifiers::NONE, Key::Tab),
        escape: input.consume_key(Modifiers::NONE, Key::Escape),
    }
}
