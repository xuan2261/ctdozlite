//! Keyboard navigation of the `@mention` suggestion popup.
//!
//! The composer `TextEdit` consumes Tab (inserts `\t`) and the arrow keys (moves the caret)
//! while it has focus. Reading `key_pressed` after the editor ran therefore sees keys that were
//! already acted upon. The popup must claim its keys *before* the `TextEdit` is added.
use eframe::egui::{Event, InputState, Key};

/// Navigation keys claimed for the suggestion popup during the current frame.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MentionNavKeys {
    pub up: bool,
    pub down: bool,
    pub tab: bool,
    pub escape: bool,
}

/// Removes presses of `key` made with no modifier at all. `InputState::consume_key` also
/// matches Shift/Alt variants, which would steal Shift+arrow text selection from the editor.
fn consume_unmodified(input: &mut InputState, key: Key) -> bool {
    let mut hit = false;
    input.events.retain(|event| {
        let claimed = matches!(
            event,
            Event::Key { key: k, pressed: true, modifiers, .. } if *k == key && modifiers.is_none()
        );
        hit |= claimed;
        !claimed
    });
    hit
}

/// Removes the popup's navigation keys from `input` so the text editor never sees them.
/// Call this before the composer is rendered and only while the popup is open.
pub fn consume_mention_nav_keys(input: &mut InputState) -> MentionNavKeys {
    MentionNavKeys {
        up: consume_unmodified(input, Key::ArrowUp),
        down: consume_unmodified(input, Key::ArrowDown),
        tab: consume_unmodified(input, Key::Tab),
        escape: consume_unmodified(input, Key::Escape),
    }
}
