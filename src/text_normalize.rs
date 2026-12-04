//! Unicode NFC normalisation for text shown in the UI or typed in the composer.
//!
//! egui does no text shaping, so a decomposed sequence such as `e` + U+0301 is drawn as a
//! base glyph plus a detached accent. Vietnamese text from other platforms (macOS, some IMEs)
//! often arrives decomposed. Only human-readable text is normalised here; identifiers, URLs,
//! file paths and signatures must never pass through these helpers.
use crate::chat::{ChatMessage, Thread};
use std::borrow::Cow;
use unicode_normalization::{is_nfc_quick, IsNormalized, UnicodeNormalization};

/// Returns `text` in NFC form, borrowing when it is already normalised (fast path).
pub fn to_nfc(text: &str) -> Cow<'_, str> {
    if text.is_ascii() || is_nfc_quick(text.chars()) == IsNormalized::Yes {
        return Cow::Borrowed(text);
    }
    let composed: String = text.nfc().collect();
    if composed == text {
        Cow::Borrowed(text)
    } else {
        Cow::Owned(composed)
    }
}

/// Normalises `text` to NFC in place; allocates only when the content changes.
pub fn nfc_in_place(text: &mut String) {
    if let Cow::Owned(composed) = to_nfc(text) {
        *text = composed;
    }
}

fn nfc_opt_in_place(text: &mut Option<String>) {
    if let Some(inner) = text.as_mut() {
        nfc_in_place(inner);
    }
}

/// Normalises every human-readable text field of a message (never ids or URLs).
pub fn normalize_message_text(message: &mut ChatMessage) {
    nfc_in_place(&mut message.text);
    nfc_in_place(&mut message.sender);
    nfc_opt_in_place(&mut message.reply_to_sender);
    nfc_opt_in_place(&mut message.reply_to_text);
    nfc_opt_in_place(&mut message.link_title);
    nfc_opt_in_place(&mut message.link_desc);
}

/// Normalises thread name, preview and all contained messages before they reach the UI model.
pub fn normalize_thread_text(thread: &mut Thread) {
    nfc_in_place(&mut thread.name);
    nfc_in_place(&mut thread.preview);
    nfc_in_place(&mut thread.presentation.last_sender);
    for member in &mut thread.presentation.members {
        nfc_in_place(&mut member.name);
    }
    for message in &mut thread.messages {
        normalize_message_text(message);
    }
}
