//! NFC normalisation of display/composer text (egui draws combining marks detached).
use zalo_rust::chat::{ChatMessage, Thread};
use zalo_rust::text_normalize::{normalize_message_text, normalize_thread_text, to_nfc};

const NFD_E_ACUTE: &str = "e\u{0301}";
const NFC_E_ACUTE: &str = "\u{00e9}";

#[test]
fn to_nfc_composes_decomposed_vietnamese_when_input_is_nfd() {
    // a + breve + dot below, e + acute, A + circumflex, all decomposed.
    let nfd = "a\u{0306}\u{0323} e\u{0301} A\u{0302}";
    assert_eq!(to_nfc(nfd), "\u{1eb7} \u{00e9} \u{00c2}");
}

#[test]
fn to_nfc_borrows_when_text_is_already_composed() {
    let text = "Xin chào Đặng Thị Ý";
    assert!(matches!(to_nfc(text), std::borrow::Cow::Borrowed(_)));
}

#[test]
fn to_nfc_leaves_ascii_urls_untouched() {
    let url = "https://chat.zalo.me/?id=a1b2";
    assert!(matches!(to_nfc(url), std::borrow::Cow::Borrowed(_)));
}

#[test]
fn normalize_message_text_composes_text_and_sender_but_not_ids() {
    let mut message = ChatMessage {
        id: format!("id{NFD_E_ACUTE}"),
        text: format!("caf{NFD_E_ACUTE}"),
        sender: format!("Tr{NFD_E_ACUTE}"),
        ..Default::default()
    };
    normalize_message_text(&mut message);
    assert_eq!(message.text, format!("caf{NFC_E_ACUTE}"));
    assert_eq!(message.sender, format!("Tr{NFC_E_ACUTE}"));
    assert_eq!(message.id, format!("id{NFD_E_ACUTE}"));
}

#[test]
fn normalize_thread_text_composes_name_and_nested_messages() {
    let mut thread = Thread {
        name: format!("Nh{NFD_E_ACUTE}m"),
        messages: vec![ChatMessage {
            text: format!("x{NFD_E_ACUTE}"),
            ..Default::default()
        }],
        ..Default::default()
    };
    normalize_thread_text(&mut thread);
    assert_eq!(thread.name, format!("Nh{NFC_E_ACUTE}m"));
    assert_eq!(thread.messages[0].text, format!("x{NFC_E_ACUTE}"));
}
