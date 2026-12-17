//! Turns one IRC message into the envelope shape Corvus reads.
//!
//! Corvus parses the same JSON for every backend: `sourceUuid`/`source` name
//! the author, `sourceName` is the display name and `dataMessage` carries the
//! text. Channel messages add `groupInfo` with the channel as group id/name;
//! private messages have none. IRC has no separate account ids, so the local
//! chat key of a person is `irc:<lower-case nick>`.

use serde_json::{json, Value};

/// One incoming text message, already reduced to what the envelope needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Incoming {
    /// Channel name for a channel message, `None` for a private message.
    pub group: Option<String>,
    /// The nick as the server spells it (display name).
    pub sender_nick: String,
    /// The local conversation key of the author, `irc:<lower-case nick>`.
    pub sender_key: String,
    pub body: String,
    pub ts_ms: i64,
}

impl Incoming {
    pub fn to_envelope(&self) -> Option<Value> {
        if self.body.trim().is_empty() {
            return None;
        }
        let mut data = json!({
            "timestamp": self.ts_ms,
            "message": self.body,
            "expiresInSeconds": 0,
        });
        if let Some(channel) = &self.group {
            data["groupInfo"] = json!({"groupId": channel, "groupName": channel});
        }
        Some(json!({
            "sourceUuid": self.sender_key,
            "source": self.sender_key,
            "sourceName": self.sender_nick,
            "timestamp": self.ts_ms,
            "dataMessage": data,
        }))
    }
}

/// Milliseconds since the Unix epoch.
pub fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// The `time` message tag (IRCv3 server-time) in milliseconds, if present and
/// valid RFC 3339.
pub fn timestamp_from_tags(tags: &Option<Vec<irc::proto::message::Tag>>) -> Option<i64> {
    let tags = tags.as_ref()?;
    let value = tags
        .iter()
        .find(|tag| tag.0.eq_ignore_ascii_case("time"))
        .and_then(|tag| tag.1.as_deref())?;
    chrono::DateTime::parse_from_rfc3339(value)
        .ok()
        .map(|time| time.timestamp_millis())
}

/// Removes CTCP framing. A CTCP ACTION ("/me waves") becomes the plain text
/// `waves`; any other CTCP request or reply (VERSION, PING, ...) is not a chat
/// message and returns `None`.
pub fn clean_body(raw: &str) -> Option<String> {
    if let Some(inner) = raw.strip_prefix('\u{1}') {
        let inner = inner.strip_suffix('\u{1}').unwrap_or(inner);
        let (command, rest) = match inner.split_once(' ') {
            Some((command, rest)) => (command, rest),
            None => (inner, ""),
        };
        if command.eq_ignore_ascii_case("ACTION") {
            let body = rest.trim();
            if body.is_empty() {
                None
            } else {
                Some(body.to_owned())
            }
        } else {
            None
        }
    } else {
        Some(raw.to_owned())
    }
}

/// Splits a long message into pieces of at most `limit` UTF-8 bytes without
/// cutting a character in half. IRC limits one line to 512 bytes including the
/// command; Corvus sends one message, the backend sends the pieces in order.
pub fn split_message(text: &str, limit: usize) -> Vec<String> {
    if limit == 0 || text.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut start = 0;
    while start < text.len() {
        let mut end = (start + limit).min(text.len());
        while end > start && !text.is_char_boundary(end) {
            end -= 1;
        }
        if end == start {
            // The limit is smaller than one character; take the character whole.
            end = text[start..]
                .char_indices()
                .nth(1)
                .map(|(index, _)| start + index)
                .unwrap_or(text.len());
        }
        out.push(text[start..end].to_owned());
        start = end;
    }
    out
}

/// True for an IRC channel target (`#name` or `&name`).
pub fn is_channel(target: &str) -> bool {
    target.starts_with(['#', '&'])
}

/// The chat key of a nick: `irc:<lower-case nick>`.
pub fn sender_key(nick: &str) -> String {
    format!("irc:{}", nick.to_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    use irc::proto::message::Tag;

    fn incoming() -> Incoming {
        Incoming {
            group: None,
            sender_nick: "Alice".into(),
            sender_key: "irc:alice".into(),
            body: "hello".into(),
            ts_ms: 1_700_000_000_000,
        }
    }

    #[test]
    fn a_private_message_has_no_group() {
        let envelope = incoming().to_envelope().expect("a message");
        assert_eq!(envelope["sourceUuid"], json!("irc:alice"));
        assert_eq!(envelope["source"], json!("irc:alice"));
        assert_eq!(envelope["sourceName"], json!("Alice"));
        assert_eq!(envelope["timestamp"], json!(1_700_000_000_000i64));
        assert_eq!(envelope["dataMessage"]["message"], json!("hello"));
        assert!(envelope["dataMessage"].get("groupInfo").is_none());
    }

    #[test]
    fn a_channel_message_carries_the_channel_as_group() {
        let mut message = incoming();
        message.group = Some("#corvus".into());
        let envelope = message.to_envelope().expect("a message");
        assert_eq!(
            envelope["dataMessage"]["groupInfo"]["groupId"],
            json!("#corvus")
        );
        assert_eq!(
            envelope["dataMessage"]["groupInfo"]["groupName"],
            json!("#corvus")
        );
    }

    #[test]
    fn an_empty_message_is_dropped() {
        let mut message = incoming();
        message.body = "  ".into();
        assert!(message.to_envelope().is_none());
    }

    #[test]
    fn ctcp_action_becomes_text_and_other_ctcp_is_ignored() {
        assert_eq!(clean_body("\u{1}ACTION waves\u{1}"), Some("waves".into()));
        assert_eq!(clean_body("\u{1}VERSION\u{1}"), None);
        assert_eq!(clean_body("\u{1}PING 123\u{1}"), None);
        assert_eq!(clean_body("plain"), Some("plain".into()));
    }

    #[test]
    fn server_time_tags_are_parsed() {
        let tags = Some(vec![Tag(
            "time".into(),
            Some("2023-11-14T22:13:20.000Z".into()),
        )]);
        assert_eq!(timestamp_from_tags(&tags), Some(1_700_000_000_000));
        assert_eq!(timestamp_from_tags(&None), None);
        assert_eq!(
            timestamp_from_tags(&Some(vec![Tag("time".into(), Some("no date".into()))])),
            None
        );
    }

    #[test]
    fn long_messages_are_split_on_character_boundaries() {
        let text = "äöü".repeat(5); // 30 bytes
        let pieces = split_message(&text, 10);
        assert!(pieces.iter().all(|piece| piece.len() <= 10));
        assert_eq!(pieces.concat(), text);
        assert_eq!(split_message("short", 400), vec!["short".to_string()]);
        assert!(split_message("", 400).is_empty());
    }

    #[test]
    fn channels_and_sender_keys() {
        assert!(is_channel("#test"));
        assert!(is_channel("&local"));
        assert!(!is_channel("alice"));
        assert_eq!(sender_key("Alice"), "irc:alice");
    }
}
