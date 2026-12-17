//! The line protocol between Corvus and its backends.
//!
//! Corvus and `corvus-cli` already share this JSON-RPC dialect: one JSON value
//! per line on stdin and stdout, log lines on stderr. A request carries an
//! `id`; an answer repeats the id and has either `result` or `error`. The error
//! object has the shape Corvus reads: `{"code": <number>, "message": <text>}`.
//! Unsolicited notifications have no `id`.

use serde_json::{json, Value};

/// One request line.
#[derive(Debug)]
pub struct Request {
    pub id: Option<Value>,
    pub method: String,
    pub params: Value,
}

/// Parses one line. `Err` is the text to answer with, so the caller does not
/// have to build the error object twice.
pub fn parse_request(text: &str) -> Result<Request, String> {
    let value: Value = serde_json::from_str(text).map_err(|e| format!("not JSON: {e}"))?;
    let object = value.as_object().ok_or("not a JSON object")?;
    let method = object
        .get("method")
        .and_then(Value::as_str)
        .ok_or("no method")?
        .to_owned();
    Ok(Request {
        id: object.get("id").cloned(),
        method,
        params: object.get("params").cloned().unwrap_or(Value::Null),
    })
}

/// A successful answer. `id` is echoed unchanged so a caller can match it.
pub fn response(id: &Option<Value>, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

/// A failed answer.
pub fn error(id: &Option<Value>, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {"code": -32000, "message": message.into()},
    })
}

/// An unsolicited notification, e.g. a received message.
pub fn notification(method: &str, params: Value) -> Value {
    json!({"jsonrpc": "2.0", "method": method, "params": params})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_request_and_keeps_its_id() {
        let request =
            parse_request(r#"{"jsonrpc":"2.0","id":7,"method":"send","params":{"message":"hi"}}"#)
                .expect("a valid request");
        assert_eq!(request.method, "send");
        assert_eq!(request.id, Some(json!(7)));
        assert_eq!(request.params["message"], json!("hi"));
    }

    #[test]
    fn a_notification_without_id_is_accepted() {
        let request = parse_request(r#"{"method":"send","params":{}}"#).expect("no id is allowed");
        assert_eq!(request.id, None);
    }

    #[test]
    fn a_broken_line_is_reported_not_ignored() {
        assert!(parse_request("not json").is_err());
        assert!(parse_request(r#"{"id":1}"#).is_err());
        assert!(parse_request("[1,2]").is_err());
    }

    #[test]
    fn an_answer_keeps_the_error_shape_corvus_reads() {
        let failed = error(&Some(json!(3)), "no such channel");
        assert_eq!(failed["id"], json!(3));
        assert_eq!(failed["error"]["message"], json!("no such channel"));
        assert!(failed["error"]["code"].is_number());
    }

    #[test]
    fn a_notification_has_no_id() {
        let note = notification("receive", json!({"envelope": {}}));
        assert!(note.get("id").is_none());
        assert_eq!(note["method"], json!("receive"));
    }
}
