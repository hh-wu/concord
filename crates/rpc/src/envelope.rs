use std::borrow::Cow;

use concord_proto::ApiError;
use serde::{Deserialize, Deserializer};
use serde_json::value::RawValue;

/// Any message from the peer. `result` and `error` are accepted and ignored, so a
/// response to something the server never asked is not a parse failure.
#[derive(Deserialize)]
pub struct Envelope {
    /// In the form [`id_key`] gives it.
    #[serde(default, deserialize_with = "id")]
    pub id: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub params: Option<Box<RawValue>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameConfigBarrier {
    Op,
    Sync,
}

pub(crate) fn method_config_barrier(name: &str) -> Option<FrameConfigBarrier> {
    match name {
        "config.apply" | "config.patch" | "core.init" => Some(FrameConfigBarrier::Op),
        "config.sync" => Some(FrameConfigBarrier::Sync),
        _ => None,
    }
}

fn skip_ws(bytes: &[u8], mut i: usize) -> usize {
    while let Some(&b) = bytes.get(i) {
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            i += 1;
        } else {
            break;
        }
    }
    i
}

fn scan_json_string(bytes: &[u8], start: usize) -> Option<(Cow<'_, str>, usize)> {
    if bytes.get(start) != Some(&b'"') {
        return None;
    }
    let mut i = start + 1;
    let mut escaped = false;
    while let Some(&b) = bytes.get(i) {
        match b {
            b'"' => {
                let next = i + 1;
                if !escaped {
                    let text = std::str::from_utf8(&bytes[start + 1..i]).ok()?;
                    return Some((Cow::Borrowed(text), next));
                }
                let text = serde_json::from_slice::<String>(&bytes[start..next]).ok()?;
                return Some((Cow::Owned(text), next));
            }
            b'\\' => {
                escaped = true;
                i = i.checked_add(2)?;
            }
            0x00..=0x1f => return None,
            _ => i += 1,
        }
    }
    None
}

fn skip_json_string(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes.get(start) != Some(&b'"') {
        return None;
    }
    let mut i = start + 1;
    while let Some(&b) = bytes.get(i) {
        match b {
            b'"' => return Some(i + 1),
            b'\\' => i = i.checked_add(2)?,
            0x00..=0x1f => return None,
            _ => i += 1,
        }
    }
    None
}

fn skip_json_value(bytes: &[u8], start: usize) -> Option<usize> {
    let i = skip_ws(bytes, start);
    match *bytes.get(i)? {
        b'"' => skip_json_string(bytes, i),
        b'{' | b'[' => {
            let mut depth: usize = 0;
            let mut pos = i;
            while let Some(&b) = bytes.get(pos) {
                match b {
                    b'"' => pos = skip_json_string(bytes, pos)?,
                    b'{' | b'[' => {
                        depth = depth.checked_add(1)?;
                        pos += 1;
                    }
                    b'}' | b']' => {
                        depth = depth.checked_sub(1)?;
                        pos += 1;
                        if depth == 0 {
                            return Some(pos);
                        }
                    }
                    _ => pos += 1,
                }
            }
            None
        }
        _ => {
            let mut pos = i;
            while let Some(&b) = bytes.get(pos) {
                if matches!(b, b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n') {
                    break;
                }
                pos += 1;
            }
            (pos > i).then_some(pos)
        }
    }
}

pub fn frame_config_barrier(message: &[u8]) -> Option<FrameConfigBarrier> {
    frame_config_barrier_scanned(message).0
}

fn frame_config_barrier_scanned(message: &[u8]) -> (Option<FrameConfigBarrier>, usize) {
    let mut i = skip_ws(message, 0);
    if message.get(i) != Some(&b'{') {
        return (None, i);
    }
    i = skip_ws(message, i + 1);
    if message.get(i) == Some(&b'}') {
        return (None, i + 1);
    }
    let mut saw_id = false;
    let mut has_id = false;
    let mut barrier: Option<FrameConfigBarrier> = None;
    loop {
        let Some((key, next)) = scan_json_string(message, i) else {
            return (None, i);
        };
        i = skip_ws(message, next);
        if message.get(i) != Some(&b':') {
            return (None, i);
        }
        i = skip_ws(message, i + 1);
        match key.as_ref() {
            "id" => {
                let Some(end) = skip_json_value(message, i) else {
                    return (None, i);
                };
                saw_id = true;
                has_id = &message[i..end] != b"null";
                if let Some(kind) = barrier {
                    return (has_id.then_some(kind), end);
                }
                i = end;
            }
            "method" => {
                let Some((method, end)) = scan_json_string(message, i) else {
                    return (None, i);
                };
                let Some(kind) = method_config_barrier(method.as_ref()) else {
                    return (None, end);
                };
                barrier = Some(kind);
                if saw_id {
                    return (has_id.then_some(kind), end);
                }
                i = end;
            }
            _ => {
                let Some(end) = skip_json_value(message, i) else {
                    return (None, i);
                };
                i = end;
            }
        }
        i = skip_ws(message, i);
        match message.get(i) {
            Some(&b',') => i = skip_ws(message, i + 1),
            Some(&b'}') => {
                i += 1;
                break;
            }
            _ => return (None, i),
        }
    }
    (has_id.then_some(barrier).flatten(), i)
}

fn id<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    let raw = Option::<Box<RawValue>>::deserialize(deserializer)?;
    Ok(raw.map(|raw| id_key(raw.get())))
}

/// The one form a request id is held, compared and answered under: a string as serde writes
/// its decoded text, anything else as it was written.
pub fn id_key(json: &str) -> String {
    let json = json.trim();
    let text = serde_json::from_str::<String>(json).and_then(|text| serde_json::to_string(&text));
    text.unwrap_or_else(|_| json.to_string())
}

const HEAD: &[u8] = br#"{"jsonrpc":"2.0","id":"#;
const RESULT: &[u8] = br#","result":"#;
const ERROR: &[u8] = br#","error":"#;

/// Assembled by hand because `body` is already JSON, and decoding a megabyte
/// payload only to wrap it would double the cost.
fn frame(id: &str, key: &[u8], body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(frame_len(id, key, body));
    for part in [HEAD, id.as_bytes(), key, body, b"}"] {
        out.extend_from_slice(part);
    }
    out
}

fn frame_len(id: &str, key: &[u8], body: &[u8]) -> usize {
    HEAD.len() + id.len() + key.len() + body.len() + 1
}

fn error_body(error: &ApiError) -> Vec<u8> {
    serde_json::to_vec(&error.to_object()).unwrap_or_else(|_| {
        br#"{"code":-32603,"message":"encode error","data":{"kind":"internal"}}"#.to_vec()
    })
}

pub fn error_response(id: Option<&str>, error: &ApiError) -> Vec<u8> {
    frame(id.unwrap_or("null"), ERROR, &error_body(error))
}

pub fn result_room(id: &str, max: u64) -> usize {
    usize::try_from(max)
        .unwrap_or(usize::MAX)
        .saturating_sub(frame_len(id, RESULT, b""))
}

/// The reply to `id`, built only when it fits in `max` bytes.
pub fn reply_within(id: &str, outcome: Result<&[u8], &ApiError>, max: u64) -> Option<Vec<u8>> {
    let (key, body) = match outcome {
        Ok(result) => (RESULT, Cow::Borrowed(result)),
        Err(error) => (ERROR, Cow::Owned(error_body(error))),
    };
    (frame_len(id, key, &body) as u64 <= max).then(|| frame(id, key, &body))
}

pub fn notification(method: &str, params: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(params.len() + method.len() + 48);
    out.extend_from_slice(br#"{"jsonrpc":"2.0","method":""#);
    out.extend_from_slice(method.as_bytes());
    out.extend_from_slice(br#"","params":"#);
    out.extend_from_slice(params);
    out.push(b'}');
    out
}

/// `{"sub":3,"seq":7,"data":[…],"dropped":2}` from already encoded events.
pub fn event_params(sub: u64, seq: u64, events: &[Vec<u8>], dropped: u64) -> Vec<u8> {
    let size: usize = events.iter().map(|event| event.len() + 1).sum();
    let mut out = Vec::with_capacity(size + 64);
    out.extend_from_slice(format!("{{\"sub\":{sub},\"seq\":{seq},\"data\":[").as_bytes());
    for (index, event) in events.iter().enumerate() {
        if index > 0 {
            out.push(b',');
        }
        out.extend_from_slice(event);
    }
    out.push(b']');
    if dropped > 0 {
        out.extend_from_slice(format!(",\"dropped\":{dropped}").as_bytes());
    }
    out.push(b'}');
    out
}

pub fn resync_params(sub: u64, seq: u64) -> Vec<u8> {
    format!("{{\"sub\":{sub},\"seq\":{seq},\"resync\":true}}").into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_config_barrier_classifies_standard_reordered_escaped_and_notification_frames() {
        assert_eq!(
            frame_config_barrier(
                br#"{"jsonrpc":"2.0","id":1,"method":"config.apply","params":{}}"#
            ),
            Some(FrameConfigBarrier::Op)
        );
        assert_eq!(
            frame_config_barrier(
                br#"{"jsonrpc":"2.0","id":"2","method":"config.patch","params":{}}"#
            ),
            Some(FrameConfigBarrier::Op)
        );
        assert_eq!(
            frame_config_barrier(br#"{"jsonrpc":"2.0","id":3,"method":"core.init"}"#),
            Some(FrameConfigBarrier::Op)
        );
        assert_eq!(
            frame_config_barrier(br#"{"jsonrpc":"2.0","id":4,"method":"config.sync"}"#),
            Some(FrameConfigBarrier::Sync)
        );
        assert_eq!(
            frame_config_barrier(
                br#"{"jsonrpc":"2.0","id":5,"method":"proxies.list","params":{}}"#
            ),
            None
        );
        assert_eq!(
            frame_config_barrier(br#"{"jsonrpc":"2.0","method":"config.apply","params":{}}"#),
            None
        );
        assert_eq!(
            frame_config_barrier(
                br#"{"jsonrpc":"2.0","id":null,"method":"config.apply","params":{}}"#
            ),
            None
        );
        assert_eq!(
            frame_config_barrier(br#"{"method":"config\u002eapply","id":6,"params":{}}"#),
            Some(FrameConfigBarrier::Op)
        );
        assert_eq!(
            frame_config_barrier(
                br#"{"params":{"nested":{"a":"\"escaped}\""},"arr":[1,2,{"k":true}]},"method":"config.sync","id":7}"#
            ),
            Some(FrameConfigBarrier::Sync)
        );
        assert_eq!(frame_config_barrier(br#"[1,2,3]"#), None);
        assert_eq!(frame_config_barrier(br#"{}"#), None);
        assert_eq!(frame_config_barrier(br#"{"id":1,"method":42}"#), None);
    }

    #[test]
    fn frame_config_barrier_exits_before_scanning_large_params_payload() {
        let apply_prefix =
            br#"{"jsonrpc":"2.0","id":10,"method":"config.apply","params":{"yaml":""#;
        let mut big_apply = apply_prefix.to_vec();
        big_apply.resize(big_apply.len() + 8 * 1024 * 1024, b'a');
        big_apply.extend_from_slice(br#""}}"#);

        let other_prefix =
            br#"{"jsonrpc":"2.0","id":11,"method":"proxies.list","params":{"blob":""#;
        let mut big_other = other_prefix.to_vec();
        big_other.resize(big_other.len() + 8 * 1024 * 1024, b'b');
        big_other.extend_from_slice(br#""}}"#);

        let null_id_prefix =
            br#"{"jsonrpc":"2.0","id":null,"method":"config.apply","params":{"yaml":""#;
        let mut big_null_id = null_id_prefix.to_vec();
        big_null_id.resize(big_null_id.len() + 8 * 1024 * 1024, b'c');
        big_null_id.extend_from_slice(br#""}}"#);

        let (apply_kind, apply_scanned) = frame_config_barrier_scanned(&big_apply);
        assert_eq!(apply_kind, Some(FrameConfigBarrier::Op));
        assert!(
            apply_scanned < apply_prefix.len(),
            "scanned past prefix into params: {apply_scanned} >= {}",
            apply_prefix.len()
        );

        let (other_kind, other_scanned) = frame_config_barrier_scanned(&big_other);
        assert_eq!(other_kind, None);
        assert!(
            other_scanned < other_prefix.len(),
            "scanned past prefix into params: {other_scanned} >= {}",
            other_prefix.len()
        );

        let (null_kind, null_scanned) = frame_config_barrier_scanned(&big_null_id);
        assert_eq!(null_kind, None);
        assert!(
            null_scanned < null_id_prefix.len(),
            "scanned past prefix into params: {null_scanned} >= {}",
            null_id_prefix.len()
        );
    }
}
