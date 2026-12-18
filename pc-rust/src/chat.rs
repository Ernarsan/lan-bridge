use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};

/// Wire prefix inside `Message::Text` identifying a serialized `ChatEnvelope`.
pub const CHAT_PREFIX: &str = "__LBCHAT_V1__";
/// Maximum number of retained chat messages per store.
pub const CHAT_HISTORY_LIMIT: usize = 500;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChatMessage {
    pub id: String,
    pub ts_ms: u64,
    pub sender_fp: String,
    pub sender_name: String,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChatEnvelope {
    pub kind: String,
    pub messages: Vec<ChatMessage>,
    pub cleared_before_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct ChatStore {
    pub messages: Vec<ChatMessage>,
    pub cleared_before_ms: u64,
}

impl ChatStore {
    pub fn load_from_file(path: &Path) -> Self {
        let Ok(raw) = fs::read_to_string(path) else {
            return Self::default();
        };
        let mut store: Self = serde_json::from_str(&raw).unwrap_or_default();
        store.normalize();
        store
    }

    pub fn save_to_file(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(self).map_err(io::Error::other)?;
        fs::write(path, json)
    }

    /// Appends a new local outgoing/incoming message using current timestamp and random hex ID.
    pub fn append_local(
        &mut self,
        sender_fp: &str,
        sender_name: &str,
        text: &str,
    ) -> ChatMessage {
        let ts_ms = now_unix_ms().max(self.cleared_before_ms.saturating_add(1));
        let msg = ChatMessage {
            id: new_message_id(),
            ts_ms,
            sender_fp: sender_fp.to_owned(),
            sender_name: sender_name.to_owned(),
            text: text.to_owned(),
        };
        self.messages.push(msg.clone());
        self.normalize();
        msg
    }

    /// Merges remote chat history + tombstone cutoff into `self` (CRDT G-Set + LWW clear cutoff).
    /// Returns `true` if `self` changed.
    pub fn merge(&mut self, remote_messages: Vec<ChatMessage>, remote_cleared_before_ms: u64) -> bool {
        let prev = self.clone();
        self.cleared_before_ms = self.cleared_before_ms.max(remote_cleared_before_ms);
        for m in remote_messages {
            self.messages.push(m);
        }
        self.normalize();
        *self != prev
    }

    /// Clears all messages up to `now` (and propagates tombstone cutoff to the peer on sync).
    pub fn clear_now(&mut self) {
        let now = now_unix_ms();
        let max_msg_ts = self.messages.iter().map(|m| m.ts_ms).max().unwrap_or(0);
        self.cleared_before_ms = self.cleared_before_ms.max(now).max(max_msg_ts);
        self.messages.clear();
    }

    pub fn make_envelope(&self, kind: &str) -> ChatEnvelope {
        ChatEnvelope {
            kind: kind.to_owned(),
            messages: self.messages.clone(),
            cleared_before_ms: self.cleared_before_ms,
        }
    }

    pub fn encode_envelope(&self, kind: &str) -> Result<String, serde_json::Error> {
        encode_envelope(&self.make_envelope(kind))
    }

    fn normalize(&mut self) {
        let cutoff = self.cleared_before_ms;
        let mut by_id: HashMap<String, ChatMessage> = HashMap::with_capacity(self.messages.len());
        for m in self.messages.drain(..) {
            if m.ts_ms <= cutoff {
                continue;
            }
            by_id.entry(m.id.clone()).or_insert(m);
        }
        let mut merged: Vec<ChatMessage> = by_id.into_values().collect();
        merged.sort_by(|a, b| a.ts_ms.cmp(&b.ts_ms).then_with(|| a.id.cmp(&b.id)));
        if merged.len() > CHAT_HISTORY_LIMIT {
            let excess = merged.len() - CHAT_HISTORY_LIMIT;
            merged.drain(..excess);
        }
        self.messages = merged;
    }
}

pub fn encode_envelope(env: &ChatEnvelope) -> Result<String, serde_json::Error> {
    let json = serde_json::to_string(env)?;
    Ok(format!("{CHAT_PREFIX}{json}"))
}

pub fn decode_envelope(raw: &str) -> Option<ChatEnvelope> {
    let payload = raw.strip_prefix(CHAT_PREFIX)?;
    serde_json::from_str::<ChatEnvelope>(payload).ok()
}

pub fn new_message_id() -> String {
    let mut bytes = [0u8; 8];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crdt_merge_dedup_sort_and_clear_cutoff() {
        let mut pc = ChatStore::default();
        let mut phone = ChatStore::default();

        pc.messages.push(ChatMessage {
            id: "a1".to_owned(),
            ts_ms: 1000,
            sender_fp: "pc01".to_owned(),
            sender_name: "PC".to_owned(),
            text: "Hello from PC".to_owned(),
        });
        phone.messages.push(ChatMessage {
            id: "b1".to_owned(),
            ts_ms: 1500,
            sender_fp: "ip01".to_owned(),
            sender_name: "iPhone".to_owned(),
            text: "Hello from iPhone".to_owned(),
        });
        phone.messages.push(ChatMessage {
            id: "a1".to_owned(),
            ts_ms: 1000,
            sender_fp: "pc01".to_owned(),
            sender_name: "PC".to_owned(),
            text: "Hello from PC".to_owned(),
        });

        let pc_snapshot = pc.messages.clone();
        assert!(pc.merge(phone.messages.clone(), phone.cleared_before_ms));
        assert!(phone.merge(pc_snapshot, pc.cleared_before_ms));
        assert_eq!(pc, phone);
        assert_eq!(pc.messages.len(), 2);
        assert_eq!(pc.messages[0].id, "a1");
        assert_eq!(pc.messages[1].id, "b1");

        // Clear on phone removes old messages, newer message on PC survives
        phone.cleared_before_ms = 1200;
        phone.messages.retain(|m| m.ts_ms > 1200);
        assert!(pc.merge(phone.messages.clone(), phone.cleared_before_ms));
        assert_eq!(pc.messages.len(), 1);
        assert_eq!(pc.messages[0].id, "b1");
    }

    #[test]
    fn envelope_roundtrip_and_plain_text_ignore() {
        let mut store = ChatStore::default();
        store.append_local("fp1", "PC", "Тест 🚀");
        let wire = store.encode_envelope("sync_req").unwrap();
        assert!(wire.starts_with(CHAT_PREFIX));

        let decoded = decode_envelope(&wire).expect("valid envelope");
        assert_eq!(decoded.kind, "sync_req");
        assert_eq!(decoded.messages, store.messages);

        assert!(decode_envelope("Обычное сообщение").is_none());
    }
}
