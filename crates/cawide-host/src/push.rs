use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use base64::Engine as _;
use cawide_protocol::types::{
    AgentState, AgentStatus, PushChannel, PushChannelV2, PUSH_CAP_E2E_CONTENT,
    PUSH_CAP_LIVE_ACTIVITY, PUSH_CAP_PUSH_TO_START,
};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use parking_lot::Mutex;
use rand::RngCore as _;
use serde::{Deserialize, Serialize};

use crate::auth::AuthorizedKeysStore;
use crate::cloud::client::{CloudClient, CloudConfig};

const MAX_ENC_BASE64_LEN: usize = 2800;
const MAX_PLAINTEXT_JSON_BYTES: usize = (MAX_ENC_BASE64_LEN / 4) * 3 - 28;
const TOOL_STEP_COALESCE_WINDOW: Duration = Duration::from_secs(20);
pub const MAX_NOTE_CHARS: usize = 1024;
pub const MAX_APPROVAL_PUSH_DELAY_MS: u64 = 10_000;

pub fn sanitize_annotate_note(raw: &str) -> Result<String, String> {
    if raw.len() > 8192 {
        return Err("note exceeds maximum length".into());
    }
    let cleaned: String = raw
        .chars()
        .filter(|&c| c == '\n' || c == '\t' || (!c.is_control() && c != '\x1b'))
        .take(MAX_NOTE_CHARS)
        .collect();
    if cleaned.trim().is_empty() {
        return Err("note cannot be empty".into());
    }
    Ok(cleaned)
}

struct PendingApproval {
    alert: AgentAlert,
    cancel_tx: Option<tokio::sync::oneshot::Sender<()>>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentAlertKind {
    NeedsApproval,
    NeedsInput,
    NeedsReview,
    Finished,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AlertDetail {
    pub actionable: bool,
    pub project: Option<String>,
    pub session_title: Option<String>,
    pub prompt: Option<String>,
    pub options: Vec<String>,
    pub summary: Option<String>,
    pub error: Option<String>,
    pub duration_secs: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentAlert {
    pub session_id: String,
    pub agent: String,
    pub kind: AgentAlertKind,
    pub attention_id: u64,
    pub detail: AlertDetail,
}

impl AgentAlertKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NeedsApproval => "needs_approval",
            Self::NeedsInput => "needs_input",
            Self::NeedsReview => "needs_review",
            Self::Finished => "finished",
            Self::Failed => "failed",
        }
    }

    pub fn legacy_str(self) -> &'static str {
        match self {
            Self::NeedsApproval | Self::NeedsInput | Self::NeedsReview => "needs_approval",
            Self::Finished => "finished",
            Self::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivityPhase {
    Working,
    Waiting,
    Done,
    Failed,
}

impl ActivityPhase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Working => "working",
            Self::Waiting => "waiting",
            Self::Done => "done",
            Self::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivityEventKind {
    Update,
    End,
}

impl ActivityEventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Update => "update",
            Self::End => "end",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivityUpdateEvent {
    pub session_id: String,
    pub agent: String,
    pub phase: ActivityPhase,
    pub event: ActivityEventKind,
    pub ts: u64,
    pub started_at: u64,
    pub prompt_id: Option<u64>,
    pub is_tool_step: bool,
    pub dismiss_immediately: bool,
    pub detail: AlertDetail,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AlertPlaintext {
    pub host_node_id: String,
    pub session_id: String,
    pub prompt_id: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phase: Option<String>,
    pub actionable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prompt: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub options: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_secs: Option<u64>,
}

pub fn encrypt_push_payload(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<String, String> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| "encryption failed".to_string())?;
    let mut combined = Vec::with_capacity(12 + ciphertext.len());
    combined.extend_from_slice(nonce);
    combined.extend_from_slice(&ciphertext);
    Ok(base64::engine::general_purpose::STANDARD.encode(combined))
}

fn truncate_chars_ellipsis(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    if max_chars == 0 {
        return String::new();
    }
    let keep = max_chars.saturating_sub(1);
    let mut out: String = s.chars().take(keep).collect();
    out.push('…');
    out
}

fn shrink_opt_string(field: &mut Option<String>, target_chars: usize) -> bool {
    let Some(s) = field else {
        return false;
    };
    if target_chars == 0 {
        *field = None;
        return true;
    }
    if s.chars().count() > target_chars {
        *s = truncate_chars_ellipsis(s, target_chars);
        return true;
    }
    false
}

fn serialize_bounded_plaintext(mut pt: AlertPlaintext) -> Result<Vec<u8>, String> {
    let mut bytes = serde_json::to_vec(&pt).map_err(|e| e.to_string())?;
    if bytes.len() <= MAX_PLAINTEXT_JSON_BYTES {
        return Ok(bytes);
    }

    for limit in [400usize, 160, 64, 0] {
        if shrink_opt_string(&mut pt.prompt, limit) {
            bytes = serde_json::to_vec(&pt).map_err(|e| e.to_string())?;
            if bytes.len() <= MAX_PLAINTEXT_JSON_BYTES {
                return Ok(bytes);
            }
        }
    }
    for limit in [240usize, 120, 48, 0] {
        if shrink_opt_string(&mut pt.summary, limit) {
            bytes = serde_json::to_vec(&pt).map_err(|e| e.to_string())?;
            if bytes.len() <= MAX_PLAINTEXT_JSON_BYTES {
                return Ok(bytes);
            }
        }
    }
    if pt.options.is_some() {
        if let Some(opts) = &mut pt.options {
            for opt in opts.iter_mut() {
                if opt.chars().count() > 40 {
                    *opt = truncate_chars_ellipsis(opt, 40);
                }
            }
        }
        loop {
            bytes = serde_json::to_vec(&pt).map_err(|e| e.to_string())?;
            if bytes.len() <= MAX_PLAINTEXT_JSON_BYTES {
                return Ok(bytes);
            }
            let empty_now = if let Some(opts) = &mut pt.options {
                opts.pop();
                opts.is_empty()
            } else {
                true
            };
            if empty_now {
                pt.options = None;
                break;
            }
        }
        bytes = serde_json::to_vec(&pt).map_err(|e| e.to_string())?;
        if bytes.len() <= MAX_PLAINTEXT_JSON_BYTES {
            return Ok(bytes);
        }
    }
    for limit in [240usize, 120, 48, 0] {
        if shrink_opt_string(&mut pt.error, limit) {
            bytes = serde_json::to_vec(&pt).map_err(|e| e.to_string())?;
            if bytes.len() <= MAX_PLAINTEXT_JSON_BYTES {
                return Ok(bytes);
            }
        }
    }
    for limit in [64usize, 0] {
        let _ = shrink_opt_string(&mut pt.session_title, limit);
        let _ = shrink_opt_string(&mut pt.project, limit);
        let _ = shrink_opt_string(&mut pt.host_name, limit);
        bytes = serde_json::to_vec(&pt).map_err(|e| e.to_string())?;
        if bytes.len() <= MAX_PLAINTEXT_JSON_BYTES {
            return Ok(bytes);
        }
    }
    if pt.duration_secs.take().is_some() {
        bytes = serde_json::to_vec(&pt).map_err(|e| e.to_string())?;
        if bytes.len() <= MAX_PLAINTEXT_JSON_BYTES {
            return Ok(bytes);
        }
    }
    Err("encrypted push payload exceeds size limit".into())
}

fn encrypt_alert_plaintext(
    key_bytes: &[u8],
    aad: &str,
    pt: AlertPlaintext,
) -> Result<String, String> {
    let key: [u8; 32] = key_bytes
        .try_into()
        .map_err(|_| "invalid content key length".to_string())?;
    let plaintext = serialize_bounded_plaintext(pt)?;
    let mut nonce = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    encrypt_push_payload(&key, &nonce, aad.as_bytes(), &plaintext)
}

pub fn build_notify_payload(
    channel: &PushChannelV2,
    host_node_id: &str,
    host_name: &str,
    alert: &AgentAlert,
    host_epoch: u64,
) -> Result<serde_json::Value, String> {
    if (channel.caps & PUSH_CAP_E2E_CONTENT) != 0 {
        if channel.content_key.len() != 32 {
            return Err("invalid content key".into());
        }
        let kind_str = alert.kind.as_str();
        let aad = format!(
            "cawide-push/1|{host_node_id}|{}|{}|{kind_str}",
            alert.session_id, alert.attention_id
        );
        let pt = AlertPlaintext {
            host_node_id: host_node_id.to_string(),
            session_id: alert.session_id.clone(),
            prompt_id: alert.attention_id,
            kind: Some(kind_str.to_string()),
            phase: None,
            actionable: alert.detail.actionable,
            host_name: Some(host_name.to_string()),
            project: alert.detail.project.clone(),
            session_title: alert.detail.session_title.clone(),
            prompt: alert.detail.prompt.clone(),
            options: (!alert.detail.options.is_empty()).then(|| alert.detail.options.clone()),
            summary: alert.detail.summary.clone(),
            error: alert.detail.error.clone(),
            duration_secs: alert.detail.duration_secs,
        };
        let enc = encrypt_alert_plaintext(&channel.content_key, &aad, pt)?;
        Ok(serde_json::json!({
            "channel_id": channel.channel_id,
            "host_node_id": host_node_id,
            "host_epoch": host_epoch,
            "session_id": alert.session_id,
            "agent": alert.agent,
            "kind": kind_str,
            "prompt_id": alert.attention_id,
            "enc": enc,
        }))
    } else {
        Ok(serde_json::json!({
            "channel_id": channel.channel_id,
            "host_node_id": host_node_id,
            "host_name": host_name,
            "host_epoch": host_epoch,
            "session_id": alert.session_id,
            "agent": alert.agent,
            "kind": alert.kind.legacy_str(),
        }))
    }
}

pub fn build_activity_payload(
    channel: &PushChannelV2,
    host_node_id: &str,
    host_name: &str,
    ev: &ActivityUpdateEvent,
    host_epoch: u64,
) -> Result<serde_json::Value, String> {
    let phase_str = ev.phase.as_str();
    let prompt_id_or_zero = ev.prompt_id.unwrap_or(0);
    let enc = if (channel.caps & PUSH_CAP_E2E_CONTENT) != 0 {
        if channel.content_key.len() != 32 {
            return Err("invalid content key".into());
        }
        let aad = format!(
            "cawide-la/1|{host_node_id}|{}|{prompt_id_or_zero}|{phase_str}",
            ev.session_id
        );
        let pt = AlertPlaintext {
            host_node_id: host_node_id.to_string(),
            session_id: ev.session_id.clone(),
            prompt_id: prompt_id_or_zero,
            kind: None,
            phase: Some(phase_str.to_string()),
            actionable: ev.detail.actionable,
            host_name: Some(host_name.to_string()),
            project: ev.detail.project.clone(),
            session_title: ev.detail.session_title.clone(),
            prompt: ev.detail.prompt.clone(),
            options: (!ev.detail.options.is_empty()).then(|| ev.detail.options.clone()),
            summary: ev.detail.summary.clone(),
            error: ev.detail.error.clone(),
            duration_secs: ev.detail.duration_secs,
        };
        Some(encrypt_alert_plaintext(&channel.content_key, &aad, pt)?)
    } else {
        None
    };

    let mut content_state = serde_json::Map::new();
    content_state.insert("v".into(), serde_json::json!(1));
    content_state.insert("phase".into(), serde_json::json!(phase_str));
    content_state.insert("agent".into(), serde_json::json!(ev.agent));
    content_state.insert("startedAt".into(), serde_json::json!(ev.started_at));
    if let Some(pid) = ev.prompt_id {
        content_state.insert("promptId".into(), serde_json::json!(pid));
    }
    if let Some(enc_str) = enc {
        content_state.insert("enc".into(), serde_json::json!(enc_str));
    }

    let mut body = serde_json::Map::new();
    body.insert("channel_id".into(), serde_json::json!(channel.channel_id));
    body.insert("host_node_id".into(), serde_json::json!(host_node_id));
    body.insert("host_epoch".into(), serde_json::json!(host_epoch));
    body.insert("session_id".into(), serde_json::json!(ev.session_id));
    body.insert("event".into(), serde_json::json!(ev.event.as_str()));
    body.insert("ts".into(), serde_json::json!(ev.ts));
    if ev.dismiss_immediately && ev.event == ActivityEventKind::End {
        body.insert("dismiss_immediately".into(), serde_json::json!(true));
    }
    body.insert(
        "content_state".into(),
        serde_json::Value::Object(content_state),
    );
    if (channel.caps & PUSH_CAP_PUSH_TO_START) != 0 && ev.event == ActivityEventKind::Update {
        body.insert(
            "start_attributes".into(),
            serde_json::json!({
                "hostNodeId": host_node_id,
                "hostEpoch": host_epoch,
                "sessionId": ev.session_id,
                "agent": ev.agent,
            }),
        );
    }
    Ok(serde_json::Value::Object(body))
}

pub fn alert_for_transition(
    old: Option<&AgentState>,
    new: Option<&AgentState>,
) -> Option<AgentAlertKind> {
    let Some(new_s) = new else {
        if let Some(old_s) = old {
            match old_s.status {
                AgentStatus::Thinking { .. } | AgentStatus::WaitingForInput { .. } => {
                    return Some(AgentAlertKind::Failed);
                }
                AgentStatus::Idle | AgentStatus::Completed { .. } => return None,
            }
        }
        return None;
    };

    match &new_s.status {
        AgentStatus::WaitingForInput { .. } => {
            if let Some(old_s) = old {
                if old_s.agent == new_s.agent
                    && matches!(old_s.status, AgentStatus::WaitingForInput { .. })
                {
                    return None;
                }
            }
            Some(AgentAlertKind::NeedsApproval)
        }
        AgentStatus::Completed { .. } => {
            if let Some(old_s) = old {
                if old_s.agent == new_s.agent
                    && (matches!(old_s.status, AgentStatus::Thinking { .. })
                        || matches!(old_s.status, AgentStatus::WaitingForInput { .. }))
                {
                    return Some(AgentAlertKind::Finished);
                }
            }
            None
        }
        _ => None,
    }
}

pub fn alert_kind_for_attention(kind: &crate::agent::map::AttentionKind) -> AgentAlertKind {
    match kind {
        crate::agent::map::AttentionKind::Approval => AgentAlertKind::NeedsApproval,
        crate::agent::map::AttentionKind::Ask { .. }
        | crate::agent::map::AttentionKind::TextQuestion => AgentAlertKind::NeedsInput,
        crate::agent::map::AttentionKind::Plan { .. } => AgentAlertKind::NeedsReview,
    }
}

#[allow(clippy::too_many_arguments)]
pub fn alert_for_tracker_transition(
    old: Option<&AgentState>,
    new: Option<&AgentState>,
    old_head_id: Option<u64>,
    old_head_key: Option<&str>,
    new_head: Option<&crate::agent::tracker::Attention>,
    outcome: &crate::agent::map::TurnOutcome,
    old_turn_started_at: Option<u64>,
    now_secs: u64,
) -> Option<AgentAlertKind> {
    let Some(new_s) = new else {
        if let Some(old_s) = old {
            if matches!(
                old_s.status,
                AgentStatus::Thinking { .. } | AgentStatus::WaitingForInput { .. }
            ) {
                return Some(AgentAlertKind::Failed);
            }
        }
        return None;
    };

    match &new_s.status {
        AgentStatus::WaitingForInput { .. } => {
            if let Some(head) = new_head {
                if !head.actionable && head.key.as_deref().is_some_and(|k| Some(k) == old_head_key)
                {
                    return None;
                }
                if old_head_id != Some(head.id) {
                    return Some(alert_kind_for_attention(&head.kind));
                }
                return None;
            }
            if let Some(old_s) = old {
                if old_s.agent == new_s.agent
                    && matches!(old_s.status, AgentStatus::WaitingForInput { .. })
                {
                    return None;
                }
            }
            Some(AgentAlertKind::NeedsApproval)
        }
        AgentStatus::Completed { .. } => {
            if matches!(outcome, crate::agent::map::TurnOutcome::Failed { .. }) {
                let already_same = old.is_some_and(|old_s| {
                    old_s.agent == new_s.agent && old_s.status == new_s.status
                });
                return (!already_same).then_some(AgentAlertKind::Failed);
            }
            let had_active_turn = old.is_some_and(|old_s| {
                old_s.agent == new_s.agent
                    && matches!(
                        old_s.status,
                        AgentStatus::Thinking { .. } | AgentStatus::WaitingForInput { .. }
                    )
            }) || old_turn_started_at
                .is_some_and(|started| now_secs.saturating_sub(started) < 1800);
            if had_active_turn {
                Some(AgentAlertKind::Finished)
            } else {
                None
            }
        }
        _ => None,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct StoredChannel {
    channel_id: String,
    secret: String,
    #[serde(default)]
    content_key: Vec<u8>,
    #[serde(default)]
    caps: u32,
}

impl From<StoredChannel> for PushChannelV2 {
    fn from(s: StoredChannel) -> Self {
        Self {
            channel_id: s.channel_id,
            secret: s.secret,
            content_key: s.content_key,
            caps: s.caps,
        }
    }
}

impl From<&PushChannelV2> for StoredChannel {
    fn from(c: &PushChannelV2) -> Self {
        Self {
            channel_id: c.channel_id.clone(),
            secret: c.secret.clone(),
            content_key: c.content_key.clone(),
            caps: c.caps,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct ChannelsFile {
    channels: HashMap<String, StoredChannel>,
}

fn validate_channel_id_and_secret(channel_id: &str, secret: &str) -> Result<(), String> {
    if channel_id.is_empty()
        || channel_id.len() > 64
        || !channel_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-')
    {
        return Err("invalid push channel".into());
    }
    if secret.len() != 64
        || !secret
            .chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
    {
        return Err("invalid push channel".into());
    }
    Ok(())
}

fn validate_channel(channel: &PushChannel) -> Result<(), String> {
    validate_channel_id_and_secret(&channel.channel_id, &channel.secret)
}

fn validate_channel_v2(channel: &PushChannelV2) -> Result<(), String> {
    validate_channel_id_and_secret(&channel.channel_id, &channel.secret)?;
    if channel.caps & PUSH_CAP_E2E_CONTENT != 0 {
        if channel.content_key.len() != 32 {
            return Err("invalid content key".into());
        }
    } else if !channel.content_key.is_empty() {
        return Err("invalid content key".into());
    }
    Ok(())
}

fn save_channels_atomic(
    config_dir: &Path,
    channels: &HashMap<String, PushChannelV2>,
) -> Result<(), String> {
    if !config_dir.exists() {
        let _ = std::fs::create_dir_all(config_dir);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(config_dir, std::fs::Permissions::from_mode(0o700));
        }
    }
    let file = ChannelsFile {
        channels: channels
            .iter()
            .map(|(k, v)| (k.clone(), StoredChannel::from(v)))
            .collect(),
    };
    let content = serde_json::to_vec_pretty(&file).map_err(|e| e.to_string())?;
    let path = config_dir.join("push-channels.json");
    let mut temp = tempfile::NamedTempFile::new_in(config_dir)
        .map_err(|e| format!("failed to create temp file: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = temp
            .as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600));
    }
    temp.write_all(&content)
        .map_err(|e| format!("failed to write channels file: {e}"))?;
    temp.flush()
        .map_err(|e| format!("failed to flush channels file: {e}"))?;
    temp.persist(&path)
        .map_err(|e| format!("failed to persist channels file: {e}"))?;
    Ok(())
}

fn approval_push_delay_from_env() -> u64 {
    match std::env::var("CAWIDE_APPROVAL_PUSH_DELAY_MS") {
        Ok(raw) => match raw.trim().parse::<u64>() {
            Ok(val) => {
                if val > MAX_APPROVAL_PUSH_DELAY_MS {
                    tracing::warn!(
                        raw = %raw,
                        capped = MAX_APPROVAL_PUSH_DELAY_MS,
                        "CAWIDE_APPROVAL_PUSH_DELAY_MS exceeds maximum, capping"
                    );
                    MAX_APPROVAL_PUSH_DELAY_MS
                } else {
                    val
                }
            }
            Err(e) => {
                tracing::warn!(
                    raw = %raw,
                    error = %e,
                    "invalid CAWIDE_APPROVAL_PUSH_DELAY_MS; defaulting to 0"
                );
                0
            }
        },
        Err(_) => 0,
    }
}

struct PrunedChannels {
    snapshot: Option<HashMap<String, PushChannelV2>>,
    deliverable: Vec<(String, PushChannelV2)>,
}

pub struct PushService {
    config_dir: PathBuf,
    auth: Arc<AuthorizedKeysStore>,
    host_node_id: [u8; 32],
    host_secret: [u8; 32],
    channels: Mutex<HashMap<String, PushChannelV2>>,
    cloud: Option<Arc<CloudClient>>,
    approval_push_delay: AtomicU64,
    registry: OnceLock<Arc<crate::net::registry::SessionRegistry>>,
    warned_no_registry: AtomicBool,
    pending_approvals: Mutex<HashMap<u64, PendingApproval>>,
    next_pending_id: AtomicU64,
}

impl std::fmt::Debug for PushService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PushService")
            .field("host_node_id", &self.host_node_id)
            .field("channels_count", &self.channels.lock().len())
            .finish()
    }
}

impl PushService {
    pub fn open(
        config_dir: &Path,
        auth: Arc<AuthorizedKeysStore>,
        host_node_id: [u8; 32],
        host_secret: [u8; 32],
    ) -> Arc<Self> {
        let cloud = CloudConfig::from_env()
            .ok()
            .and_then(|cfg| CloudClient::new(&cfg).ok())
            .map(Arc::new);
        Self::open_with_cloud(config_dir, auth, host_node_id, host_secret, cloud)
    }

    pub fn open_with_cloud(
        config_dir: &Path,
        auth: Arc<AuthorizedKeysStore>,
        host_node_id: [u8; 32],
        host_secret: [u8; 32],
        cloud: Option<Arc<CloudClient>>,
    ) -> Arc<Self> {
        let channels_path = config_dir.join("push-channels.json");
        let initial_channels = if channels_path.exists() {
            match std::fs::read(&channels_path) {
                Ok(bytes) => match serde_json::from_slice::<ChannelsFile>(&bytes) {
                    Ok(file) => file
                        .channels
                        .into_iter()
                        .filter_map(|(k, v)| {
                            let ch = PushChannelV2::from(v);
                            match validate_channel_v2(&ch) {
                                Ok(()) => Some((k, ch)),
                                Err(e) => {
                                    tracing::warn!(client = %k, error = %e, "ignoring invalid stored push channel");
                                    None
                                }
                            }
                        })
                        .collect(),
                    Err(e) => {
                        tracing::warn!(error = %e, "failed to parse push-channels.json");
                        HashMap::new()
                    }
                },
                Err(e) => {
                    tracing::warn!(error = %e, "failed to read push-channels.json");
                    HashMap::new()
                }
            }
        } else {
            HashMap::new()
        };

        Arc::new(Self {
            config_dir: config_dir.to_path_buf(),
            auth,
            host_node_id,
            host_secret,
            channels: Mutex::new(initial_channels),
            cloud,
            approval_push_delay: AtomicU64::new(approval_push_delay_from_env()),
            registry: OnceLock::new(),
            warned_no_registry: AtomicBool::new(false),
            pending_approvals: Mutex::new(HashMap::new()),
            next_pending_id: AtomicU64::new(1),
        })
    }

    /// Drops channels whose client is no longer authorized and persists the result. Called
    /// immediately after a managed revocation so durable push bindings don't outlive the trust.
    pub async fn prune_channels(&self) {
        let PrunedChannels { snapshot, .. } = self.prune_and_snapshot_channels();
        if let Some(snapshot) = snapshot {
            let config_dir = self.config_dir.clone();
            match tokio::task::spawn_blocking(move || save_channels_atomic(&config_dir, &snapshot))
                .await
            {
                Ok(Ok(())) => {}
                Ok(Err(e)) => tracing::warn!("failed to save pruned push channels: {e}"),
                Err(e) => tracing::warn!("prune push channels task failed: {e}"),
            }
        }
    }

    pub async fn set_channel(
        &self,
        client: [u8; 32],
        channel: Option<PushChannel>,
    ) -> Result<(), String> {
        if let Some(ch) = &channel {
            validate_channel(ch)?;
        }
        let v2 = channel.map(|ch| PushChannelV2 {
            channel_id: ch.channel_id,
            secret: ch.secret,
            content_key: Vec::new(),
            caps: 0,
        });
        self.store_channel(client, v2).await
    }

    pub async fn set_channel_v2(
        &self,
        client: [u8; 32],
        channel: Option<PushChannelV2>,
    ) -> Result<(), String> {
        if let Some(ch) = &channel {
            validate_channel_v2(ch)?;
        }
        self.store_channel(client, channel).await
    }

    async fn store_channel(
        &self,
        client: [u8; 32],
        channel: Option<PushChannelV2>,
    ) -> Result<(), String> {
        let client_hex = hex::encode(client);
        let snapshot = {
            let mut map = self.channels.lock();
            if let Some(ch) = channel {
                map.insert(client_hex, ch);
            } else {
                map.remove(&client_hex);
            }
            map.clone()
        };
        let config_dir = self.config_dir.clone();
        tokio::task::spawn_blocking(move || save_channels_atomic(&config_dir, &snapshot))
            .await
            .map_err(|e| e.to_string())?
    }

    async fn remove_channel_if_matches(
        &self,
        client_hex: &str,
        expected: &PushChannelV2,
    ) -> Result<(), String> {
        let snapshot = {
            let mut map = self.channels.lock();
            let matches = map.get(client_hex).is_some_and(|cur| {
                cur.channel_id == expected.channel_id && cur.secret == expected.secret
            });
            if !matches {
                return Ok(());
            }
            map.remove(client_hex);
            map.clone()
        };
        let config_dir = self.config_dir.clone();
        tokio::task::spawn_blocking(move || save_channels_atomic(&config_dir, &snapshot))
            .await
            .map_err(|e| e.to_string())?
    }
    pub fn deliverable_channels(&self) -> Vec<(String, PushChannel)> {
        self.deliverable_channels_v2()
            .into_iter()
            .map(|(k, v)| {
                (
                    k,
                    PushChannel {
                        channel_id: v.channel_id,
                        secret: v.secret,
                    },
                )
            })
            .collect()
    }

    fn prune_and_snapshot_channels(&self) -> PrunedChannels {
        let mut map = self.channels.lock();
        let mut pruned = false;
        map.retain(|client_hex, _| {
            let mut key = [0u8; 32];
            if hex::decode_to_slice(client_hex, &mut key).is_ok() && self.auth.is_authorized(&key) {
                true
            } else {
                pruned = true;
                false
            }
        });
        let deliverable = map
            .iter()
            .filter(|(client_hex, _)| {
                let mut key = [0u8; 32];
                hex::decode_to_slice(client_hex, &mut key).is_ok()
                    && self.auth.is_session_authorized(&key)
            })
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        PrunedChannels {
            snapshot: pruned.then(|| map.clone()),
            deliverable,
        }
    }

    pub fn deliverable_channels_v2(&self) -> Vec<(String, PushChannelV2)> {
        let PrunedChannels {
            snapshot,
            deliverable,
        } = self.prune_and_snapshot_channels();
        if let Some(snapshot) = snapshot {
            if let Err(e) = save_channels_atomic(&self.config_dir, &snapshot) {
                tracing::warn!("failed to save pruned push channels: {e}");
            }
        }
        deliverable
    }

    async fn deliverable_channels_v2_async(&self) -> Vec<(String, PushChannelV2)> {
        let PrunedChannels {
            snapshot,
            deliverable,
        } = self.prune_and_snapshot_channels();
        if let Some(snapshot) = snapshot {
            let config_dir = self.config_dir.clone();
            match tokio::runtime::Handle::try_current() {
                Ok(handle) => {
                    if let Err(e) = handle
                        .spawn_blocking(move || save_channels_atomic(&config_dir, &snapshot))
                        .await
                    {
                        tracing::warn!("failed to save pruned push channels: {e}");
                    }
                }
                Err(_) => {
                    if let Err(e) = save_channels_atomic(&config_dir, &snapshot) {
                        tracing::warn!("failed to save pruned push channels: {e}");
                    }
                }
            }
        }
        deliverable
    }

    pub fn approval_push_delay_ms(&self) -> u64 {
        self.approval_push_delay.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub fn set_approval_push_delay_ms(&self, ms: u64) {
        let capped = ms.min(MAX_APPROVAL_PUSH_DELAY_MS);
        self.approval_push_delay.store(capped, Ordering::Relaxed);
    }

    pub fn set_registry(&self, registry: Arc<crate::net::registry::SessionRegistry>) {
        let _ = self.registry.set(registry);
    }

    fn is_prompt_still_open(&self, session_id: &str, attention_id: u64, prompt: &str) -> bool {
        match self.registry.get() {
            Some(reg) => reg.is_prompt_open(session_id, attention_id, prompt),
            None => {
                if self.approval_push_delay_ms() > 0
                    && !self.warned_no_registry.swap(true, Ordering::Relaxed)
                {
                    tracing::warn!(
                        "approval push delay configured but SessionRegistry is not registered on PushService; cannot verify prompt resolution"
                    );
                }
                true
            }
        }
    }

    #[cfg(test)]
    pub fn pending_approvals_count(&self) -> usize {
        self.pending_approvals.lock().len()
    }

    fn take_pending(
        &self,
        session_id: &str,
        prompt_id: u64,
        prompt: &str,
    ) -> Option<PendingApproval> {
        if prompt_id == 0 && prompt.is_empty() {
            return None;
        }

        let mut pending_lock = self.pending_approvals.lock();
        let mut matched_id = None;
        for (&id, entry) in pending_lock.iter() {
            if entry.alert.session_id == session_id {
                let id_matches = prompt_id != 0 && entry.alert.attention_id == prompt_id;
                let text_matches = prompt_id == 0
                    && !prompt.is_empty()
                    && entry.alert.detail.prompt.as_deref() == Some(prompt);
                if id_matches || text_matches {
                    matched_id = Some(id);
                    break;
                }
            }
        }
        matched_id.and_then(|id| pending_lock.remove(&id))
    }

    pub fn cancel_pending_approval(&self, session_id: &str, prompt_id: u64, prompt: &str) -> bool {
        if let Some(mut pending) = self.take_pending(session_id, prompt_id, prompt) {
            if let Some(cancel_tx) = pending.cancel_tx.take() {
                let _ = cancel_tx.send(());
            }
            true
        } else {
            false
        }
    }

    pub async fn annotate_pending_approval(
        self: &Arc<Self>,
        session_id: &str,
        prompt_id: u64,
        prompt: &str,
        note: String,
    ) -> Result<(), String> {
        let clean_note = sanitize_annotate_note(&note)?;

        let Some(mut pending) = self.take_pending(session_id, prompt_id, prompt) else {
            return Err("no pending alert for prompt".into());
        };

        if !self.is_prompt_still_open(session_id, prompt_id, prompt) {
            if let Some(cancel_tx) = pending.cancel_tx.take() {
                let _ = cancel_tx.send(());
            }
            return Err("prompt no longer open".into());
        }

        if let Some(cancel_tx) = pending.cancel_tx.take() {
            let _ = cancel_tx.send(());
        }
        pending.alert.detail.summary = Some(clean_note);
        self.dispatch_alert(&pending.alert).await;
        Ok(())
    }

    async fn dispatch_alert(self: &Arc<Self>, alert: &AgentAlert) {
        let host_epoch = self.auth.managed_epoch_or_zero();
        let channels = self.deliverable_channels_v2_async().await;
        if channels.is_empty() {
            return;
        }
        let Some(cloud) = &self.cloud else {
            tracing::debug!("push notification dropped: cloud client not configured");
            return;
        };

        let host_node_id = hex::encode(self.host_node_id);
        let host_name = crate::net::dispatcher::host_display_name();

        for (client_hex, channel) in channels {
            let payload = match build_notify_payload(
                &channel,
                &host_node_id,
                &host_name,
                alert,
                host_epoch,
            ) {
                Ok(p) => p,
                Err(e) => {
                    tracing::warn!(error = %e, "failed to build push notify payload");
                    continue;
                }
            };
            let cloud = Arc::clone(cloud);
            let this_sub = Arc::clone(self);
            let channel_for_remove = channel.clone();
            let secret = channel.secret;

            tokio::spawn(async move {
                if !this_sub.auth.epoch_still_current(host_epoch) {
                    tracing::debug!("push notify dropped: host epoch changed");
                    return;
                }
                let body = match serde_json::to_vec(&payload) {
                    Ok(b) => b,
                    Err(e) => {
                        tracing::warn!(error = %e, "failed to serialize push notify payload");
                        return;
                    }
                };
                match cloud
                    .post_signed_with_bearer(
                        "/api/v1/push/notify",
                        body,
                        &this_sub.host_secret,
                        &this_sub.host_node_id,
                        Some(&secret),
                    )
                    .await
                {
                    Ok(resp) => {
                        if resp.status == 202 {
                            tracing::debug!("push notification accepted");
                        } else if resp.status == 401 || resp.status == 404 || resp.status == 410 {
                            tracing::info!(
                                status = resp.status,
                                client = %client_hex,
                                "push channel invalid or gone; removing"
                            );
                            let _ = this_sub
                                .remove_channel_if_matches(&client_hex, &channel_for_remove)
                                .await;
                        } else {
                            tracing::warn!(
                                status = resp.status,
                                error = %resp.error_message(),
                                "push notification failed"
                            );
                        }
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "push notification request failed");
                    }
                }
            });
        }
    }

    pub fn spawn_dispatcher(self: &Arc<Self>, mut rx: tokio::sync::mpsc::Receiver<AgentAlert>) {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            while let Some(alert) = rx.recv().await {
                let delay_ms = this.approval_push_delay_ms();
                if delay_ms == 0 || alert.kind != AgentAlertKind::NeedsApproval {
                    this.dispatch_alert(&alert).await;
                    continue;
                }

                let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();
                let pending = PendingApproval {
                    alert: alert.clone(),
                    cancel_tx: Some(cancel_tx),
                };

                let pending_id = {
                    let mut pending_lock = this.pending_approvals.lock();
                    let prompt_text = alert.detail.prompt.as_deref().unwrap_or_default();
                    let mut to_cancel = Vec::new();
                    for (&id, existing) in pending_lock.iter() {
                        if existing.alert.session_id == alert.session_id {
                            let same_attn = alert.attention_id != 0
                                && existing.alert.attention_id == alert.attention_id;
                            let same_prompt = !prompt_text.is_empty()
                                && existing.alert.detail.prompt.as_deref() == Some(prompt_text);
                            if same_attn || same_prompt {
                                to_cancel.push(id);
                            }
                        }
                    }
                    for id in to_cancel {
                        if let Some(mut old) = pending_lock.remove(&id) {
                            if let Some(cancel_tx) = old.cancel_tx.take() {
                                let _ = cancel_tx.send(());
                            }
                        }
                    }
                    let id = this.next_pending_id.fetch_add(1, Ordering::Relaxed);
                    pending_lock.insert(id, pending);
                    id
                };

                let this_timer = Arc::clone(&this);
                let session_id = alert.session_id.clone();
                let attention_id = alert.attention_id;
                let prompt_text = alert.detail.prompt.clone().unwrap_or_default();
                let delay = Duration::from_millis(delay_ms);

                tokio::spawn(async move {
                    tokio::select! {
                        biased;
                        _ = cancel_rx => {}
                        _ = tokio::time::sleep(delay) => {
                            let pending = {
                                let mut pending_lock = this_timer.pending_approvals.lock();
                                pending_lock.remove(&pending_id)
                            };
                            if let Some(pending) = pending {
                                let still_open = this_timer.is_prompt_still_open(&session_id, attention_id, &prompt_text);
                                if still_open {
                                    this_timer.dispatch_alert(&pending.alert).await;
                                } else {
                                    tracing::debug!(
                                        session = %session_id,
                                        attention = attention_id,
                                        "pending approval push cancelled: prompt resolved before expiry"
                                    );
                                }
                            }
                        }
                    }
                });
            }
        });
    }

    pub fn spawn_activity_dispatcher(
        self: &Arc<Self>,
        mut rx: tokio::sync::mpsc::Receiver<ActivityUpdateEvent>,
    ) {
        struct ActivityJob {
            client_hex: String,
            channel: PushChannelV2,
            event: ActivityUpdateEvent,
            host_epoch: u64,
        }
        struct WorkerHandle {
            tx: tokio::sync::mpsc::Sender<ActivityJob>,
            last_tool_step_at: Option<Instant>,
            last_ts: u64,
            last_used: Instant,
            ended: bool,
        }

        fn spawn_worker(
            this: &Arc<PushService>,
            host_node_id: &str,
            host_name: &str,
        ) -> WorkerHandle {
            let (wtx, mut wrx) = tokio::sync::mpsc::channel::<ActivityJob>(32);
            let this_w = Arc::clone(this);
            let host_node_id_w = host_node_id.to_string();
            let host_name_w = host_name.to_string();
            tokio::spawn(async move {
                while let Some(job) = wrx.recv().await {
                    let Some(cloud) = &this_w.cloud else {
                        continue;
                    };
                    let body = match build_activity_payload(
                        &job.channel,
                        &host_node_id_w,
                        &host_name_w,
                        &job.event,
                        job.host_epoch,
                    ) {
                        Ok(b) => b,
                        Err(e) => {
                            tracing::warn!(error = %e, "failed to build activity payload");
                            continue;
                        }
                    };
                    if !this_w.auth.epoch_still_current(job.host_epoch) {
                        tracing::debug!("activity update dropped: host epoch changed");
                        continue;
                    }
                    let body_bytes = match serde_json::to_vec(&body) {
                        Ok(b) => b,
                        Err(e) => {
                            tracing::warn!(error = %e, "failed to serialize activity payload");
                            continue;
                        }
                    };
                    match cloud
                        .post_signed_with_bearer(
                            "/api/v1/push/activity",
                            body_bytes,
                            &this_w.host_secret,
                            &this_w.host_node_id,
                            Some(&job.channel.secret),
                        )
                        .await
                    {
                        Ok(resp) => {
                            if (200..300).contains(&resp.status) {
                                if let Ok(v) =
                                    serde_json::from_slice::<serde_json::Value>(&resp.body)
                                {
                                    if matches!(
                                        v.get("status").and_then(|s| s.as_str()),
                                        Some("no_activity" | "stale")
                                    ) {
                                        tracing::debug!(
                                            status = ?v.get("status"),
                                            "live activity update ignored by server"
                                        );
                                    }
                                }
                            } else if resp.status == 401 || resp.status == 404 || resp.status == 410
                            {
                                tracing::info!(
                                    status = resp.status,
                                    client = %job.client_hex,
                                    "push channel invalid or gone; removing"
                                );
                                let _ = this_w
                                    .remove_channel_if_matches(&job.client_hex, &job.channel)
                                    .await;
                            } else {
                                tracing::warn!(
                                    status = resp.status,
                                    error = %resp.error_message(),
                                    "live activity update failed"
                                );
                            }
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "live activity request failed");
                        }
                    }
                }
            });
            WorkerHandle {
                tx: wtx,
                last_tool_step_at: None,
                last_ts: 0,
                last_used: Instant::now(),
                ended: false,
            }
        }

        let this = Arc::clone(self);
        tokio::spawn(async move {
            let mut workers: HashMap<(String, String), WorkerHandle> = HashMap::new();
            while let Some(ev) = rx.recv().await {
                let host_epoch = this.auth.managed_epoch_or_zero();
                let channels = this.deliverable_channels_v2_async().await;
                let active_channel_ids: HashSet<&str> = channels
                    .iter()
                    .filter(|(_, ch)| (ch.caps & PUSH_CAP_LIVE_ACTIVITY) != 0)
                    .map(|(_, ch)| ch.channel_id.as_str())
                    .collect();
                workers.retain(|(cid, _), w| {
                    !w.tx.is_closed()
                        && active_channel_ids.contains(cid.as_str())
                        && !(w.ended && w.last_used.elapsed() > Duration::from_secs(300))
                });
                if channels.is_empty() || this.cloud.is_none() {
                    continue;
                }
                let host_node_id = hex::encode(this.host_node_id);
                let host_name = crate::net::dispatcher::host_display_name();

                for (client_hex, channel) in channels {
                    if (channel.caps & PUSH_CAP_LIVE_ACTIVITY) == 0 {
                        continue;
                    }
                    let key = (channel.channel_id.clone(), ev.session_id.clone());
                    let worker = workers
                        .entry(key)
                        .or_insert_with(|| spawn_worker(&this, &host_node_id, &host_name));
                    if worker.tx.is_closed() {
                        *worker = spawn_worker(&this, &host_node_id, &host_name);
                    }

                    if ev.is_tool_step
                        && worker
                            .last_tool_step_at
                            .is_some_and(|t| t.elapsed() < TOOL_STEP_COALESCE_WINDOW)
                    {
                        continue;
                    }

                    let mut ev_send = ev.clone();
                    ev_send.ts = ev_send.ts.max(worker.last_ts);
                    let send_ts = ev_send.ts;
                    let job = ActivityJob {
                        client_hex,
                        channel,
                        event: ev_send,
                        host_epoch,
                    };
                    match worker.tx.try_send(job) {
                        Ok(()) => {
                            worker.last_ts = send_ts;
                            worker.last_used = Instant::now();
                            worker.ended = ev.event == ActivityEventKind::End;
                            if ev.is_tool_step {
                                worker.last_tool_step_at = Some(Instant::now());
                            } else {
                                worker.last_tool_step_at = None;
                            }
                        }
                        Err(tokio::sync::mpsc::error::TrySendError::Closed(job)) => {
                            *worker = spawn_worker(&this, &host_node_id, &host_name);
                            if worker.tx.try_send(job).is_ok() {
                                worker.last_ts = send_ts;
                                worker.last_used = Instant::now();
                                worker.ended = ev.event == ActivityEventKind::End;
                                if ev.is_tool_step {
                                    worker.last_tool_step_at = Some(Instant::now());
                                } else {
                                    worker.last_tool_step_at = None;
                                }
                            }
                        }
                        Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                            tracing::warn!(
                                session = %ev.session_id,
                                "live activity worker queue full; dropping update"
                            );
                        }
                    }
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::detect::Foreground;
    use crate::agent::tracker::AgentTracker;

    #[test]
    fn test_alert_for_transition_table() {
        let thinking = AgentState {
            agent: "claude".into(),
            status: AgentStatus::Thinking {
                task_desc: "planning".into(),
            },
            updated_ts: 100,
        };
        let waiting = AgentState {
            agent: "claude".into(),
            status: AgentStatus::WaitingForInput {
                prompt: "approve?".into(),
                options: Vec::new(),
            },
            updated_ts: 101,
        };
        let waiting_codex = AgentState {
            agent: "codex".into(),
            status: AgentStatus::WaitingForInput {
                prompt: "run command?".into(),
                options: Vec::new(),
            },
            updated_ts: 102,
        };
        let completed = AgentState {
            agent: "claude".into(),
            status: AgentStatus::Completed {
                summary: "done".into(),
            },
            updated_ts: 103,
        };
        let idle = AgentState {
            agent: "claude".into(),
            status: AgentStatus::Idle,
            updated_ts: 104,
        };

        // Thinking -> Waiting = NeedsApproval
        assert_eq!(
            alert_for_transition(Some(&thinking), Some(&waiting)),
            Some(AgentAlertKind::NeedsApproval)
        );

        // Waiting -> Waiting same agent = None
        assert_eq!(alert_for_transition(Some(&waiting), Some(&waiting)), None);

        // Waiting(claude) -> Waiting(codex) = NeedsApproval
        assert_eq!(
            alert_for_transition(Some(&waiting), Some(&waiting_codex)),
            Some(AgentAlertKind::NeedsApproval)
        );

        // Thinking -> Completed = Finished
        assert_eq!(
            alert_for_transition(Some(&thinking), Some(&completed)),
            Some(AgentAlertKind::Finished)
        );

        // Idle -> Completed = None
        assert_eq!(alert_for_transition(Some(&idle), Some(&completed)), None);

        // None -> Completed = None
        assert_eq!(alert_for_transition(None, Some(&completed)), None);

        // Thinking -> None = Failed
        assert_eq!(
            alert_for_transition(Some(&thinking), None),
            Some(AgentAlertKind::Failed)
        );

        // Waiting -> None = Failed
        assert_eq!(
            alert_for_transition(Some(&waiting), None),
            Some(AgentAlertKind::Failed)
        );

        // Idle -> None = None
        assert_eq!(alert_for_transition(Some(&idle), None), None);

        // Completed -> None = None
        assert_eq!(alert_for_transition(Some(&completed), None), None);
    }

    #[test]
    fn test_alert_for_tracker_transition_rich_kinds() {
        let idle = AgentState {
            agent: "omp".into(),
            status: AgentStatus::Idle,
            updated_ts: 100,
        };
        let completed = AgentState {
            agent: "omp".into(),
            status: AgentStatus::Completed {
                summary: "done".into(),
            },
            updated_ts: 200,
        };
        let waiting = AgentState {
            agent: "omp".into(),
            status: AgentStatus::WaitingForInput {
                prompt: "Pick".into(),
                options: vec!["A".into()],
            },
            updated_ts: 150,
        };
        let ask_head = crate::agent::tracker::Attention {
            id: 10,
            key: None,
            kind: crate::agent::map::AttentionKind::Ask {
                multi: false,
                initial: 0,
            },
            opened_at_ms: 150_000,
            prompt: "Pick".into(),
            options: vec!["A".into()],
            actionable: true,
        };
        let plan_head = crate::agent::tracker::Attention {
            id: 11,
            key: Some("rev-1".into()),
            kind: crate::agent::map::AttentionKind::Plan {
                review_id: "rev-1".into(),
                option_ids: vec!["execute".into()],
            },
            opened_at_ms: 151_000,
            prompt: "Review".into(),
            options: vec!["Execute".into()],
            actionable: true,
        };
        assert_eq!(
            alert_for_tracker_transition(
                Some(&idle),
                Some(&waiting),
                None,
                None,
                Some(&ask_head),
                &crate::agent::map::TurnOutcome::None,
                None,
                150,
            ),
            Some(AgentAlertKind::NeedsInput)
        );
        assert_eq!(
            alert_for_tracker_transition(
                Some(&waiting),
                Some(&waiting),
                Some(10),
                None,
                Some(&plan_head),
                &crate::agent::map::TurnOutcome::None,
                None,
                151,
            ),
            Some(AgentAlertKind::NeedsReview)
        );
        // Idle -> Done within 30 min of turn_started_at emits Finished
        assert_eq!(
            alert_for_tracker_transition(
                Some(&idle),
                Some(&completed),
                None,
                None,
                None,
                &crate::agent::map::TurnOutcome::Done,
                Some(100),
                200,
            ),
            Some(AgentAlertKind::Finished)
        );
        // Idle -> Done after >= 30 min does not emit Finished
        assert_eq!(
            alert_for_tracker_transition(
                Some(&idle),
                Some(&completed),
                None,
                None,
                None,
                &crate::agent::map::TurnOutcome::Done,
                Some(100),
                1900,
            ),
            None
        );

        let non_actionable_head = crate::agent::tracker::Attention {
            id: 10,
            key: Some("obs:codex:th:1".into()),
            kind: crate::agent::map::AttentionKind::Approval,
            opened_at_ms: 152_000,
            prompt: "Run command".into(),
            options: vec!["Allow".into()],
            actionable: false,
        };
        assert_eq!(
            alert_for_tracker_transition(
                Some(&waiting),
                Some(&waiting),
                Some(10),
                Some("obs:codex:th:1"),
                Some(&non_actionable_head),
                &crate::agent::map::TurnOutcome::None,
                None,
                152,
            ),
            None
        );
    }

    #[test]
    fn test_probe_path_tracker_to_failed() {
        let mut tracker = AgentTracker::default();
        let now = 1000;
        // Drive tracker to Thinking
        tracker.on_probe(Some(Foreground::Agent("claude")), true, now);
        let current = tracker.current().expect("agent state present");
        assert!(matches!(current.status, AgentStatus::Thinking { .. }));

        let old = tracker.current();
        tracker.on_probe(Some(Foreground::Shell), false, now + 1);
        let new = tracker.current();
        assert_eq!(new, None);

        assert_eq!(
            alert_for_transition(old.as_ref(), new.as_ref()),
            Some(AgentAlertKind::Failed)
        );
    }

    #[tokio::test]
    async fn test_set_channel_persistence_and_reload() {
        let tmp = tempfile::tempdir().unwrap();
        let auth_path = tmp.path().join("authorized_keys");
        let auth = Arc::new(AuthorizedKeysStore::open_or_create(auth_path).unwrap());
        let host_node_id = [0x42u8; 32];

        let service = PushService::open(tmp.path(), Arc::clone(&auth), host_node_id, [0x77u8; 32]);

        let client = [0x01u8; 32];
        let secret = "0123456789abcdef".repeat(4); // gitleaks:allow
        let channel = PushChannel {
            channel_id: "chan-abc-123".into(),
            secret: secret.clone(),
        };

        service
            .set_channel(client, Some(channel.clone()))
            .await
            .expect("set channel should succeed");

        // Reload from disk
        let reloaded = PushService::open(tmp.path(), Arc::clone(&auth), host_node_id, [0x77u8; 32]);
        let client_hex = hex::encode(client);
        assert_eq!(
            reloaded.channels.lock().get(&client_hex),
            Some(&PushChannelV2 {
                channel_id: channel.channel_id,
                secret: channel.secret,
                content_key: Vec::new(),
                caps: 0,
            })
        );
    }

    #[tokio::test]
    async fn test_none_removes_channel() {
        let tmp = tempfile::tempdir().unwrap();
        let auth_path = tmp.path().join("authorized_keys");
        let auth = Arc::new(AuthorizedKeysStore::open_or_create(auth_path).unwrap());
        let host_node_id = [0x42u8; 32];

        let service = PushService::open(tmp.path(), Arc::clone(&auth), host_node_id, [0x77u8; 32]);

        let client = [0x02u8; 32];
        let secret = "abcdef0123456789".repeat(4); // gitleaks:allow
        let channel = PushChannel {
            channel_id: "chan-xyz".into(),
            secret,
        };

        service
            .set_channel(client, Some(channel))
            .await
            .expect("set channel");

        let client_hex = hex::encode(client);
        assert!(service.channels.lock().contains_key(&client_hex));

        service
            .set_channel(client, None)
            .await
            .expect("remove channel");

        assert!(!service.channels.lock().contains_key(&client_hex));

        // Reload and verify disk also does not contain it
        let reloaded = PushService::open(tmp.path(), Arc::clone(&auth), host_node_id, [0x77u8; 32]);
        assert!(!reloaded.channels.lock().contains_key(&client_hex));
    }

    #[tokio::test]
    async fn test_pruning_unauthorized_clients() {
        let tmp = tempfile::tempdir().unwrap();
        let auth_path = tmp.path().join("authorized_keys");
        let auth = Arc::new(AuthorizedKeysStore::open_or_create(auth_path).unwrap());
        let host_node_id = [0x42u8; 32];

        let client_authorized = [0x11u8; 32];
        let client_unauthorized = [0x22u8; 32];

        auth.add_key(client_authorized, "Authorized Device".into())
            .unwrap();

        let service = PushService::open(tmp.path(), Arc::clone(&auth), host_node_id, [0x77u8; 32]);

        let secret = "0123456789abcdef".repeat(4); // gitleaks:allow
        let chan1 = PushChannel {
            channel_id: "chan-auth".into(),
            secret: secret.clone(),
        };
        let chan2 = PushChannel {
            channel_id: "chan-unauth".into(),
            secret,
        };

        service
            .set_channel(client_authorized, Some(chan1.clone()))
            .await
            .unwrap();
        service
            .set_channel(client_unauthorized, Some(chan2))
            .await
            .unwrap();

        assert_eq!(service.channels.lock().len(), 2);

        let deliverable = service.deliverable_channels();
        assert_eq!(deliverable.len(), 1);
        assert_eq!(deliverable[0].0, hex::encode(client_authorized));
        assert_eq!(deliverable[0].1, chan1);

        // In-memory channels should have pruned client_unauthorized
        assert_eq!(service.channels.lock().len(), 1);

        // Reload and check disk
        let reloaded = PushService::open(tmp.path(), Arc::clone(&auth), host_node_id, [0x77u8; 32]);
        assert_eq!(reloaded.channels.lock().len(), 1);
        assert!(reloaded
            .channels
            .lock()
            .contains_key(&hex::encode(client_authorized)));
    }

    #[tokio::test]
    async fn test_channel_validation_rules() {
        let tmp = tempfile::tempdir().unwrap();
        let auth_path = tmp.path().join("authorized_keys");
        let auth = Arc::new(AuthorizedKeysStore::open_or_create(auth_path).unwrap());
        let service = PushService::open(tmp.path(), auth, [0x55u8; 32], [0x55u8; 32]);
        let client = [0x99u8; 32];

        let valid_secret = "0123456789abcdef".repeat(4); // gitleaks:allow

        // Empty channel_id
        let err = service
            .set_channel(
                client,
                Some(PushChannel {
                    channel_id: "".into(),
                    secret: valid_secret.clone(),
                }),
            )
            .await;
        assert!(err.is_err());

        // Channel_id too long (> 64 chars)
        let err = service
            .set_channel(
                client,
                Some(PushChannel {
                    channel_id: "a".repeat(65),
                    secret: valid_secret.clone(),
                }),
            )
            .await;
        assert!(err.is_err());

        // Channel_id invalid chars (underscore or space)
        let err = service
            .set_channel(
                client,
                Some(PushChannel {
                    channel_id: "chan_invalid".into(),
                    secret: valid_secret.clone(),
                }),
            )
            .await;
        assert!(err.is_err());

        // Secret too short
        let err = service
            .set_channel(
                client,
                Some(PushChannel {
                    channel_id: "valid-chan".into(),
                    secret: "a".repeat(63),
                }),
            )
            .await;
        assert!(err.is_err());

        // Secret uppercase hex
        let err = service
            .set_channel(
                client,
                Some(PushChannel {
                    channel_id: "valid-chan".into(),
                    secret: "A".repeat(64),
                }),
            )
            .await;
        assert!(err.is_err());

        // Secret invalid char
        let err = service
            .set_channel(
                client,
                Some(PushChannel {
                    channel_id: "valid-chan".into(),
                    secret: format!("{}g", &valid_secret[..63]),
                }),
            )
            .await;
        assert!(err.is_err());
    }

    #[tokio::test]
    async fn test_set_channel_v2_validation_and_v1_compat() {
        let tmp = tempfile::tempdir().unwrap();
        let auth_path = tmp.path().join("authorized_keys");
        let auth = Arc::new(AuthorizedKeysStore::open_or_create(auth_path).unwrap());
        let host_node_id = [0x42u8; 32];
        let client = [0x33u8; 32];
        let secret = "0123456789abcdef".repeat(4); // gitleaks:allow

        // Legacy V1 JSON file loads with empty content_key and caps 0
        let legacy_json = serde_json::json!({
            "channels": {
                hex::encode(client): {
                    "channel_id": "chan-v1",
                    "secret": secret,
                }
            }
        });
        std::fs::write(
            tmp.path().join("push-channels.json"),
            serde_json::to_vec(&legacy_json).unwrap(),
        )
        .unwrap();

        let service = PushService::open(tmp.path(), Arc::clone(&auth), host_node_id, [0x77u8; 32]);
        auth.add_key(client, "Phone".into()).unwrap();
        let loaded = service.deliverable_channels_v2();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].1.content_key, Vec::<u8>::new());
        assert_eq!(loaded[0].1.caps, 0);

        // E2E cap requires 32-byte key
        let bad_len = service
            .set_channel_v2(
                client,
                Some(PushChannelV2 {
                    channel_id: "chan-v2".into(),
                    secret: secret.clone(),
                    content_key: vec![1u8; 16],
                    caps: PUSH_CAP_E2E_CONTENT,
                }),
            )
            .await;
        assert!(bad_len.is_err());

        // Non-E2E cap requires empty key
        let bad_non_e2e = service
            .set_channel_v2(
                client,
                Some(PushChannelV2 {
                    channel_id: "chan-v2".into(),
                    secret: secret.clone(),
                    content_key: vec![1u8; 32],
                    caps: 0,
                }),
            )
            .await;
        assert!(bad_non_e2e.is_err());

        // Valid V2 channel persists and reloads
        let key = vec![0xABu8; 32];
        service
            .set_channel_v2(
                client,
                Some(PushChannelV2 {
                    channel_id: "chan-v2".into(),
                    secret: secret.clone(),
                    content_key: key.clone(),
                    caps: PUSH_CAP_E2E_CONTENT | cawide_protocol::types::PUSH_CAP_ACTIONS,
                }),
            )
            .await
            .unwrap();
        let reloaded = PushService::open(tmp.path(), Arc::clone(&auth), host_node_id, [0x77u8; 32]);
        let v2 = reloaded.deliverable_channels_v2();
        assert_eq!(v2[0].1.content_key, key);
        assert_eq!(
            v2[0].1.caps,
            PUSH_CAP_E2E_CONTENT | cawide_protocol::types::PUSH_CAP_ACTIONS
        );

        // V1 set_channel clears key and caps
        reloaded
            .set_channel(
                client,
                Some(PushChannel {
                    channel_id: "chan-v1-again".into(),
                    secret,
                }),
            )
            .await
            .unwrap();
        let after_v1 = reloaded.deliverable_channels_v2();
        assert_eq!(after_v1[0].1.content_key, Vec::<u8>::new());
        assert_eq!(after_v1[0].1.caps, 0);
    }

    #[test]
    fn test_cross_language_crypto_vector() {
        let key: [u8; 32] = std::array::from_fn(|i| (i + 1) as u8);
        let nonce: [u8; 12] = std::array::from_fn(|i| (0x11 + i) as u8);
        let aad = b"cawide-push/1|node123|sess1|42|needs_approval";
        let plaintext = br#"{"host_node_id":"node123","session_id":"sess1","prompt_id":42,"kind":"needs_approval","actionable":true,"host_name":"MacBook","project":"cawide","prompt":"Run ls?"}"#;

        let enc = encrypt_push_payload(&key, &nonce, aad, plaintext).unwrap();
        assert_eq!(
            enc,
            "ERITFBUWFxgZGhscIpb3aw5zl6CRtpt74msaGe0HdD8WRSNitDIgfHGEu8OSAxUzsFRUwgJvbwfMSuo+yMRkTkoOCpis/cMS13dzJ5AfOXkhLmKkyZLVUcKUA05ycMQJsW+26DuWFF1BQguiThLu6UlGiCR/JSXB/DIPdllRnX04Kr33b4yAY5PDxtD3tUFgFuzL0chChqLxNcL3GlMTeeHQAErtaKyDAOIELn8OwgBceGQEuaZuLihdKHY1F5WQ"
        );
        let raw = base64::engine::general_purpose::STANDARD
            .decode(&enc)
            .unwrap();
        assert_eq!(&raw[..12], &nonce);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
        let decrypted = cipher
            .decrypt(
                Nonce::from_slice(&raw[..12]),
                Payload {
                    msg: &raw[12..],
                    aad,
                },
            )
            .unwrap();
        assert_eq!(decrypted, plaintext);
        // Wrong AAD must fail authentication
        assert!(cipher
            .decrypt(
                Nonce::from_slice(&raw[..12]),
                Payload {
                    msg: &raw[12..],
                    aad: b"cawide-push/1|node123|sess1|43|needs_approval",
                },
            )
            .is_err());
    }

    #[test]
    fn test_notify_payload_v2_e2e_and_truncation() {
        let key = vec![0x42u8; 32];
        let ch_v2 = PushChannelV2 {
            channel_id: "ch-v2".into(),
            secret: "sec".into(),
            content_key: key.clone(),
            caps: PUSH_CAP_E2E_CONTENT | cawide_protocol::types::PUSH_CAP_ACTIONS,
        };
        let alert = AgentAlert {
            session_id: "sess-1".into(),
            agent: "omp".into(),
            kind: AgentAlertKind::NeedsInput,
            attention_id: 99,
            detail: AlertDetail {
                actionable: true,
                project: Some("cawide-production".into()),
                session_title: Some("Fix push".into()),
                prompt: Some("x".repeat(5000)),
                options: vec!["Option A".into(), "Option B".into()],
                summary: Some("y".repeat(2000)),
                error: None,
                duration_secs: Some(12),
            },
        };
        let payload = build_notify_payload(&ch_v2, "nodeabc", "SecretHost", &alert, 0).unwrap();
        assert!(payload.get("host_name").is_none());
        assert_eq!(payload["kind"], "needs_input");
        assert_eq!(payload["prompt_id"], 99);
        let enc = payload["enc"].as_str().unwrap();
        assert!(enc.len() <= MAX_ENC_BASE64_LEN, "enc len {}", enc.len());

        let raw = base64::engine::general_purpose::STANDARD
            .decode(enc)
            .unwrap();
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
        let aad = b"cawide-push/1|nodeabc|sess-1|99|needs_input";
        let pt_bytes = cipher
            .decrypt(
                Nonce::from_slice(&raw[..12]),
                Payload {
                    msg: &raw[12..],
                    aad,
                },
            )
            .unwrap();
        let pt: AlertPlaintext = serde_json::from_slice(&pt_bytes).unwrap();
        assert_eq!(pt.host_node_id, "nodeabc");
        assert_eq!(pt.session_id, "sess-1");
        assert_eq!(pt.prompt_id, 99);
        assert_eq!(pt.kind.as_deref(), Some("needs_input"));
        assert_eq!(pt.host_name.as_deref(), Some("SecretHost"));
        assert_eq!(pt.project.as_deref(), Some("cawide-production"));
        assert!(pt.actionable);

        // V1 channel omits enc/prompt_id and maps NeedsInput -> needs_approval
        let ch_v1 = PushChannelV2 {
            channel_id: "ch-v1".into(),
            secret: "sec".into(),
            content_key: Vec::new(),
            caps: 0,
        };
        let v1_payload = build_notify_payload(&ch_v1, "nodeabc", "SecretHost", &alert, 0).unwrap();
        assert_eq!(v1_payload["host_name"], "SecretHost");
        assert_eq!(v1_payload["kind"], "needs_approval");
        assert!(v1_payload.get("enc").is_none());
        assert!(v1_payload.get("prompt_id").is_none());
    }

    #[test]
    fn test_activity_payload_aad_and_start_attributes() {
        let key = vec![0x77u8; 32];
        let ch_pts = PushChannelV2 {
            channel_id: "ch-la".into(),
            secret: "sec".into(),
            content_key: key.clone(),
            caps: PUSH_CAP_E2E_CONTENT | PUSH_CAP_LIVE_ACTIVITY | PUSH_CAP_PUSH_TO_START,
        };
        let ev_update = ActivityUpdateEvent {
            session_id: "s1".into(),
            agent: "omp".into(),
            phase: ActivityPhase::Working,
            event: ActivityEventKind::Update,
            ts: 1764000010,
            started_at: 1764000000,
            prompt_id: None,
            is_tool_step: false,
            dismiss_immediately: false,
            detail: AlertDetail {
                project: Some("cawide".into()),
                session_title: Some("main".into()),
                prompt: Some("Running tests".into()),
                ..Default::default()
            },
        };
        let body = build_activity_payload(&ch_pts, "node1", "Mac", &ev_update, 0).unwrap();
        assert_eq!(body["event"], "update");
        assert_eq!(body["ts"], 1764000010);
        assert_eq!(body["start_attributes"]["hostNodeId"], "node1");
        assert_eq!(body["start_attributes"]["sessionId"], "s1");
        assert_eq!(body["start_attributes"]["agent"], "omp");
        assert_eq!(body["content_state"]["v"], 1);
        assert_eq!(body["content_state"]["phase"], "working");
        assert_eq!(body["content_state"]["startedAt"], 1764000000);
        assert!(body["content_state"].get("promptId").is_none());

        let enc = body["content_state"]["enc"].as_str().unwrap();
        let raw = base64::engine::general_purpose::STANDARD
            .decode(enc)
            .unwrap();
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
        let pt_bytes = cipher
            .decrypt(
                Nonce::from_slice(&raw[..12]),
                Payload {
                    msg: &raw[12..],
                    aad: b"cawide-la/1|node1|s1|0|working",
                },
            )
            .unwrap();
        let pt: AlertPlaintext = serde_json::from_slice(&pt_bytes).unwrap();
        assert_eq!(pt.phase.as_deref(), Some("working"));
        assert_eq!(pt.prompt_id, 0);

        // End event omits start_attributes even when PUSH_CAP_PUSH_TO_START is set
        let ev_end = ActivityUpdateEvent {
            phase: ActivityPhase::Done,
            event: ActivityEventKind::End,
            prompt_id: Some(55),
            ..ev_update.clone()
        };
        let end_body = build_activity_payload(&ch_pts, "node1", "Mac", &ev_end, 0).unwrap();
        assert!(end_body.get("start_attributes").is_none());
        assert_eq!(end_body["content_state"]["promptId"], 55);

        // Without PUSH_CAP_PUSH_TO_START, update omits start_attributes
        let ch_no_pts = PushChannelV2 {
            caps: PUSH_CAP_E2E_CONTENT | PUSH_CAP_LIVE_ACTIVITY,
            ..ch_pts
        };
        let no_pts_body =
            build_activity_payload(&ch_no_pts, "node1", "Mac", &ev_update, 0).unwrap();
        assert!(no_pts_body.get("start_attributes").is_none());

        // dismiss_immediately is emitted only when true and event == End
        assert!(body.get("dismiss_immediately").is_none());
        assert!(end_body.get("dismiss_immediately").is_none());

        let ev_end_immediate = ActivityUpdateEvent {
            dismiss_immediately: true,
            ..ev_end
        };
        let end_imm_body =
            build_activity_payload(&ch_no_pts, "node1", "Mac", &ev_end_immediate, 0).unwrap();
        assert_eq!(end_imm_body["dismiss_immediately"], true);

        let ev_update_immediate = ActivityUpdateEvent {
            dismiss_immediately: true,
            ..ev_update
        };
        let upd_imm_body =
            build_activity_payload(&ch_no_pts, "node1", "Mac", &ev_update_immediate, 0).unwrap();
        assert!(upd_imm_body.get("dismiss_immediately").is_none());
    }

    #[tokio::test]
    async fn test_activity_dispatcher_coalescing_fifo_and_status_handling() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let received = Arc::new(Mutex::new(Vec::<serde_json::Value>::new()));
        let received_srv = Arc::clone(&received);

        let srv = tokio::spawn(async move {
            let mut idx = 0usize;
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = vec![0u8; 16384];
                let mut total = 0usize;
                loop {
                    let n = sock.read(&mut buf[total..]).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    total += n;
                    if let Some(hdr_end) = buf[..total].windows(4).position(|w| w == b"\r\n\r\n") {
                        let hdrs = String::from_utf8_lossy(&buf[..hdr_end]);
                        let content_len = hdrs
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        let body_start = hdr_end + 4;
                        if total >= body_start + content_len {
                            let body: serde_json::Value =
                                serde_json::from_slice(&buf[body_start..body_start + content_len])
                                    .unwrap();
                            received_srv.lock().push(body);
                            break;
                        }
                    }
                }
                idx += 1;
                let resp = if idx == 1 {
                    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: 24\r\n\r\n{\"status\":\"no_activity\"}"
                } else if idx == 2 {
                    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: 18\r\n\r\n{\"status\":\"stale\"}"
                } else if idx == 3 {
                    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: 15\r\n\r\n{\"status\":\"ok\"}"
                } else {
                    "HTTP/1.1 410 Gone\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
                };
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let auth_path = tmp.path().join("authorized_keys");
        let auth = Arc::new(AuthorizedKeysStore::open_or_create(auth_path).unwrap());
        let client = [0x55u8; 32];
        auth.add_key(client, "iPhone".into()).unwrap();
        let cloud = Arc::new(CloudClient::new_insecure_for_test(format!("http://{addr}")));
        let service = PushService::open_with_cloud(
            tmp.path(),
            Arc::clone(&auth),
            [0x11u8; 32],
            [0x11u8; 32],
            Some(cloud),
        );
        service
            .set_channel_v2(
                client,
                Some(PushChannelV2 {
                    channel_id: "ch-1".into(),
                    secret: "0123456789abcdef".repeat(4),
                    content_key: vec![0x99u8; 32],
                    caps: PUSH_CAP_E2E_CONTENT | PUSH_CAP_LIVE_ACTIVITY | PUSH_CAP_PUSH_TO_START,
                }),
            )
            .await
            .unwrap();

        let (tx, rx) = tokio::sync::mpsc::channel(16);
        service.spawn_activity_dispatcher(rx);

        // 1. Working start (sent)
        tx.send(ActivityUpdateEvent {
            session_id: "s1".into(),
            agent: "omp".into(),
            phase: ActivityPhase::Working,
            event: ActivityEventKind::Update,
            ts: 100,
            started_at: 100,
            prompt_id: None,
            is_tool_step: false,
            dismiss_immediately: false,
            detail: AlertDetail::default(),
        })
        .await
        .unwrap();
        // 2. First tool step (sent)
        tx.send(ActivityUpdateEvent {
            session_id: "s1".into(),
            agent: "omp".into(),
            phase: ActivityPhase::Working,
            event: ActivityEventKind::Update,
            ts: 101,
            started_at: 100,
            prompt_id: None,
            is_tool_step: true,
            dismiss_immediately: false,
            detail: AlertDetail {
                prompt: Some("Read a.rs".into()),
                ..Default::default()
            },
        })
        .await
        .unwrap();
        // 3. Second tool step within 20s (coalesced!)
        tx.send(ActivityUpdateEvent {
            session_id: "s1".into(),
            agent: "omp".into(),
            phase: ActivityPhase::Working,
            event: ActivityEventKind::Update,
            ts: 102,
            started_at: 100,
            prompt_id: None,
            is_tool_step: true,
            dismiss_immediately: false,
            detail: AlertDetail {
                prompt: Some("Edit b.rs".into()),
                ..Default::default()
            },
        })
        .await
        .unwrap();
        // 4. Waiting phase transition (never coalesced; ts clamped monotonic if lower)
        tx.send(ActivityUpdateEvent {
            session_id: "s1".into(),
            agent: "omp".into(),
            phase: ActivityPhase::Waiting,
            event: ActivityEventKind::Update,
            ts: 99,
            started_at: 100,
            prompt_id: Some(7),
            is_tool_step: false,
            dismiss_immediately: false,
            detail: AlertDetail {
                actionable: true,
                prompt: Some("Allow?".into()),
                ..Default::default()
            },
        })
        .await
        .unwrap();

        let deadline = Instant::now() + Duration::from_secs(3);
        while received.lock().len() < 3 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // Give a brief moment to ensure coalesced event wasn't sent and channel wasn't dropped on 200 no_activity/stale
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(received.lock().len(), 3);
        assert_eq!(service.deliverable_channels_v2().len(), 1);
        {
            let reqs = received.lock();
            assert_eq!(reqs[0]["content_state"]["phase"], "working");
            assert_eq!(reqs[0]["ts"], 100);
            assert_eq!(reqs[1]["content_state"]["phase"], "working");
            assert_eq!(reqs[1]["ts"], 101);
            assert_eq!(reqs[2]["content_state"]["phase"], "waiting");
            assert_eq!(reqs[2]["ts"], 101); // monotonic clamp from 99 -> 101
        }

        // 5. End event triggers 410 Gone -> channel dropped
        tx.send(ActivityUpdateEvent {
            session_id: "s1".into(),
            agent: "omp".into(),
            phase: ActivityPhase::Done,
            event: ActivityEventKind::End,
            ts: 105,
            started_at: 100,
            prompt_id: None,
            is_tool_step: false,
            dismiss_immediately: false,
            detail: AlertDetail::default(),
        })
        .await
        .unwrap();

        let deadline = Instant::now() + Duration::from_secs(3);
        while !service.deliverable_channels_v2().is_empty() && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(service.deliverable_channels_v2().is_empty());
        srv.abort();
    }

    #[test]
    fn test_e2e_cap_fails_closed_on_invalid_key_and_reload_rejects_corrupt_channel() {
        let bad_ch = PushChannelV2 {
            channel_id: "ch-bad".into(),
            secret: "0123456789abcdef".repeat(4),
            content_key: vec![1u8; 16],
            caps: PUSH_CAP_E2E_CONTENT | PUSH_CAP_LIVE_ACTIVITY,
        };
        let alert = AgentAlert {
            session_id: "s1".into(),
            agent: "omp".into(),
            kind: AgentAlertKind::NeedsApproval,
            attention_id: 1,
            detail: AlertDetail::default(),
        };
        assert!(build_notify_payload(&bad_ch, "node1", "Mac", &alert, 0).is_err());

        let ev = ActivityUpdateEvent {
            session_id: "s1".into(),
            agent: "omp".into(),
            phase: ActivityPhase::Working,
            event: ActivityEventKind::Update,
            ts: 100,
            started_at: 100,
            prompt_id: None,
            is_tool_step: false,
            dismiss_immediately: false,
            detail: AlertDetail::default(),
        };
        assert!(build_activity_payload(&bad_ch, "node1", "Mac", &ev, 0).is_err());

        let tmp = tempfile::tempdir().unwrap();
        let auth_path = tmp.path().join("authorized_keys");
        let auth = Arc::new(AuthorizedKeysStore::open_or_create(auth_path).unwrap());
        let client = [0x33u8; 32];
        auth.add_key(client, "Phone".into()).unwrap();
        let corrupt_json = serde_json::json!({
            "channels": {
                hex::encode(client): {
                    "channel_id": "ch-bad",
                    "secret": "0123456789abcdef".repeat(4),
                    "content_key": [1, 2, 3],
                    "caps": PUSH_CAP_E2E_CONTENT
                }
            }
        });
        std::fs::write(
            tmp.path().join("push-channels.json"),
            serde_json::to_vec(&corrupt_json).unwrap(),
        )
        .unwrap();
        let reloaded =
            PushService::open_with_cloud(tmp.path(), auth, [0x11u8; 32], [0x11u8; 32], None);
        assert!(reloaded.deliverable_channels_v2().is_empty());
    }
    async fn setup_mock_cloud_push_server() -> (
        std::net::SocketAddr,
        tokio::sync::mpsc::Receiver<serde_json::Value>,
        tokio::task::JoinHandle<()>,
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::mpsc::channel(16);

        let handle = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = vec![0u8; 16384];
                let mut total = 0usize;
                loop {
                    let n = sock.read(&mut buf[total..]).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    total += n;
                    if let Some(hdr_end) = buf[..total].windows(4).position(|w| w == b"\r\n\r\n") {
                        let hdrs = String::from_utf8_lossy(&buf[..hdr_end]);
                        let content_len = hdrs
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        let body_start = hdr_end + 4;
                        if total >= body_start + content_len {
                            if let Ok(body) = serde_json::from_slice::<serde_json::Value>(
                                &buf[body_start..body_start + content_len],
                            ) {
                                let _ = tx.send(body).await;
                            }
                            break;
                        }
                    }
                }
                let resp =
                    "HTTP/1.1 202 Accepted\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        (addr, rx, handle)
    }

    fn decrypt_test_payload(payload: &serde_json::Value, key: &[u8]) -> AlertPlaintext {
        let enc = payload["enc"].as_str().unwrap();
        let raw = base64::engine::general_purpose::STANDARD
            .decode(enc)
            .unwrap();
        let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
        let kind = payload["kind"].as_str().unwrap();
        let session_id = payload["session_id"].as_str().unwrap();
        let prompt_id = payload["prompt_id"].as_u64().unwrap();
        let host_node_id = payload["host_node_id"].as_str().unwrap();
        let aad = format!("cawide-push/1|{host_node_id}|{session_id}|{prompt_id}|{kind}");
        let pt_bytes = cipher
            .decrypt(
                Nonce::from_slice(&raw[..12]),
                Payload {
                    msg: &raw[12..],
                    aad: aad.as_bytes(),
                },
            )
            .unwrap();
        serde_json::from_slice(&pt_bytes).unwrap()
    }

    #[tokio::test]
    async fn test_approval_grace_window_delay_zero_unchanged() {
        let (addr, mut received_rx, handle) = setup_mock_cloud_push_server().await;
        let tmp = tempfile::tempdir().unwrap();
        let auth_path = tmp.path().join("authorized_keys");
        let auth = Arc::new(AuthorizedKeysStore::open_or_create(auth_path).unwrap());
        let client = [0x55u8; 32];
        auth.add_key(client, "iPhone".into()).unwrap();
        let key = vec![0x42u8; 32];
        let cloud = Arc::new(CloudClient::new_insecure_for_test(format!("http://{addr}")));
        let service = PushService::open_with_cloud(
            tmp.path(),
            Arc::clone(&auth),
            [0x11u8; 32],
            [0x11u8; 32],
            Some(cloud),
        );
        service.set_approval_push_delay_ms(0);
        service
            .set_channel_v2(
                client,
                Some(PushChannelV2 {
                    channel_id: "ch-1".into(),
                    secret: "0123456789abcdef".repeat(4),
                    content_key: key.clone(),
                    caps: PUSH_CAP_E2E_CONTENT,
                }),
            )
            .await
            .unwrap();

        let (tx, rx) = tokio::sync::mpsc::channel(16);
        service.spawn_dispatcher(rx);

        tx.send(AgentAlert {
            session_id: "sess-1".into(),
            agent: "claude".into(),
            kind: AgentAlertKind::NeedsApproval,
            attention_id: 101,
            detail: AlertDetail {
                actionable: true,
                prompt: Some("Allow bash: cargo test?".into()),
                options: vec!["Allow".into(), "Deny".into()],
                ..Default::default()
            },
        })
        .await
        .unwrap();

        let payload = tokio::time::timeout(Duration::from_secs(3), received_rx.recv())
            .await
            .unwrap()
            .unwrap();

        assert_eq!(payload["kind"], "needs_approval");
        assert_eq!(payload["prompt_id"], 101);
        let pt = decrypt_test_payload(&payload, &key);
        assert_eq!(pt.prompt.as_deref(), Some("Allow bash: cargo test?"));
        assert_eq!(pt.summary, None);
        assert_eq!(service.pending_approvals_count(), 0);
        handle.abort();
    }

    #[tokio::test]
    async fn test_approval_grace_window_respond_before_expiry_cancels_push() {
        tokio::time::pause();

        let (addr, mut received_rx, handle) = setup_mock_cloud_push_server().await;
        let tmp = tempfile::tempdir().unwrap();
        let auth_path = tmp.path().join("authorized_keys");
        let auth = Arc::new(AuthorizedKeysStore::open_or_create(auth_path).unwrap());
        let client = [0x55u8; 32];
        auth.add_key(client, "iPhone".into()).unwrap();
        let key = vec![0x42u8; 32];
        let cloud = Arc::new(CloudClient::new_insecure_for_test(format!("http://{addr}")));
        let service = PushService::open_with_cloud(
            tmp.path(),
            Arc::clone(&auth),
            [0x11u8; 32],
            [0x11u8; 32],
            Some(cloud),
        );
        service.set_approval_push_delay_ms(2000);
        service
            .set_channel_v2(
                client,
                Some(PushChannelV2 {
                    channel_id: "ch-1".into(),
                    secret: "0123456789abcdef".repeat(4),
                    content_key: key.clone(),
                    caps: PUSH_CAP_E2E_CONTENT,
                }),
            )
            .await
            .unwrap();

        let (tx, rx) = tokio::sync::mpsc::channel(16);
        service.spawn_dispatcher(rx);

        tx.send(AgentAlert {
            session_id: "sess-1".into(),
            agent: "claude".into(),
            kind: AgentAlertKind::NeedsApproval,
            attention_id: 102,
            detail: AlertDetail {
                actionable: true,
                prompt: Some("Allow bash: rm -rf?".into()),
                options: vec!["Allow".into(), "Deny".into()],
                ..Default::default()
            },
        })
        .await
        .unwrap();

        tokio::task::yield_now().await;
        assert_eq!(service.pending_approvals_count(), 1);

        tokio::time::advance(Duration::from_millis(500)).await;
        assert!(received_rx.try_recv().is_err());

        assert!(service.cancel_pending_approval("sess-1", 102, "Allow bash: rm -rf?"));
        assert_eq!(service.pending_approvals_count(), 0);

        tokio::time::advance(Duration::from_millis(3000)).await;
        tokio::task::yield_now().await;

        assert!(received_rx.try_recv().is_err());
        handle.abort();
    }

    #[tokio::test]
    async fn test_approval_grace_window_expiry_dispatches_push() {
        tokio::time::pause();

        let (addr, mut received_rx, handle) = setup_mock_cloud_push_server().await;
        let tmp = tempfile::tempdir().unwrap();
        let auth_path = tmp.path().join("authorized_keys");
        let auth = Arc::new(AuthorizedKeysStore::open_or_create(auth_path).unwrap());
        let client = [0x55u8; 32];
        auth.add_key(client, "iPhone".into()).unwrap();
        let key = vec![0x42u8; 32];
        let cloud = Arc::new(CloudClient::new_insecure_for_test(format!("http://{addr}")));
        let service = PushService::open_with_cloud(
            tmp.path(),
            Arc::clone(&auth),
            [0x11u8; 32],
            [0x11u8; 32],
            Some(cloud),
        );
        service.set_approval_push_delay_ms(2000);
        service
            .set_channel_v2(
                client,
                Some(PushChannelV2 {
                    channel_id: "ch-1".into(),
                    secret: "0123456789abcdef".repeat(4),
                    content_key: key.clone(),
                    caps: PUSH_CAP_E2E_CONTENT,
                }),
            )
            .await
            .unwrap();

        let (tx, rx) = tokio::sync::mpsc::channel(16);
        service.spawn_dispatcher(rx);

        tx.send(AgentAlert {
            session_id: "sess-1".into(),
            agent: "claude".into(),
            kind: AgentAlertKind::NeedsApproval,
            attention_id: 103,
            detail: AlertDetail {
                actionable: true,
                prompt: Some("Allow bash: cargo check?".into()),
                options: vec!["Allow".into(), "Deny".into()],
                ..Default::default()
            },
        })
        .await
        .unwrap();

        tokio::task::yield_now().await;
        assert_eq!(service.pending_approvals_count(), 1);

        tokio::time::advance(Duration::from_millis(1000)).await;
        assert!(received_rx.try_recv().is_err());

        tokio::time::advance(Duration::from_millis(1500)).await;

        tokio::time::resume();
        let payload = tokio::time::timeout(Duration::from_secs(3), received_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(payload["prompt_id"], 103);
        assert_eq!(service.pending_approvals_count(), 0);
        handle.abort();
    }

    #[tokio::test]
    async fn test_approval_grace_window_annotate_immediate_push_with_summary() {
        tokio::time::pause();

        let (addr, mut received_rx, handle) = setup_mock_cloud_push_server().await;
        let tmp = tempfile::tempdir().unwrap();
        let auth_path = tmp.path().join("authorized_keys");
        let auth = Arc::new(AuthorizedKeysStore::open_or_create(auth_path).unwrap());
        let client = [0x55u8; 32];
        auth.add_key(client, "iPhone".into()).unwrap();
        let key = vec![0x42u8; 32];
        let cloud = Arc::new(CloudClient::new_insecure_for_test(format!("http://{addr}")));
        let service = PushService::open_with_cloud(
            tmp.path(),
            Arc::clone(&auth),
            [0x11u8; 32],
            [0x11u8; 32],
            Some(cloud),
        );
        service.set_approval_push_delay_ms(2000);
        service
            .set_channel_v2(
                client,
                Some(PushChannelV2 {
                    channel_id: "ch-1".into(),
                    secret: "0123456789abcdef".repeat(4),
                    content_key: key.clone(),
                    caps: PUSH_CAP_E2E_CONTENT,
                }),
            )
            .await
            .unwrap();

        let (tx, rx) = tokio::sync::mpsc::channel(16);
        service.spawn_dispatcher(rx);

        tx.send(AgentAlert {
            session_id: "sess-1".into(),
            agent: "claude".into(),
            kind: AgentAlertKind::NeedsApproval,
            attention_id: 104,
            detail: AlertDetail {
                actionable: true,
                prompt: Some("Allow bash: git reset --hard?".into()),
                options: vec!["Allow".into(), "Deny".into()],
                ..Default::default()
            },
        })
        .await
        .unwrap();

        tokio::task::yield_now().await;
        assert_eq!(service.pending_approvals_count(), 1);

        tokio::time::advance(Duration::from_millis(300)).await;
        assert!(received_rx.try_recv().is_err());

        // Annotate with prompt_id = 0 (match by prompt string)
        service
            .annotate_pending_approval(
                "sess-1",
                0,
                "Allow bash: git reset --hard?",
                "Risk: hard reset drops uncommitted changes".into(),
            )
            .await
            .unwrap();

        assert_eq!(service.pending_approvals_count(), 0);

        tokio::time::resume();
        let payload = tokio::time::timeout(Duration::from_secs(3), received_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let pt = decrypt_test_payload(&payload, &key);
        assert_eq!(
            pt.summary.as_deref(),
            Some("Risk: hard reset drops uncommitted changes")
        );

        tokio::time::sleep(Duration::from_millis(50)).await;
        tokio::task::yield_now().await;
        assert!(received_rx.try_recv().is_err());
        handle.abort();
    }

    #[tokio::test]
    async fn test_approval_grace_window_annotate_no_match_returns_error() {
        let tmp = tempfile::tempdir().unwrap();
        let auth_path = tmp.path().join("authorized_keys");
        let auth = Arc::new(AuthorizedKeysStore::open_or_create(auth_path).unwrap());
        let service =
            PushService::open_with_cloud(tmp.path(), auth, [0x11u8; 32], [0x11u8; 32], None);
        service.set_approval_push_delay_ms(2000);

        let res = service
            .annotate_pending_approval("no-sess", 0, "No prompt", "Note".into())
            .await;
        assert_eq!(res, Err("no pending alert for prompt".into()));
    }

    #[tokio::test]
    async fn test_approval_grace_window_human_tui_answer_cancels_push() {
        tokio::time::pause();

        let (addr, mut received_rx, handle) = setup_mock_cloud_push_server().await;
        let tmp = tempfile::tempdir().unwrap();
        let auth_path = tmp.path().join("authorized_keys");
        let auth = Arc::new(AuthorizedKeysStore::open_or_create(auth_path).unwrap());
        let client = [0x55u8; 32];
        auth.add_key(client, "iPhone".into()).unwrap();
        let key = vec![0x42u8; 32];
        let cloud = Arc::new(CloudClient::new_insecure_for_test(format!("http://{addr}")));
        let service = PushService::open_with_cloud(
            tmp.path(),
            Arc::clone(&auth),
            [0x11u8; 32],
            [0x11u8; 32],
            Some(cloud),
        );
        service.set_approval_push_delay_ms(2000);
        service
            .set_channel_v2(
                client,
                Some(PushChannelV2 {
                    channel_id: "ch-1".into(),
                    secret: "0123456789abcdef".repeat(4),
                    content_key: key.clone(),
                    caps: PUSH_CAP_E2E_CONTENT,
                }),
            )
            .await
            .unwrap();

        // Setup SessionRegistry
        let broadcaster = Arc::new(crate::net::broadcaster::HostEventBroadcaster::new(16));
        let registry = Arc::new(crate::net::registry::SessionRegistry::new(
            tmp.path().to_path_buf(),
            None,
            vec![],
            broadcaster,
        ));
        registry
            .create_session("sess-tui", None, None, 80, 24)
            .unwrap();
        registry.apply_hook(
            "sess-tui",
            "claude",
            AgentStatus::WaitingForInput {
                prompt: "Allow bash: cargo test?".into(),
                options: vec!["Allow".into(), "Deny".into()],
            },
        );
        service.set_registry(Arc::clone(&registry));

        let (tx, rx) = tokio::sync::mpsc::channel(16);
        service.spawn_dispatcher(rx);

        tx.send(AgentAlert {
            session_id: "sess-tui".into(),
            agent: "claude".into(),
            kind: AgentAlertKind::NeedsApproval,
            attention_id: 105,
            detail: AlertDetail {
                actionable: true,
                prompt: Some("Allow bash: cargo test?".into()),
                options: vec!["Allow".into(), "Deny".into()],
                ..Default::default()
            },
        })
        .await
        .unwrap();

        tokio::task::yield_now().await;
        assert_eq!(service.pending_approvals_count(), 1);

        // Human in TUI responds at 500 ms -> tracker switches to Thinking
        tokio::time::advance(Duration::from_millis(500)).await;
        registry.apply_hook(
            "sess-tui",
            "claude",
            AgentStatus::Thinking {
                task_desc: String::new(),
            },
        );

        // Advance past 2000 ms expiry
        tokio::time::advance(Duration::from_millis(3000)).await;
        tokio::task::yield_now().await;

        // Push cancelled because is_prompt_open is false!
        assert!(received_rx.try_recv().is_err());
        assert_eq!(service.pending_approvals_count(), 0);
        handle.abort();
    }

    #[tokio::test]
    async fn test_non_approval_alerts_bypass_grace_window() {
        let (addr, mut received_rx, handle) = setup_mock_cloud_push_server().await;
        let tmp = tempfile::tempdir().unwrap();
        let auth_path = tmp.path().join("authorized_keys");
        let auth = Arc::new(AuthorizedKeysStore::open_or_create(auth_path).unwrap());
        let client = [0x55u8; 32];
        auth.add_key(client, "iPhone".into()).unwrap();
        let key = vec![0x42u8; 32];
        let cloud = Arc::new(CloudClient::new_insecure_for_test(format!("http://{addr}")));
        let service = PushService::open_with_cloud(
            tmp.path(),
            Arc::clone(&auth),
            [0x11u8; 32],
            [0x11u8; 32],
            Some(cloud),
        );
        service.set_approval_push_delay_ms(5000);
        service
            .set_channel_v2(
                client,
                Some(PushChannelV2 {
                    channel_id: "ch-1".into(),
                    secret: "0123456789abcdef".repeat(4),
                    content_key: key.clone(),
                    caps: PUSH_CAP_E2E_CONTENT,
                }),
            )
            .await
            .unwrap();

        let (tx, rx) = tokio::sync::mpsc::channel(16);
        service.spawn_dispatcher(rx);

        tx.send(AgentAlert {
            session_id: "sess-1".into(),
            agent: "claude".into(),
            kind: AgentAlertKind::Finished,
            attention_id: 0,
            detail: AlertDetail {
                actionable: false,
                ..Default::default()
            },
        })
        .await
        .unwrap();

        let payload = tokio::time::timeout(Duration::from_secs(3), received_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(payload["kind"], "finished");
        assert_eq!(service.pending_approvals_count(), 0);
        handle.abort();
    }

    #[test]
    fn test_sanitize_annotate_note() {
        assert!(sanitize_annotate_note("").is_err());
        assert!(sanitize_annotate_note("   \n\t  ").is_err());
        assert_eq!(
            sanitize_annotate_note("Safe cargo test").unwrap(),
            "Safe cargo test"
        );
        let long_note = "a".repeat(2000);
        let cleaned = sanitize_annotate_note(&long_note).unwrap();
        assert_eq!(cleaned.len(), MAX_NOTE_CHARS);

        let with_ctrl = "Hello\x00 World\x1b!";
        assert_eq!(sanitize_annotate_note(with_ctrl).unwrap(), "Hello World!");
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn test_approval_grace_window_annotate_and_timer_race_concurrency() {
        let (addr, mut received_rx, handle) = setup_mock_cloud_push_server().await;
        let tmp = tempfile::tempdir().unwrap();
        let auth_path = tmp.path().join("authorized_keys");
        let auth = Arc::new(AuthorizedKeysStore::open_or_create(auth_path).unwrap());
        let client = [0x55u8; 32];
        auth.add_key(client, "iPhone".into()).unwrap();
        let key = vec![0x42u8; 32];
        let cloud = Arc::new(CloudClient::new_insecure_for_test(format!("http://{addr}")));
        let service = PushService::open_with_cloud(
            tmp.path(),
            Arc::clone(&auth),
            [0x11u8; 32],
            [0x11u8; 32],
            Some(cloud),
        );
        service
            .set_channel_v2(
                client,
                Some(PushChannelV2 {
                    channel_id: "ch-1".into(),
                    secret: "0123456789abcdef".repeat(4),
                    content_key: key.clone(),
                    caps: PUSH_CAP_E2E_CONTENT,
                }),
            )
            .await
            .unwrap();

        // 200 iterations racing annotate against timer expiry concurrently
        for i in 0..200 {
            let session_id = format!("sess-race-{i}");
            let attention_id = (i + 1) as u64;
            let prompt = format!("Allow tool {i}?");
            let delay = Duration::from_millis(5);

            let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();
            let pending = PendingApproval {
                alert: AgentAlert {
                    session_id: session_id.clone(),
                    agent: "claude".into(),
                    kind: AgentAlertKind::NeedsApproval,
                    attention_id,
                    detail: AlertDetail {
                        actionable: true,
                        prompt: Some(prompt.clone()),
                        options: vec!["Allow".into(), "Deny".into()],
                        ..Default::default()
                    },
                },
                cancel_tx: Some(cancel_tx),
            };

            let pending_id = {
                let mut pending_lock = service.pending_approvals.lock();
                let id = service.next_pending_id.fetch_add(1, Ordering::Relaxed);
                pending_lock.insert(id, pending);
                id
            };

            let this_timer = Arc::clone(&service);
            let s_id = session_id.clone();
            let p_text = prompt.clone();

            let timer_task = tokio::spawn(async move {
                tokio::select! {
                    _ = tokio::time::sleep(delay) => {
                        let pending = {
                            let mut pending_lock = this_timer.pending_approvals.lock();
                            pending_lock.remove(&pending_id)
                        };
                        if let Some(pending) = pending {
                            let still_open = this_timer.is_prompt_still_open(&s_id, attention_id, &p_text);
                            if still_open {
                                this_timer.dispatch_alert(&pending.alert).await;
                            }
                        }
                    }
                    _ = cancel_rx => {}
                }
            });

            let this_annotate = Arc::clone(&service);
            let s_id_ann = session_id.clone();
            let p_text_ann = prompt.clone();
            let annotate_task = tokio::spawn(async move {
                if i % 2 == 1 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                let _ = this_annotate
                    .annotate_pending_approval(
                        &s_id_ann,
                        attention_id,
                        &p_text_ann,
                        format!("Note {i}"),
                    )
                    .await;
            });

            let _ = tokio::join!(timer_task, annotate_task);

            let payload = tokio::time::timeout(Duration::from_secs(3), received_rx.recv())
                .await
                .expect("must receive push within timeout")
                .expect("channel must not close");

            assert_eq!(payload["session_id"], session_id);
            assert_eq!(payload["prompt_id"], attention_id);

            tokio::time::sleep(Duration::from_millis(10)).await;
            assert!(
                received_rx.try_recv().is_err(),
                "duplicate push sent for {session_id}"
            );
        }

        handle.abort();
    }
}
