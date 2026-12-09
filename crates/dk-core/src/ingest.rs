//! Single-entry Ingest Pipeline (`ING-01`..`ING-06`) and strict JSONL envelope parser (`CON-07`).

use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Map, Value};

use crate::error::KernelError;
use crate::sanitize::{
    redact_secrets_json, redact_secrets_str, strip_echo_json, strip_echo_str, truncate_raw,
};
use crate::scopes::ensure_scope_in_tx;
use crate::seams::{Clock, Entropy};
use crate::sessions::{is_session_tainted_in_tx, mark_session_tainted_in_tx};
use crate::tokenizer::enrich_entities;
use crate::types::{
    AuthorId, ChannelName, EnsureScopeRequest, EpochMs, EventId, IngestReceipt, IngestRequest,
    KernelConfig, LamportTs, ResourceKey, ScopeId, SessionId, TrustTier,
};
use crate::verify_invariant;

const TITLE_MAX_BYTES: usize = 4 * 1024;
const BODY_MAX_BYTES: usize = 256 * 1024;
const RAW_ACCEPTED_MAX_BYTES: usize = 1024 * 1024;
const ENTITIES_MAX_BYTES: usize = 64 * 1024;
const META_MAX_BYTES: usize = 64 * 1024;
const EXTREF_MAX_BYTES: usize = 512;
const ROOT_ID_MAX_BYTES: usize = 512;
const STORED_ROW_MAX_BYTES: usize = 768 * 1024; // Strictly below SQLITE_LIMIT_LENGTH (1 MiB)

/// Private validated envelope — constructible ONLY through `IngestPipeline::validate` (`CON-04`).
pub(crate) struct ValidatedEnvelope {
    scope: ScopeId,
    parent_scope: Option<ScopeId>,
    auto_create_scope: bool,
    channel: ChannelName,
    event_time: EpochMs,
    author: AuthorId,
    session_id: Option<SessionId>,
    external_ref: Option<String>,
    entities: String,
    title: String,
    body: String,
    raw: String,
    kind: String,
    root_id: Option<String>,
    meta_json: String,
    resources: Vec<ResourceKey>,
    dropped_invalid_resources: usize,
    redaction_count: usize,
    skipped_echo_only: bool,
    derived_trust_tier: TrustTier,
}

pub(crate) struct IngestPipeline;

impl IngestPipeline {
    /// Validate, strip echo, redact secrets, truncate `raw`, tokenize `entities`, and derive channel `TrustTier`.
    pub(crate) fn validate(
        req: &IngestRequest,
        config: &KernelConfig,
    ) -> Result<ValidatedEnvelope, KernelError> {
        // ING-01: Structural validation & size caps.
        if req.event_time.0 < 0 {
            return Err(KernelError::InvalidInput(
                "event_time must be >= 0".to_owned(),
            ));
        }
        let kind = if req.kind.trim().is_empty() {
            "turn".to_owned()
        } else {
            req.kind.clone()
        };
        if kind.len() > 64 || kind.chars().any(|c| c == '\0' || c.is_control()) {
            return Err(KernelError::InvalidInput(
                "kind must be 1..=64 non-control characters".to_owned(),
            ));
        }
        if req.title.len() > TITLE_MAX_BYTES {
            return Err(KernelError::PayloadTooLarge(format!(
                "title exceeds {TITLE_MAX_BYTES} bytes"
            )));
        }
        if req.body.len() > BODY_MAX_BYTES {
            return Err(KernelError::PayloadTooLarge(format!(
                "body exceeds {BODY_MAX_BYTES} bytes"
            )));
        }
        if req.raw.len() > RAW_ACCEPTED_MAX_BYTES {
            return Err(KernelError::PayloadTooLarge(format!(
                "raw exceeds {RAW_ACCEPTED_MAX_BYTES} bytes"
            )));
        }
        if req.entities.len() > ENTITIES_MAX_BYTES {
            return Err(KernelError::PayloadTooLarge(format!(
                "entities exceeds {ENTITIES_MAX_BYTES} bytes"
            )));
        }
        if let Some(ref ext) = req.external_ref {
            if ext.trim().is_empty() {
                return Err(KernelError::InvalidInput(
                    "external_ref must not be empty when supplied".to_owned(),
                ));
            }
            if ext.len() > EXTREF_MAX_BYTES {
                return Err(KernelError::PayloadTooLarge(format!(
                    "external_ref exceeds {EXTREF_MAX_BYTES} bytes"
                )));
            }
        }
        if let Some(ref rid) = req.root_id {
            if rid.trim().is_empty() {
                return Err(KernelError::InvalidInput(
                    "root_id must not be empty when supplied".to_owned(),
                ));
            }
            if rid.len() > ROOT_ID_MAX_BYTES {
                return Err(KernelError::PayloadTooLarge(format!(
                    "root_id exceeds {ROOT_ID_MAX_BYTES} bytes"
                )));
            }
        }

        // Bound session check (ING-01).
        let session_id = match (&req.bound_session_id, &req.session_id) {
            (Some(bound), Some(given)) if bound != given => {
                return Err(KernelError::PrivilegeViolation(format!(
                    "envelope session_id '{}' does not match transport-bound session '{}'",
                    given, bound
                )));
            }
            (Some(bound), _) => Some(bound.clone()),
            (None, given) => given.clone(),
        };

        if req.title.trim().is_empty() && req.body.trim().is_empty() && req.raw.trim().is_empty() {
            return Err(KernelError::InvalidInput(
                "event must have non-empty title, body, or raw".to_owned(),
            ));
        }

        if !req.meta.is_object() {
            return Err(KernelError::InvalidInput(
                "meta must be a JSON object".to_owned(),
            ));
        }

        let derived_trust_tier = config.channel_trust.classify(&req.channel, &req.author);

        // ING-02: Echo-loop stripping BEFORE indexing and redaction.
        let stripped_title = strip_echo_str(&req.title);
        let stripped_body = strip_echo_str(&req.body);
        let stripped_raw = strip_echo_str(&req.raw);
        let stripped_entities = strip_echo_str(&req.entities);
        let stripped_meta = strip_echo_json(&req.meta);

        if stripped_title.trim().is_empty()
            && stripped_body.trim().is_empty()
            && stripped_raw.trim().is_empty()
        {
            return Ok(ValidatedEnvelope {
                scope: req.scope.clone(),
                parent_scope: req.parent_scope.clone(),
                auto_create_scope: req.auto_create_scope,
                channel: req.channel.clone(),
                event_time: req.event_time,
                author: req.author.clone(),
                session_id,
                external_ref: req.external_ref.clone(),
                entities: String::new(),
                title: String::new(),
                body: String::new(),
                raw: String::new(),
                kind,
                root_id: req.root_id.clone(),
                meta_json: "{}".to_owned(),
                resources: Vec::new(),
                dropped_invalid_resources: 0,
                redaction_count: 0,
                skipped_echo_only: true,
                derived_trust_tier,
            });
        }

        // ING-03: Deterministic narrow secret redaction + raw truncation.
        let (redacted_entities, c_ent) = redact_secrets_str(&stripped_entities);
        let (redacted_title, c_tit) = redact_secrets_str(&stripped_title);
        let (redacted_body, c_bod) = redact_secrets_str(&stripped_body);
        let (redacted_raw, c_raw) = redact_secrets_str(&stripped_raw);
        let (redacted_meta, c_met) = redact_secrets_json(&stripped_meta);
        let redaction_count = c_ent + c_tit + c_bod + c_raw + c_met;

        let final_raw = truncate_raw(&redacted_raw);

        // ING-04: Deterministic code-identifier tokenization into `entities` (NOT from `raw`).
        let final_entities = enrich_entities(&redacted_entities, &redacted_title, &redacted_body);

        // Extract valid meta.resources[] entries for event_resources sidecar (ING-06).
        let mut resources = Vec::new();
        let mut dropped_invalid_resources = 0usize;
        if let Some(arr) = redacted_meta.get("resources").and_then(Value::as_array) {
            for entry in arr {
                match entry.as_str().map(ResourceKey::parse) {
                    Some(Ok(rk)) => resources.push(rk),
                    _ => dropped_invalid_resources += 1,
                }
            }
        }

        let meta_json = serde_json::to_string(&redacted_meta)?;
        if meta_json.len() > META_MAX_BYTES {
            return Err(KernelError::PayloadTooLarge(format!(
                "meta_json exceeds {META_MAX_BYTES} bytes"
            )));
        }
        let final_entities = if final_entities.len() > ENTITIES_MAX_BYTES {
            let mut cut = ENTITIES_MAX_BYTES;
            while cut > 0 && !final_entities.is_char_boundary(cut) {
                cut -= 1;
            }
            final_entities[..cut].to_owned()
        } else {
            final_entities
        };
        let total_stored = final_entities.len()
            + redacted_title.len()
            + redacted_body.len()
            + final_raw.len()
            + meta_json.len();
        if total_stored > STORED_ROW_MAX_BYTES {
            return Err(KernelError::PayloadTooLarge(format!(
                "stored event row ({total_stored} bytes) exceeds {STORED_ROW_MAX_BYTES}-byte limit"
            )));
        }

        Ok(ValidatedEnvelope {
            scope: req.scope.clone(),
            parent_scope: req.parent_scope.clone(),
            auto_create_scope: req.auto_create_scope,
            channel: req.channel.clone(),
            event_time: req.event_time,
            author: req.author.clone(),
            session_id,
            external_ref: req.external_ref.clone(),
            entities: final_entities,
            title: redacted_title,
            body: redacted_body,
            raw: final_raw,
            kind,
            root_id: req.root_id.clone(),
            meta_json,
            resources,
            dropped_invalid_resources,
            redaction_count,
            skipped_echo_only: false,
            derived_trust_tier,
        })
    }
}

/// Persist a validated batch of envelopes inside a single `BEGIN IMMEDIATE` transaction (`ING-05`, `ING-06`).
pub(crate) fn persist_envelopes(
    conn: &mut Connection,
    envelopes: Vec<ValidatedEnvelope>,
    clock: &dyn Clock,
    entropy: &dyn Entropy,
) -> Result<Vec<IngestReceipt>, KernelError> {
    if envelopes.is_empty() {
        return Ok(Vec::new());
    }

    let now_ms = clock.now_ms();
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let mut prev_lamport: i64 =
        tx.query_row("SELECT COALESCE(MAX(lamport_ts), 0) FROM events", [], |r| {
            r.get(0)
        })?;

    let mut receipts = Vec::with_capacity(envelopes.len());

    for env in envelopes {
        if env.skipped_echo_only {
            receipts.push(IngestReceipt {
                event_id: None,
                lamport_ts: None,
                deduplicated: false,
                tombstoned: false,
                content_mismatch: false,
                skipped_echo_only: true,
                redaction_count: env.redaction_count,
                dropped_invalid_resources: env.dropped_invalid_resources,
                trust_tier: env.derived_trust_tier,
            });
            continue;
        }

        // Ensure scope exists (or auto-create if permitted).
        let scope_exists: bool = tx
            .query_row(
                "SELECT 1 FROM scopes WHERE id = ?1",
                params![env.scope.as_str()],
                |_| Ok(true),
            )
            .optional()?
            .unwrap_or(false);
        if !scope_exists {
            if env.auto_create_scope {
                ensure_scope_in_tx(
                    &tx,
                    &EnsureScopeRequest {
                        id: env.scope.clone(),
                        parent_id: env.parent_scope.clone(),
                        ephemeral: false,
                        protected: false,
                    },
                    now_ms,
                )?;
            } else {
                return Err(KernelError::ScopeNotFound(env.scope.to_string()));
            }
        }

        // ING-05 + ING-06: Idempotent external_ref deduplication & tombstone immunity.
        // Even on a deduplication hit, a tainted-channel envelope MUST taint the active session (ING-06).
        if let Some(ref ext_ref) = env.external_ref {
            let existing: Option<(String, String, String, String, String)> = tx
                .query_row(
                    "SELECT id, title, body, raw, trust_tier FROM events WHERE scope_id = ?1 AND external_ref = ?2",
                    params![env.scope.as_str(), ext_ref],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .optional()?;

            if let Some((existing_id, ex_title, ex_body, ex_raw, ex_trust)) = existing {
                if env.derived_trust_tier == TrustTier::Tainted
                    && let Some(ref sid) = env.session_id
                {
                    mark_session_tainted_in_tx(
                        &tx,
                        sid,
                        &env.scope,
                        &env.author,
                        &format!("tainted_channel:{}", env.channel),
                        now_ms,
                    )?;
                }
                let tombstoned: bool = tx
                    .query_row(
                        "SELECT 1 FROM tombstones WHERE target_id = ?1",
                        params![&existing_id],
                        |_| Ok(true),
                    )
                    .optional()?
                    .unwrap_or(false);
                let content_mismatch =
                    ex_title != env.title || ex_body != env.body || ex_raw != env.raw;
                receipts.push(IngestReceipt {
                    event_id: Some(EventId::parse(existing_id)?),
                    lamport_ts: None,
                    deduplicated: true,
                    tombstoned,
                    content_mismatch,
                    skipped_echo_only: false,
                    redaction_count: env.redaction_count,
                    dropped_invalid_resources: env.dropped_invalid_resources,
                    trust_tier: TrustTier::parse_db(&ex_trust)?,
                });
                continue;
            }
        }

        // ING-06: Channel Trust Policy + Atomic Session Taint Escalation & Contagious Event Taint.
        let mut effective_trust = env.derived_trust_tier;
        if let Some(ref sid) = env.session_id {
            let existing_tainted = is_session_tainted_in_tx(&tx, sid)?;

            if effective_trust == TrustTier::Tainted {
                // Monotonically mark session tainted in the same transaction (TNT-02).
                mark_session_tainted_in_tx(
                    &tx,
                    sid,
                    &env.scope,
                    &env.author,
                    &format!("tainted_channel:{}", env.channel),
                    now_ms,
                )?;
            } else if existing_tainted {
                // Contagious taint: every event ingested while session is tainted is stored tainted (ING-06).
                effective_trust = TrustTier::Tainted;
            }
        }

        // STO-03: Monotonic lamport_ts.
        let next_lamport = prev_lamport + 1;
        verify_invariant!(
            next_lamport > prev_lamport && next_lamport >= 1,
            "lamport_ts must strictly increase"
        );
        prev_lamport = next_lamport;

        let event_id = EventId::generate(clock, entropy);
        let root_id = env
            .root_id
            .filter(|r| !r.is_empty())
            .or_else(|| env.external_ref.clone())
            .unwrap_or_else(|| event_id.as_str().to_owned());

        tx.execute(
            "INSERT INTO events(
               id, scope_id, lamport_ts, root_id, author_id, session_id, channel,
               external_ref, trust_tier, kind, entities, title, body, raw, meta_json,
               event_time, ingested_at
             ) VALUES (
               ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17
             )",
            params![
                event_id.as_str(),
                env.scope.as_str(),
                next_lamport,
                root_id,
                env.author.as_str(),
                env.session_id.as_ref().map(SessionId::as_str),
                env.channel.as_str(),
                env.external_ref.as_deref(),
                effective_trust.as_str(),
                env.kind,
                env.entities,
                env.title,
                env.body,
                env.raw,
                env.meta_json,
                env.event_time.0,
                now_ms.0,
            ],
        )?;

        for rk in &env.resources {
            tx.execute(
                "INSERT OR IGNORE INTO event_resources(resource, event_id) VALUES (?1, ?2)",
                params![rk.as_str(), event_id.as_str()],
            )?;
        }

        receipts.push(IngestReceipt {
            event_id: Some(event_id),
            lamport_ts: Some(LamportTs::new_event(
                u64::try_from(next_lamport).unwrap_or(1),
            )?),
            deduplicated: false,
            tombstoned: false,
            content_mismatch: false,
            skipped_echo_only: false,
            redaction_count: env.redaction_count,
            dropped_invalid_resources: env.dropped_invalid_resources,
            trust_tier: effective_trust,
        });
    }

    tx.commit()?;
    Ok(receipts)
}

/// Parameters for a trusted kernel-generated audit `Event` (`taint_cleared`, `item_approved`, `purged`).
pub(crate) struct AuditEvent<'a> {
    pub scope_id: &'a str,
    pub author_id: &'a AuthorId,
    pub session_id: Option<&'a SessionId>,
    pub kind: &'a str,
    pub entities: &'a str,
    pub title: &'a str,
    pub body: &'a str,
    pub meta_json: &'a str,
}

/// Append a trusted audit `Event` with monotonic `lamport_ts = max(lamport_ts) + 1` inside an active write tx (`STO-03`).
pub(crate) fn append_audit_event_in_tx(
    tx: &rusqlite::Transaction<'_>,
    event: AuditEvent<'_>,
    now_ms: EpochMs,
    clock: &dyn Clock,
    entropy: &dyn Entropy,
) -> Result<EventId, KernelError> {
    let prev_lamport: i64 =
        tx.query_row("SELECT COALESCE(MAX(lamport_ts), 0) FROM events", [], |r| {
            r.get(0)
        })?;
    let next_lamport = prev_lamport + 1;
    verify_invariant!(
        next_lamport > prev_lamport && next_lamport >= 1,
        "lamport_ts must strictly increase"
    );
    let ev_id = EventId::generate(clock, entropy);
    tx.execute(
        "INSERT INTO events(
           id, scope_id, lamport_ts, root_id, author_id, session_id, channel,
           external_ref, trust_tier, kind, entities, title, body, raw, meta_json,
           event_time, ingested_at
         ) VALUES (
           ?1, ?2, ?3, ?4, ?5, ?6, 'cli', NULL, 'trusted', ?7, ?8, ?9, ?10, '', ?11, ?12, ?12
         )",
        params![
            ev_id.as_str(),
            event.scope_id,
            next_lamport,
            ev_id.as_str(),
            event.author_id.as_str(),
            event.session_id.map(SessionId::as_str),
            event.kind,
            event.entities,
            event.title,
            event.body,
            event.meta_json,
            now_ms.0
        ],
    )?;
    Ok(ev_id)
}

/// Optional CLI/transport defaults applied when fields are omitted in a JSONL envelope (`CLI-04`).
#[derive(Clone, Debug, Default)]
pub struct IngestEnvelopeDefaults {
    /// Default scope when `"scope"` is omitted.
    pub scope: Option<ScopeId>,
    /// Default parent scope when auto-creating a scope.
    pub parent_scope: Option<ScopeId>,
    /// Default channel when `"channel"` is omitted.
    pub channel: Option<ChannelName>,
    /// Default author when `"author"` is omitted.
    pub author: Option<AuthorId>,
    /// Default event timestamp when `"event_time"` is omitted.
    pub event_time: Option<EpochMs>,
    /// Transport-bound session ID, if any.
    pub bound_session_id: Option<SessionId>,
    /// Whether to auto-create missing scopes (`true` by default for CLI/HTTP).
    pub auto_create_scope: bool,
}

const ALLOWED_ENVELOPE_KEYS: &[&str] = &[
    "scope",
    "parent_scope",
    "channel",
    "event_time",
    "author",
    "body",
    "external_ref",
    "entities",
    "title",
    "raw",
    "kind",
    "root_id",
    "session_id",
    "meta",
];

/// Strictly parse a single JSONL `IngestEnvelope` (`CON-07`, `ING-01`).
///
/// Rejects `"trust_tier"` with `ERR_PRIVILEGE_VIOLATION` and any other unknown key with `ERR_INVALID_INPUT`.
pub fn parse_ingest_envelope_json(
    raw_json: &str,
    defaults: &IngestEnvelopeDefaults,
) -> Result<IngestRequest, KernelError> {
    let val: Value = serde_json::from_str(raw_json)?;
    let Some(obj) = val.as_object() else {
        return Err(KernelError::InvalidInput(
            "ingest envelope must be a JSON object".to_owned(),
        ));
    };

    for key in obj.keys() {
        if key == "trust_tier" {
            return Err(KernelError::PrivilegeViolation(
                "caller-supplied 'trust_tier' is prohibited".to_owned(),
            ));
        }
        if !ALLOWED_ENVELOPE_KEYS.contains(&key.as_str()) {
            return Err(KernelError::InvalidInput(format!(
                "unknown field in ingest envelope: '{key}'"
            )));
        }
    }

    let get_opt_str = |k: &str| -> Result<Option<String>, KernelError> {
        match obj.get(k) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) => Ok(Some(s.clone())),
            Some(_) => Err(KernelError::InvalidInput(format!(
                "field '{k}' must be a string"
            ))),
        }
    };

    let scope = match get_opt_str("scope")? {
        Some(s) => ScopeId::parse(s)?,
        None => defaults.scope.clone().ok_or_else(|| {
            KernelError::InvalidInput("missing required field 'scope'".to_owned())
        })?,
    };

    let parent_scope = match get_opt_str("parent_scope")? {
        Some(s) => Some(ScopeId::parse(s)?),
        None => defaults.parent_scope.clone(),
    };

    let channel = match get_opt_str("channel")? {
        Some(s) => ChannelName::parse(s)?,
        None => defaults.channel.clone().ok_or_else(|| {
            KernelError::InvalidInput("missing required field 'channel'".to_owned())
        })?,
    };

    let author = match get_opt_str("author")? {
        Some(s) => AuthorId::parse(s)?,
        None => defaults.author.clone().ok_or_else(|| {
            KernelError::InvalidInput("missing required field 'author'".to_owned())
        })?,
    };

    let event_time = match obj.get("event_time") {
        None | Some(Value::Null) => defaults.event_time.ok_or_else(|| {
            KernelError::InvalidInput("missing required field 'event_time'".to_owned())
        })?,
        Some(v) => {
            let ms = v.as_i64().ok_or_else(|| {
                KernelError::InvalidInput("field 'event_time' must be an integer".to_owned())
            })?;
            EpochMs::parse_non_negative(ms)?
        }
    };

    let body = get_opt_str("body")?.unwrap_or_default();
    let title = get_opt_str("title")?.unwrap_or_default();
    let raw = get_opt_str("raw")?.unwrap_or_default();
    let entities = get_opt_str("entities")?.unwrap_or_default();
    let kind = get_opt_str("kind")?.unwrap_or_else(|| "turn".to_owned());
    let external_ref = get_opt_str("external_ref")?;
    let root_id = get_opt_str("root_id")?;
    let session_id = match get_opt_str("session_id")? {
        Some(s) => Some(SessionId::parse(s)?),
        None => None,
    };

    let meta = match obj.get("meta") {
        None | Some(Value::Null) => Value::Object(Map::new()),
        Some(v) if v.is_object() => v.clone(),
        Some(_) => {
            return Err(KernelError::InvalidInput(
                "field 'meta' must be a JSON object".to_owned(),
            ));
        }
    };

    Ok(IngestRequest {
        scope,
        parent_scope,
        auto_create_scope: defaults.auto_create_scope,
        channel,
        event_time,
        author,
        session_id,
        bound_session_id: defaults.bound_session_id.clone(),
        external_ref,
        entities,
        title,
        body,
        raw,
        kind,
        root_id,
        meta,
    })
}
