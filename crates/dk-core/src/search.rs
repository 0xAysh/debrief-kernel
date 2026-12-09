//! 4-slot weighted FTS5 search, positive-is-better scoring, Origin Root dedup, and lexical MMR (`SRC-01`..`SRC-04`).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{OptionalExtension, Row, params};

use crate::error::KernelError;
use crate::sandbox::{SandboxedReadHandle, TrustedSql};
use crate::tokenizer::{
    QueryTokens, extract_citation_tokens, extract_query_tokens, fts5_escape_term,
    fts5_phrase_for_compound, haystack_token_set, jaccard_similarity, lexical_word_set,
};
use crate::types::{EpochMs, HitSource, ScopeId, SearchHit, SessionId, TrustTier};
use crate::verify_invariant;

const MAX_FTS_QUERY_TERMS: usize = 24;
const FTS_CANDIDATE_LIMIT: i64 = 40;
const FALLBACK_FTS_THRESHOLD: usize = 5;
const FALLBACK_MAX_CODE_TOKENS: usize = 8;
const FALLBACK_CANDIDATE_LIMIT: i64 = 10;
const FALLBACK_CANDIDATE_CAP: usize = 10;
const MIN_ROWS_FOR_DF_DROP: i64 = 8;

/// Ranking and tie-breaking key shared by live search MMR and Gate/replay MMR.
#[derive(Clone, Copy, Debug)]
pub(crate) struct MmrKey<'a> {
    pub score: f64,
    pub scope_depth: usize,
    pub id: &'a str,
}

impl MmrKey<'_> {
    /// Deterministic ranking comparator: `score DESC`, `scope_depth ASC`, `id ASC`.
    pub(crate) fn cmp_rank(&self, other: &Self) -> Ordering {
        other
            .score
            .total_cmp(&self.score)
            .then_with(|| self.scope_depth.cmp(&other.scope_depth))
            .then_with(|| self.id.cmp(other.id))
    }
}

struct RawCandidate {
    id: String,
    source: HitSource,
    scope_raw: String,
    depth_i: i64,
    trust_raw: String,
    root_id: String,
    kind: String,
    pinned: bool,
    entity_field: String,
    title: String,
    body: String,
    source_ids_raw: Option<String>,
    timestamp_ms: i64,
    raw_bm25: f64,
}

struct ScoreBreakdown {
    bm25_norm: f64,
    entity_boost: f64,
    has_exact_entity_hit: bool,
    scope_bonus: f64,
    kind_bonus: f64,
    trust_mult: f64,
    anchor_mult: f64,
    score: f64,
}

/// Internal scored candidate shared between `search` and `run_gate`.
#[derive(Clone, Debug)]
pub(crate) struct ScoredCandidate {
    pub hit: SearchHit,
    pub word_set: BTreeSet<String>,
    pub citation_tokens: Vec<String>,
}

/// Options controlling scoped candidate retrieval.
pub(crate) struct RetrieveOptions<'a> {
    pub query: &'a str,
    pub kind: Option<&'a str>,
    pub include_events: bool,
    pub include_items: bool,
    pub compact: bool,
    pub exclude_session_id: Option<&'a SessionId>,
    pub exclude_pinned_items: bool,
}

/// Retrieve, score (`SRC-03`), and root-deduplicate (`SRC-04` step 1) candidates.
pub(crate) fn retrieve_scored_candidates(
    handle: &SandboxedReadHandle,
    opts: &RetrieveOptions<'_>,
) -> Result<Vec<ScoredCandidate>, KernelError> {
    let qt = extract_query_tokens(opts.query);
    if qt.raw_terms.is_empty() && qt.code_tokens.is_empty() {
        return Ok(Vec::new());
    }

    let mut raw_candidates: Vec<ScoredCandidate> = Vec::new();
    let mut seen_ids: BTreeSet<String> = BTreeSet::new();

    // 1. Items retrieval (3 slots: tags=4.0, title=3.0, body=2.0).
    // Apply Pin exclusion in SQL BEFORE LIMIT so pinned items never crowd out eligible recall (`GAT-02`).
    if opts.include_items {
        let excl_pins_i = i64::from(opts.exclude_pinned_items);
        let item_match = build_fts5_match_expr(handle, &qt.raw_terms, &qt.code_tokens, true)?;
        let mut fts_item_count = 0usize;
        if let Some(ref expr) = item_match {
            let mut stmt = handle.prepare_trusted(TrustedSql(
                "SELECT i.id, i.scope_id, i.scope_depth, i.trust_tier, i.root_id, i.kind,
                        i.pinned, i.tags, i.title, i.body, i.source_ids, i.updated_at,
                        bm25(items_fts, 0.0, 4.0, 3.0, 2.0) AS raw_bm25
                 FROM items_fts f
                 JOIN scoped_items i ON i.id = f.id
                 WHERE items_fts MATCH ?1
                   AND (?2 IS NULL OR i.kind = ?2)
                   AND (?4 = 0 OR i.pinned = 0)
                 ORDER BY raw_bm25 ASC, i.id ASC
                 LIMIT ?3",
            ))?;
            let rows = stmt.query_map(
                params![expr, opts.kind, FTS_CANDIDATE_LIMIT, excl_pins_i],
                |r| map_item_row(r, true),
            )?;
            for row in rows {
                let raw = row?;
                if seen_ids.insert(raw.id.clone()) {
                    fts_item_count += 1;
                    raw_candidates.push(build_candidate(handle, raw, &qt, opts)?);
                }
            }
        }

        // Cold-start substring fallback for punctuation-heavy code_tokens (SRC-02).
        if fts_item_count < FALLBACK_FTS_THRESHOLD && !qt.code_tokens.is_empty() {
            let mut stmt = handle.prepare_trusted(TrustedSql(
                "SELECT i.id, i.scope_id, i.scope_depth, i.trust_tier, i.root_id, i.kind,
                        i.pinned, i.tags, i.title, i.body, i.source_ids, i.updated_at
                 FROM scoped_items i
                 WHERE instr(lower(i.tags || ' ' || i.title), ?1) > 0
                   AND (?2 IS NULL OR i.kind = ?2)
                   AND (?4 = 0 OR i.pinned = 0)
                 ORDER BY i.scope_depth ASC, i.updated_at DESC, i.id ASC
                 LIMIT ?3",
            ))?;
            let mut fallback_added = 0usize;
            for code_tok in qt.code_tokens.iter().take(FALLBACK_MAX_CODE_TOKENS) {
                if fallback_added >= FALLBACK_CANDIDATE_CAP {
                    break;
                }
                let rows = stmt.query_map(
                    params![code_tok, opts.kind, FALLBACK_CANDIDATE_LIMIT, excl_pins_i],
                    |r| map_item_row(r, false),
                )?;
                for row in rows {
                    if fallback_added >= FALLBACK_CANDIDATE_CAP {
                        break;
                    }
                    let raw = row?;
                    if seen_ids.insert(raw.id.clone()) {
                        raw_candidates.push(build_candidate(handle, raw, &qt, opts)?);
                        fallback_added += 1;
                    }
                }
            }
        }
    }

    // 2. Events retrieval (4 salience slots: entities=5.0, title=3.0, body=2.0, raw=0.5).
    if opts.include_events {
        let ev_match = build_fts5_match_expr(handle, &qt.raw_terms, &qt.code_tokens, false)?;
        let excl_sid = opts.exclude_session_id.map(SessionId::as_str);
        let mut fts_ev_count = 0usize;
        if let Some(ref expr) = ev_match {
            let mut stmt = handle.prepare_trusted(TrustedSql(
                "SELECT e.id, e.scope_id, e.scope_depth, e.trust_tier, e.root_id, e.kind,
                        e.entities, e.title, e.body, e.event_time,
                        bm25(events_fts, 0.0, 5.0, 3.0, 2.0, 0.5) AS raw_bm25
                 FROM events_fts f
                 JOIN scoped_events e ON e.id = f.id
                 WHERE events_fts MATCH ?1
                   AND (?2 IS NULL OR e.kind = ?2)
                   AND (?3 IS NULL OR e.session_id IS NULL OR e.session_id != ?3)
                 ORDER BY raw_bm25 ASC, e.id ASC
                 LIMIT ?4",
            ))?;
            let rows = stmt.query_map(
                params![expr, opts.kind, excl_sid, FTS_CANDIDATE_LIMIT],
                |r| map_event_row(r, true),
            )?;
            for row in rows {
                let raw = row?;
                if seen_ids.insert(raw.id.clone()) {
                    fts_ev_count += 1;
                    raw_candidates.push(build_candidate(handle, raw, &qt, opts)?);
                }
            }
        }

        // Cold-start substring fallback for events (SRC-02).
        if fts_ev_count < FALLBACK_FTS_THRESHOLD && !qt.code_tokens.is_empty() {
            let mut stmt = handle.prepare_trusted(TrustedSql(
                "SELECT e.id, e.scope_id, e.scope_depth, e.trust_tier, e.root_id, e.kind,
                        e.entities, e.title, e.body, e.event_time
                 FROM scoped_events e
                 WHERE instr(lower(e.entities || ' ' || e.title), ?1) > 0
                   AND (?2 IS NULL OR e.kind = ?2)
                   AND (?3 IS NULL OR e.session_id IS NULL OR e.session_id != ?3)
                 ORDER BY e.scope_depth ASC, e.event_time DESC, e.id ASC
                 LIMIT ?4",
            ))?;
            let mut fallback_added = 0usize;
            for code_tok in qt.code_tokens.iter().take(FALLBACK_MAX_CODE_TOKENS) {
                if fallback_added >= FALLBACK_CANDIDATE_CAP {
                    break;
                }
                let rows = stmt.query_map(
                    params![code_tok, opts.kind, excl_sid, FALLBACK_CANDIDATE_LIMIT],
                    |r| map_event_row(r, false),
                )?;
                for row in rows {
                    if fallback_added >= FALLBACK_CANDIDATE_CAP {
                        break;
                    }
                    let raw = row?;
                    if seen_ids.insert(raw.id.clone()) {
                        raw_candidates.push(build_candidate(handle, raw, &qt, opts)?);
                        fallback_added += 1;
                    }
                }
            }
        }
    }

    // Always-on security invariant (ENG-04): zero tainted hits.
    for cand in &raw_candidates {
        verify_invariant!(
            cand.hit.trust_tier != TrustTier::Tainted,
            "search must never return tainted candidates"
        );
    }

    // SRC-04 step 1: compute independent_roots across distinct root_ids sharing normalized title.
    let mut roots_by_title: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for cand in &raw_candidates {
        let norm_title = cand.hit.title.trim().to_lowercase();
        if !norm_title.is_empty() {
            roots_by_title
                .entry(norm_title)
                .or_default()
                .insert(cand.hit.root_id.clone());
        }
    }
    for cand in &mut raw_candidates {
        let norm_title = cand.hit.title.trim().to_lowercase();
        if let Some(roots) = roots_by_title.get(&norm_title) {
            cand.hit.independent_roots = roots.len().max(1);
        } else {
            cand.hit.independent_roots = 1;
        }
    }

    // SRC-04 step 1: Origin Root deduplication (keep best per root_id).
    let mut best_by_root: BTreeMap<String, ScoredCandidate> = BTreeMap::new();
    for cand in raw_candidates {
        let key = cand.hit.root_id.clone();
        match best_by_root.get(&key) {
            Some(existing) if cmp_root_dedup(existing, &cand) != Ordering::Greater => {}
            _ => {
                best_by_root.insert(key, cand);
            }
        }
    }

    let mut deduped: Vec<ScoredCandidate> = best_by_root.into_values().collect();
    deduped.sort_by(cmp_score_desc);
    Ok(deduped)
}

/// Apply greedy lexical MMR diversification over index space (`SRC-04` step 2).
pub(crate) fn select_mmr_indices<'a, K, S>(
    count: usize,
    limit: usize,
    lambda: f64,
    key_at: K,
    similarity: S,
) -> Vec<usize>
where
    K: Fn(usize) -> MmrKey<'a>,
    S: Fn(usize, usize) -> f64,
{
    let target = limit.min(count);
    if target == 0 {
        return Vec::new();
    }

    let mut selected_indices: Vec<usize> = Vec::with_capacity(target);
    let mut chosen = vec![false; count];

    // First candidate is argmax by MmrKey::cmp_rank (index 0 when pre-sorted).
    let first = (0..count)
        .min_by(|&a, &b| key_at(a).cmp_rank(&key_at(b)))
        .unwrap_or(0);
    selected_indices.push(first);
    chosen[first] = true;

    while selected_indices.len() < target {
        let mut best_idx: Option<usize> = None;
        let mut best_mmr = f64::NEG_INFINITY;

        for (i, &is_chosen) in chosen.iter().enumerate() {
            if is_chosen {
                continue;
            }
            let key_i = key_at(i);
            let max_sim = selected_indices
                .iter()
                .map(|&s_idx| similarity(i, s_idx))
                .fold(0.0_f64, f64::max);
            let mmr = lambda * key_i.score - (1.0 - lambda) * max_sim;

            let is_better = match best_idx {
                None => true,
                Some(b_idx) => {
                    if (mmr - best_mmr).abs() > 1e-12 {
                        mmr > best_mmr
                    } else {
                        key_i.cmp_rank(&key_at(b_idx)) == Ordering::Less
                    }
                }
            };
            if is_better {
                best_mmr = mmr;
                best_idx = Some(i);
            }
        }

        if let Some(idx) = best_idx {
            chosen[idx] = true;
            selected_indices.push(idx);
        } else {
            break;
        }
    }

    selected_indices
}

/// Apply greedy lexical MMR diversification (`SRC-04` step 2).
pub(crate) fn select_mmr(
    candidates: &[ScoredCandidate],
    limit: usize,
    lambda: f64,
) -> Vec<ScoredCandidate> {
    select_mmr_indices(
        candidates.len(),
        limit,
        lambda,
        |i| MmrKey {
            score: candidates[i].hit.score,
            scope_depth: candidates[i].hit.scope_depth,
            id: &candidates[i].hit.id,
        },
        |i, j| jaccard_similarity(&candidates[i].word_set, &candidates[j].word_set),
    )
    .into_iter()
    .map(|i| candidates[i].clone())
    .collect()
}

fn build_fts5_match_expr(
    handle: &SandboxedReadHandle,
    raw_terms: &[String],
    code_tokens: &[String],
    is_items: bool,
) -> Result<Option<String>, KernelError> {
    let total_rows: i64 = if is_items {
        handle
            .prepare_trusted(TrustedSql("SELECT COUNT(*) FROM items"))?
            .query_row([], |r| r.get(0))?
    } else {
        handle
            .prepare_trusted(TrustedSql("SELECT COUNT(*) FROM events"))?
            .query_row([], |r| r.get(0))?
    };

    let mut exprs: Vec<String> = Vec::new();
    let mut seen_canonical: BTreeSet<String> = BTreeSet::new();

    // Compound code_tokens as FTS5 phrases first (SRC-01).
    for tok in code_tokens {
        if let Some(phrase) = fts5_phrase_for_compound(tok) {
            let canon = canonical_fts_meaning(tok);
            if seen_canonical.insert(canon) {
                exprs.push(phrase);
                if exprs.len() >= MAX_FTS_QUERY_TERMS {
                    return Ok(Some(exprs.join(" OR ")));
                }
            }
        }
    }

    // Filter high-DF terms (>50% of table rows) using temp fts5vocab tables (SRC-01),
    // deduplicating by FTS5 normalized meaning so a compound path is never added twice.
    let mut kept_terms: Vec<String> = Vec::new();
    let mut fallback_terms: Vec<String> = Vec::new();
    for term in raw_terms {
        let Some(escaped) = fts5_escape_term(term) else {
            continue;
        };
        let canon = canonical_fts_meaning(term);
        if canon.is_empty() || !seen_canonical.insert(canon) {
            continue;
        }
        fallback_terms.push(escaped.clone());

        let too_common = if total_rows >= MIN_ROWS_FOR_DF_DROP {
            is_high_df_term(handle, term, total_rows, is_items)?
        } else {
            false
        };

        if !too_common {
            kept_terms.push(escaped);
        }
    }

    let source_terms = if kept_terms.is_empty() && exprs.is_empty() {
        fallback_terms
    } else {
        kept_terms
    };

    for t in source_terms {
        exprs.push(t);
        if exprs.len() >= MAX_FTS_QUERY_TERMS {
            break;
        }
    }

    if exprs.is_empty() {
        Ok(None)
    } else {
        Ok(Some(exprs.join(" OR ")))
    }
}

fn map_item_row(r: &Row<'_>, with_bm25: bool) -> rusqlite::Result<RawCandidate> {
    Ok(RawCandidate {
        id: r.get(0)?,
        source: HitSource::Item,
        scope_raw: r.get(1)?,
        depth_i: r.get(2)?,
        trust_raw: r.get(3)?,
        root_id: r.get(4)?,
        kind: r.get(5)?,
        pinned: r.get::<_, i64>(6)? != 0,
        entity_field: r.get(7)?,
        title: r.get(8)?,
        body: r.get(9)?,
        source_ids_raw: Some(r.get(10)?),
        timestamp_ms: r.get(11)?,
        raw_bm25: if with_bm25 { r.get(12)? } else { 0.0 },
    })
}

fn map_event_row(r: &Row<'_>, with_bm25: bool) -> rusqlite::Result<RawCandidate> {
    Ok(RawCandidate {
        id: r.get(0)?,
        source: HitSource::Event,
        scope_raw: r.get(1)?,
        depth_i: r.get(2)?,
        trust_raw: r.get(3)?,
        root_id: r.get(4)?,
        kind: r.get(5)?,
        pinned: false,
        entity_field: r.get(6)?,
        title: r.get(7)?,
        body: r.get(8)?,
        source_ids_raw: None,
        timestamp_ms: r.get(9)?,
        raw_bm25: if with_bm25 { r.get(10)? } else { 0.0 },
    })
}

fn build_candidate(
    handle: &SandboxedReadHandle,
    raw: RawCandidate,
    qt: &QueryTokens,
    opts: &RetrieveOptions<'_>,
) -> Result<ScoredCandidate, KernelError> {
    let scope_id = ScopeId::parse(raw.scope_raw)?;
    let scope_depth = usize::try_from(raw.depth_i.max(0)).unwrap_or(0);
    let trust_tier = TrustTier::parse_db(&raw.trust_raw)?;

    let source_ids = match raw.source_ids_raw.as_deref() {
        Some(source_ids_raw) => {
            filter_visible_source_ids(handle, source_ids_raw, opts.exclude_session_id)?
        }
        None => Vec::new(),
    };

    let haystack = haystack_token_set(&raw.entity_field, &raw.title);
    let word_set = lexical_word_set(&raw.title, &raw.body);
    let citation_tokens = extract_citation_tokens(&raw.title, &raw.body, &raw.entity_field);

    let breakdown = compute_score(
        raw.raw_bm25,
        &haystack,
        qt,
        scope_depth,
        raw.source,
        &raw.kind,
        trust_tier,
    );

    let display_body = if opts.compact {
        compact_snippet(&raw.body, 280)
    } else {
        raw.body
    };

    Ok(ScoredCandidate {
        hit: SearchHit {
            id: raw.id,
            source: raw.source,
            scope_id,
            scope_depth,
            trust_tier,
            root_id: raw.root_id,
            kind: raw.kind,
            pinned: raw.pinned,
            title: raw.title,
            body: display_body,
            source_ids,
            timestamp_ms: EpochMs(raw.timestamp_ms),
            score: breakdown.score,
            raw_bm25: raw.raw_bm25,
            bm25_norm: breakdown.bm25_norm,
            entity_boost: breakdown.entity_boost,
            scope_bonus: breakdown.scope_bonus,
            kind_bonus: breakdown.kind_bonus,
            trust_mult: breakdown.trust_mult,
            anchor_mult: breakdown.anchor_mult,
            has_exact_entity_hit: breakdown.has_exact_entity_hit,
            independent_roots: 1,
            anchor_status: None,
            stale_badge: None,
        },
        word_set,
        citation_tokens,
    })
}

/// Exact positive-is-better `SRC-03` scoring formula.
fn compute_score(
    raw_bm25: f64,
    haystack: &BTreeSet<String>,
    qt: &QueryTokens,
    scope_depth: usize,
    source: HitSource,
    kind: &str,
    trust_tier: TrustTier,
) -> ScoreBreakdown {
    let bm25_mag = (-raw_bm25).max(0.0);
    let bm25_norm = bm25_mag / (bm25_mag + 4.0);

    let has_code_hit = qt
        .code_tokens
        .iter()
        .any(|ct| ct.chars().count() >= 4 && haystack.contains(ct));

    let (entity_boost, has_exact_entity_hit) = if has_code_hit {
        (0.35, true)
    } else if !qt.raw_terms.is_empty() {
        let hits = qt
            .raw_terms
            .iter()
            .filter(|t| haystack.contains(*t))
            .count();
        if hits > 0 {
            (
                0.20 * (hits as f64 / qt.raw_terms.len() as f64),
                hits == qt.raw_terms.len(),
            )
        } else {
            (0.0, false)
        }
    } else {
        (0.0, false)
    };

    let scope_bonus = 0.15 / (1.0 + scope_depth as f64);

    let kind_bonus = match source {
        HitSource::Item => {
            0.10 + if matches!(kind, "anti_pattern" | "warning" | "rule") {
                0.08
            } else {
                0.0
            }
        }
        HitSource::Event => {
            if matches!(kind, "file_change" | "contract" | "outcome") {
                0.04
            } else {
                0.0
            }
        }
    };

    let trust_mult = match trust_tier {
        TrustTier::Trusted => 1.00,
        TrustTier::Provisional => 0.85,
        TrustTier::Tainted => 0.0,
    };

    let anchor_mult = 1.00;
    let score =
        (0.60 * bm25_norm + entity_boost + scope_bonus + kind_bonus) * trust_mult * anchor_mult;

    ScoreBreakdown {
        bm25_norm,
        entity_boost,
        has_exact_entity_hit,
        scope_bonus,
        kind_bonus,
        trust_mult,
        anchor_mult,
        score,
    }
}

fn cmp_root_dedup(a: &ScoredCandidate, b: &ScoredCandidate) -> Ordering {
    b.hit
        .score
        .total_cmp(&a.hit.score)
        .then_with(|| {
            let a_item = matches!(a.hit.source, HitSource::Item);
            let b_item = matches!(b.hit.source, HitSource::Item);
            b_item.cmp(&a_item)
        })
        .then_with(|| a.hit.scope_depth.cmp(&b.hit.scope_depth))
        .then_with(|| b.hit.timestamp_ms.cmp(&a.hit.timestamp_ms))
        .then_with(|| a.hit.id.cmp(&b.hit.id))
}

fn cmp_score_desc(a: &ScoredCandidate, b: &ScoredCandidate) -> Ordering {
    let key_a = MmrKey {
        score: a.hit.score,
        scope_depth: a.hit.scope_depth,
        id: &a.hit.id,
    };
    let key_b = MmrKey {
        score: b.hit.score,
        scope_depth: b.hit.scope_depth,
        id: &b.hit.id,
    };
    key_a.cmp_rank(&key_b)
}

pub(crate) fn compact_snippet(text: &str, max_bytes: usize) -> String {
    let single_line = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if single_line.len() <= max_bytes {
        return single_line;
    }
    let mut end = max_bytes.saturating_sub(3).min(single_line.len());
    while end > 0 && !single_line.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &single_line[..end])
}

/// Filter an Item's stored `source_ids` through the current `SandboxedReadHandle`'s scoped views
/// so tombstoned, tainted, out-of-scope, or (in Gate) same-session Event pointers are never leaked (`STO-09`).
fn filter_visible_source_ids(
    handle: &SandboxedReadHandle,
    source_ids_raw: &str,
    exclude_session_id: Option<&SessionId>,
) -> Result<Vec<String>, KernelError> {
    let parsed: Vec<String> = serde_json::from_str(source_ids_raw).unwrap_or_default();
    if parsed.is_empty() {
        return Ok(Vec::new());
    }
    let excl_sid = exclude_session_id.map(SessionId::as_str);
    let mut ev_stmt = handle.prepare_trusted(TrustedSql(
        "SELECT 1 FROM scoped_events
         WHERE id = ?1
           AND (?2 IS NULL OR session_id IS NULL OR session_id != ?2)",
    ))?;
    let mut it_stmt =
        handle.prepare_trusted(TrustedSql("SELECT 1 FROM scoped_items WHERE id = ?1"))?;

    let mut visible = Vec::with_capacity(parsed.len());
    for src in parsed {
        if src.starts_with("ev_") {
            if ev_stmt
                .query_row(params![&src, excl_sid], |_| Ok(true))
                .optional()?
                .unwrap_or(false)
            {
                visible.push(src);
            }
        } else if src.starts_with("it_")
            && it_stmt
                .query_row(params![&src], |_| Ok(true))
                .optional()?
                .unwrap_or(false)
        {
            visible.push(src);
        }
    }
    Ok(visible)
}

/// Normalize a term/compound into its canonical FTS5 alphanumeric token sequence to prevent duplicate MATCH clauses.
fn canonical_fts_meaning(tok: &str) -> String {
    tok.split(|c: char| !c.is_alphanumeric())
        .filter(|p| !p.is_empty())
        .map(str::to_lowercase)
        .collect::<Vec<_>>()
        .join(" ")
}

/// Check whether `term` (or its FTS5 porter stem) appears in >50% of table rows (`SRC-01`).
fn is_high_df_term(
    handle: &SandboxedReadHandle,
    term: &str,
    total_rows: i64,
    is_items: bool,
) -> Result<bool, KernelError> {
    let mut stmt = handle.prepare_trusted(TrustedSql(if is_items {
        "SELECT doc FROM temp.it_vocab WHERE term = ?1"
    } else {
        "SELECT doc FROM temp.ev_vocab WHERE term = ?1"
    }))?;
    let mut check_exact = |candidate: &str| -> Result<bool, KernelError> {
        let doc_freq: Option<i64> = stmt
            .query_row(params![candidate], |r| r.get(0))
            .optional()?;
        Ok(doc_freq.is_some_and(|df| df.saturating_mul(2) > total_rows))
    };

    if check_exact(term)? {
        return Ok(true);
    }

    // Check common English Porter-stem prefixes (e.g. running -> run, sessions -> session)
    // against fts5vocab without mutating the read-only DB.
    for suffix in ["ing", "ed", "es", "s", "ly"] {
        if let Some(stem) = term.strip_suffix(suffix)
            && stem.len() >= 3
        {
            if check_exact(stem)? {
                return Ok(true);
            }
            // Doubled consonant stem (e.g. running -> runn -> run).
            let bytes = stem.as_bytes();
            if bytes.len() >= 4 && bytes[bytes.len() - 1] == bytes[bytes.len() - 2] {
                let single = &stem[..stem.len() - 1];
                if check_exact(single)? {
                    return Ok(true);
                }
            }
        }
    }

    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn select_mmr_indices_handles_empty_zero_limit_and_oversized_limit() {
        let keys = [MmrKey {
            score: 0.9,
            scope_depth: 0,
            id: "a",
        }];
        assert!(select_mmr_indices(0, 5, 0.7, |i| keys[i], |_, _| 0.0).is_empty());
        assert!(select_mmr_indices(1, 0, 0.7, |i| keys[i], |_, _| 0.0).is_empty());
        assert_eq!(
            select_mmr_indices(1, 5, 0.7, |i| keys[i], |_, _| 0.0),
            vec![0]
        );
    }

    #[test]
    fn select_mmr_indices_diversifies_and_tiebreaks_within_1e_12() {
        // Candidate 0 is top pick (score 0.9).
        // Candidates 1 and 2 have identical MMR within 1e-12:
        // lambda = 0.5:
        //   cand 1: score = 0.8, sim(1,0) = 0.2 -> mmr = 0.4 - 0.1 = 0.3
        //   cand 2: score = 0.7, sim(2,0) = 0.1 - 1e-13 -> mmr = 0.35 - 0.05 + 5e-14 = 0.3 + 5e-14
        // Difference is 5e-14 <= 1e-12 -> tie-break by MmrKey::cmp_rank (higher score wins: cand 1 > cand 2).
        let keys = [
            MmrKey {
                score: 0.9,
                scope_depth: 0,
                id: "c0",
            },
            MmrKey {
                score: 0.8,
                scope_depth: 1,
                id: "c1",
            },
            MmrKey {
                score: 0.7,
                scope_depth: 0,
                id: "c2",
            },
        ];
        let picked = select_mmr_indices(
            keys.len(),
            3,
            0.5,
            |i| keys[i],
            |i, j| match (i.min(j), i.max(j)) {
                (0, 1) => 0.2,
                (0, 2) => 0.1 - 1e-13,
                _ => 0.0,
            },
        );
        assert_eq!(picked, vec![0, 1, 2]);

        // When MMR difference exceeds 1e-12 (e.g., 1e-9), strictly higher MMR wins over higher raw score.
        let picked_outside_tol = select_mmr_indices(
            keys.len(),
            3,
            0.5,
            |i| keys[i],
            |i, j| match (i.min(j), i.max(j)) {
                (0, 1) => 0.2,
                (0, 2) => 0.1 - 1e-8,
                _ => 0.0,
            },
        );
        assert_eq!(picked_outside_tol, vec![0, 2, 1]);

        // Exact MMR + score tie: scope_depth ASC wins, then id ASC wins.
        let tie_keys = [
            MmrKey {
                score: 0.95,
                scope_depth: 0,
                id: "top",
            },
            MmrKey {
                score: 0.70,
                scope_depth: 2,
                id: "a_deep",
            },
            MmrKey {
                score: 0.70,
                scope_depth: 1,
                id: "z_shallow",
            },
            MmrKey {
                score: 0.70,
                scope_depth: 1,
                id: "b_shallow",
            },
        ];
        let tie_picked = select_mmr_indices(
            tie_keys.len(),
            4,
            0.7,
            |i| tie_keys[i],
            |i, j| if i == j { 1.0 } else { 0.0 },
        );
        // top (0), then shallow+b (3), then shallow+z (2), then deep+a (1).
        assert_eq!(tie_picked, vec![0, 3, 2, 1]);
    }
}
