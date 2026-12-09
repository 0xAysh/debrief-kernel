//! `mem` CLI subcommand implementations (`CON-11`, `CLI-01`..`CLI-05`).

use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use dk_core::{
    ChannelName, Clock, Entropy, EpochMs, EventId, ForgetMode, GatePolicy, GateRequest,
    IngestEnvelopeDefaults, ItemId, Kernel, KernelError, ReplayRequest, SaveItemRequest,
    ScopeChainRequest, ScopeId, SearchRequest, SliceRequest, TombstoneTarget, TraceFeedback,
    TraceId, TraceOpKind, TraceRecord, TraceStats, TrustTier, WorkspaceFs,
    parse_ingest_envelope_json,
};

use crate::config::LaunchConfig;
use crate::io::{CliIo, TtyApproval};

const INGEST_BATCH_SIZE: usize = 64;

#[allow(clippy::disallowed_methods)]
fn open_ingest_file(path: &Path) -> Result<File, KernelError> {
    File::open(path)
        .map_err(|e| KernelError::InvalidInput(format!("cannot open {}: {e}", path.display())))
}

fn write_line(out: &mut dyn Write, line: &str) -> Result<(), KernelError> {
    writeln!(out, "{line}").map_err(|e| KernelError::Storage(format!("stdout write error: {e}")))
}

/// Run `mem ingest` streaming JSONL in batches of 64 (`CLI-04`, `ADR-0008`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn cmd_ingest<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    launch: &LaunchConfig,
    scope: ScopeId,
    channel_opt: Option<String>,
    parent: Option<ScopeId>,
    file_path: Option<PathBuf>,
    strict: bool,
    as_json: bool,
    io: &mut CliIo<'_>,
    tty: &mut dyn TtyApproval,
) -> Result<i32, KernelError> {
    let author = launch.author_or_default()?;
    // ADR-0008: Without a controlling TTY, downgrade ANY trusted channel to `cli-unattended`.
    let has_tty = tty.has_controlling_tty();
    let raw_channel = channel_opt.unwrap_or_else(|| "cli".to_owned());
    let parsed_default_channel = ChannelName::parse(raw_channel)?;
    let effective_channel = if !has_tty
        && kernel
            .config()
            .channel_trust
            .classify(&parsed_default_channel, &author)
            == TrustTier::Trusted
    {
        ChannelName::parse("cli-unattended")?
    } else {
        parsed_default_channel
    };

    let defaults = IngestEnvelopeDefaults {
        scope: Some(scope),
        parent_scope: parent,
        channel: Some(effective_channel),
        author: Some(author),
        event_time: Some(kernel.clock().now_ms()),
        bound_session_id: launch.session_id.clone(),
        auto_create_scope: true,
    };

    let stats = match file_path {
        Some(ref path) => {
            let mut reader = BufReader::new(open_ingest_file(path)?);
            ingest_stream(kernel, &mut reader, &defaults, has_tty, strict)?
        }
        None => ingest_stream(kernel, &mut io.stdin, &defaults, has_tty, strict)?,
    };

    let summary = json!({
        "ingested": stats.ingested,
        "deduplicated": stats.deduplicated,
        "content_mismatch": stats.content_mismatch,
        "skipped_echo_only": stats.skipped_echo_only,
        "redactions": stats.redactions,
        "errors": stats.errors,
    });
    if as_json {
        write_line(io.stdout, &serde_json::to_string(&summary)?)?;
    } else {
        write_line(
            io.stdout,
            &format!(
                "ingested={} deduplicated={} content_mismatch={} skipped_echo_only={} redactions={} errors={}",
                stats.ingested,
                stats.deduplicated,
                stats.content_mismatch,
                stats.skipped_echo_only,
                stats.redactions,
                stats.errors.len()
            ),
        )?;
    }
    Ok(0)
}

struct IngestStats {
    ingested: usize,
    deduplicated: usize,
    content_mismatch: usize,
    skipped_echo_only: usize,
    redactions: usize,
    errors: Vec<Value>,
}

fn ingest_stream<C: Clock, F: WorkspaceFs, E: Entropy, R: BufRead>(
    kernel: &Kernel<C, F, E>,
    reader: &mut R,
    defaults: &IngestEnvelopeDefaults,
    has_tty: bool,
    strict: bool,
) -> Result<IngestStats, KernelError> {
    let mut batch: Vec<(usize, dk_core::IngestRequest)> = Vec::with_capacity(INGEST_BATCH_SIZE);
    let mut stats = IngestStats {
        ingested: 0,
        deduplicated: 0,
        content_mismatch: 0,
        skipped_echo_only: 0,
        redactions: 0,
        errors: Vec::new(),
    };

    let flush_batch = |batch: &mut Vec<(usize, dk_core::IngestRequest)>,
                       stats: &mut IngestStats|
     -> Result<(), KernelError> {
        if batch.is_empty() {
            return Ok(());
        }
        let items = std::mem::take(batch);
        let reqs: Vec<dk_core::IngestRequest> = items.iter().map(|(_, r)| r.clone()).collect();
        match kernel.ingest(reqs) {
            Ok(receipts) => {
                for r in receipts {
                    stats.redactions += r.redaction_count;
                    if r.skipped_echo_only {
                        stats.skipped_echo_only += 1;
                    } else if r.deduplicated {
                        stats.deduplicated += 1;
                        if r.content_mismatch {
                            stats.content_mismatch += 1;
                        }
                    } else {
                        stats.ingested += 1;
                    }
                }
                Ok(())
            }
            Err(batch_err) => {
                if strict {
                    return Err(batch_err);
                }
                // CLI-04: fall back to per-line ingest so 1 bad line never drops 63 valid lines.
                for (line_no, req) in items {
                    match kernel.ingest(vec![req]) {
                        Ok(receipts) => {
                            for r in receipts {
                                stats.redactions += r.redaction_count;
                                if r.skipped_echo_only {
                                    stats.skipped_echo_only += 1;
                                } else if r.deduplicated {
                                    stats.deduplicated += 1;
                                    if r.content_mismatch {
                                        stats.content_mismatch += 1;
                                    }
                                } else {
                                    stats.ingested += 1;
                                }
                            }
                        }
                        Err(err) => {
                            stats.errors.push(json!({
                                "line": line_no,
                                "code": err.wire_code(),
                                "message": err.to_string()
                            }));
                        }
                    }
                }
                Ok(())
            }
        }
    };

    let mut line = String::new();
    let mut line_no = 0usize;
    loop {
        line.clear();
        let bytes = reader.read_line(&mut line).map_err(|e| {
            KernelError::Storage(format!("read error on line {}: {e}", line_no + 1))
        })?;
        if bytes == 0 {
            break;
        }
        line_no += 1;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match parse_ingest_envelope_json(trimmed, defaults) {
            Ok(mut req) => {
                // Enforce TTY-gated trusted channels even if JSONL line explicitly wrote a trusted channel (ADR-0008).
                if !has_tty
                    && kernel
                        .config()
                        .channel_trust
                        .classify(&req.channel, &req.author)
                        == TrustTier::Trusted
                {
                    req.channel = ChannelName::parse("cli-unattended")?;
                }
                batch.push((line_no, req));
                if batch.len() >= INGEST_BATCH_SIZE {
                    flush_batch(&mut batch, &mut stats)?;
                }
            }
            Err(err) => {
                if strict {
                    return Err(err);
                }
                stats.errors.push(json!({
                    "line": line_no,
                    "code": err.wire_code(),
                    "message": err.to_string()
                }));
            }
        }
    }

    flush_batch(&mut batch, &mut stats)?;
    Ok(stats)
}

/// Run `mem gate` reading prompt strictly from stdin (`CON-11`, `CLI-05`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn cmd_gate<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    launch: &LaunchConfig,
    scope: ScopeId,
    extra_roots: Vec<ScopeId>,
    files_csv: Option<String>,
    force_cold: bool,
    as_json: bool,
    io: &mut CliIo<'_>,
) -> Result<i32, KernelError> {
    let mut prompt = String::new();
    io.stdin
        .read_to_string(&mut prompt)
        .map_err(|e| KernelError::Storage(format!("failed reading prompt from stdin: {e}")))?;

    let open_files: Vec<String> = files_csv
        .map(|csv| {
            csv.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();

    let scope_chain = ScopeChainRequest {
        primary: scope,
        extra_roots,
    };
    let ctx = launch.build_request_context(
        scope_chain.clone(),
        ChannelName::parse("cli")?,
        None,
        None,
    )?;
    let resp = kernel.run_gate(GateRequest {
        ctx,
        scope_chain,
        prompt,
        open_files,
        active_resources: Vec::new(),
        force_cold_refresh: force_cold,
    })?;

    if as_json {
        write_line(io.stdout, &serde_json::to_string(&resp)?)?;
    } else {
        if let Some(ref z1) = resp.zone1 {
            write_line(io.stdout, &z1.toc_markdown)?;
        }
        if let Some(ref z2) = resp.zone2_xml {
            write_line(io.stdout, z2)?;
        }
    }
    Ok(0)
}

/// Run `mem search` (`CON-11`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn cmd_search<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    launch: &LaunchConfig,
    query: String,
    scope: ScopeId,
    extra_roots: Vec<ScopeId>,
    kind: Option<String>,
    limit: usize,
    include_events: bool,
    include_items: bool,
    compact: bool,
    as_json: bool,
    io: &mut CliIo<'_>,
) -> Result<i32, KernelError> {
    let scope_chain = ScopeChainRequest {
        primary: scope,
        extra_roots,
    };
    let ctx = launch.build_request_context(
        scope_chain.clone(),
        ChannelName::parse("cli")?,
        None,
        None,
    )?;
    let resp = kernel.search(SearchRequest {
        ctx,
        scope_chain,
        query,
        kind,
        limit,
        include_events,
        include_items,
        verify_anchors: false,
        compact,
    })?;

    if as_json {
        write_line(io.stdout, &serde_json::to_string(&resp)?)?;
    } else if resp.hits.is_empty() {
        write_line(io.stdout, "(no hits)")?;
    } else {
        for h in &resp.hits {
            write_line(
                io.stdout,
                &format!(
                    "[{:.3}] {} ({:?} · {} · {}) {}",
                    h.score, h.id, h.source, h.kind, h.scope_id, h.title
                ),
            )?;
            if !h.body.is_empty() {
                write_line(io.stdout, &format!("  {}", h.body))?;
            }
        }
    }
    Ok(0)
}

/// Run `mem slice` (`CON-11`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn cmd_slice<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    launch: &LaunchConfig,
    event_id: EventId,
    scope: ScopeId,
    extra_roots: Vec<ScopeId>,
    window: usize,
    as_json: bool,
    io: &mut CliIo<'_>,
) -> Result<i32, KernelError> {
    let scope_chain = ScopeChainRequest {
        primary: scope,
        extra_roots,
    };
    let ctx = launch.build_request_context(
        scope_chain.clone(),
        ChannelName::parse("cli")?,
        None,
        None,
    )?;
    let resp = kernel.slice_events(SliceRequest {
        ctx,
        scope_chain,
        event_id,
        window,
    })?;

    if as_json {
        write_line(io.stdout, &serde_json::to_string(&resp)?)?;
    } else {
        for ev in &resp.events {
            let marker = if ev.id == resp.center_event_id {
                "*"
            } else {
                " "
            };
            write_line(
                io.stdout,
                &format!(
                    "{marker} [ts={}] {} ({} · {}) {}",
                    ev.lamport_ts.0, ev.id, ev.kind, ev.author_id, ev.title
                ),
            )?;
            if !ev.body.is_empty() {
                write_line(io.stdout, &format!("    {}", ev.body))?;
            }
        }
    }
    Ok(0)
}

/// Run `mem save` (`CON-11`, `CLI-02`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn cmd_save<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    launch: &LaunchConfig,
    scope: ScopeId,
    kind: String,
    title: String,
    body: String,
    tags: String,
    pinned: bool,
    supersedes: Option<ItemId>,
    corrects: Option<ItemId>,
    source_ids: Vec<String>,
    approve: bool,
    reason: Option<String>,
    as_json: bool,
    io: &mut CliIo<'_>,
    tty: &mut dyn TtyApproval,
) -> Result<i32, KernelError> {
    let author = launch.author_or_default()?;
    let approval = if pinned || approve {
        let approval_reason = reason.as_deref().unwrap_or("explicit CLI save approval");
        let summary = format!(
            "Approve save_item: scope={scope}, kind={kind}, pinned={pinned}, title=\"{title}\""
        );
        Some(tty.require_human_approval(kernel.entropy(), author, approval_reason, &summary)?)
    } else {
        None
    };

    let scope_chain = ScopeChainRequest::single(scope.clone());
    launch.ensure_launch_scopes(kernel, &scope_chain)?;

    let channel = if tty.has_controlling_tty() {
        ChannelName::parse("cli")?
    } else {
        ChannelName::parse("cli-unattended")?
    };

    // Resolve session_id from CLI flag / MEM_SESSION_ID / OPEN-06 PID-map fallback; NEVER invent a shared `cli_local`.
    let resolved_session = launch.resolve_session_with_pid_fallback();
    let ctx = launch.build_request_context(scope_chain, channel, resolved_session, None)?;

    let receipt = kernel.save_item(SaveItemRequest {
        ctx,
        scope,
        kind,
        title,
        body,
        tags,
        pinned,
        supersedes_id: supersedes,
        corrects_id: corrects,
        source_ids,
        relies_on: Vec::new(),
        root_id: None,
        anchors: Vec::new(),
        meta: json!({}),
        approval,
    })?;

    if as_json {
        write_line(io.stdout, &serde_json::to_string(&receipt)?)?;
    } else {
        write_line(
            io.stdout,
            &format!(
                "saved {} (status={:?}, trust={:?}, pinned={}, requires_approval={})",
                receipt.item.id,
                receipt.item.status,
                receipt.item.trust_tier,
                receipt.item.pinned,
                receipt.requires_human_approval
            ),
        )?;
    }
    Ok(0)
}

/// Run `mem forget` (`CON-11`, `CLI-02`, `ADR-0007`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn cmd_forget<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    launch: &LaunchConfig,
    target: TombstoneTarget,
    reason: String,
    yes: bool,
    purge: bool,
    as_json: bool,
    io: &mut CliIo<'_>,
    tty: &mut dyn TtyApproval,
) -> Result<i32, KernelError> {
    let mode = if purge {
        ForgetMode::Purge
    } else {
        ForgetMode::Hide
    };

    if !yes {
        let preview = json!({
            "dry_run": true,
            "target_id": target.as_str(),
            "mode": mode,
            "reason": reason,
            "message": "Pass --yes to execute forget (requires interactive /dev/tty confirmation)."
        });
        if as_json {
            write_line(io.stdout, &serde_json::to_string(&preview)?)?;
        } else {
            write_line(
                io.stdout,
                &format!(
                    "DRY RUN: would forget {} (mode={:?}, reason=\"{}\"). Re-run with --yes to confirm.",
                    target.as_str(),
                    mode,
                    reason
                ),
            )?;
        }
        return Ok(2);
    }

    let author = launch.author_or_default()?;
    let summary = format!(
        "Forget {} (mode={:?}, reason=\"{}\")",
        target.as_str(),
        mode,
        reason
    );
    let approval = tty.require_human_approval(kernel.entropy(), author, &reason, &summary)?;
    let rec = kernel.forget(target, mode, &reason, approval)?;

    if as_json {
        write_line(io.stdout, &serde_json::to_string(&rec)?)?;
    } else {
        write_line(
            io.stdout,
            &format!(
                "forgotten {} (mode={:?}, deleted_at={})",
                rec.target_id, rec.mode, rec.deleted_at.0
            ),
        )?;
    }
    Ok(0)
}

/// Run `mem trace` (`CON-11`, `US-24`): list traces, `--explain <trace_id>`, or `--stats` summary.
#[allow(clippy::too_many_arguments)]
pub(crate) fn cmd_trace<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    last: Option<usize>,
    scope: Option<ScopeId>,
    op_kind: Option<TraceOpKind>,
    explain: Option<TraceId>,
    stats: bool,
    as_json: bool,
    io: &mut CliIo<'_>,
) -> Result<i32, KernelError> {
    if let Some(tid) = explain {
        if stats || op_kind.is_some() || scope.is_some() || last.is_some() {
            return Err(KernelError::InvalidInput(
                "--explain cannot be combined with --stats, --op, --scope, or --last".to_owned(),
            ));
        }
        let trace = kernel.get_trace(&tid)?;
        if as_json {
            write_line(io.stdout, &serde_json::to_string(&trace)?)?;
        } else {
            write_trace_explanation(io.stdout, &trace)?;
        }
        return Ok(0);
    }

    if stats {
        let effective_last = last.unwrap_or(200);
        let summary = kernel.trace_stats(effective_last, scope.as_ref(), op_kind)?;
        if as_json {
            write_line(io.stdout, &serde_json::to_string(&summary)?)?;
        } else {
            write_trace_stats(io.stdout, &summary)?;
        }
        return Ok(0);
    }

    let effective_last = last.unwrap_or(20);
    let traces = kernel.list_traces_filtered(effective_last, scope.as_ref(), op_kind)?;
    if as_json {
        write_line(io.stdout, &serde_json::to_string(&traces)?)?;
    } else if traces.is_empty() {
        write_line(io.stdout, "(no traces)")?;
    } else {
        for t in &traces {
            let reason_tag = t
                .gate_payload()
                .and_then(|p| p.decision_reason)
                .map(|r| format!(" reason={}", r.short_summary()))
                .unwrap_or_default();
            write_line(
                io.stdout,
                &format!(
                    "{} [{}] scope={} ch={} model={} fired={} tok={} cited={:?} fb={:?}{} ({:.2}ms)",
                    t.trace_id,
                    t.op_kind,
                    t.scope_id,
                    t.channel,
                    t.model_id,
                    t.gate_fired,
                    t.injected_tokens,
                    t.cited,
                    t.feedback,
                    reason_tag,
                    t.latency_ms
                ),
            )?;
        }
    }
    Ok(0)
}

/// Run `mem feedback <trace_id> <helped|hurt>` (`TRC-03`, `US-23`).
pub(crate) fn cmd_feedback<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    trace_id: TraceId,
    feedback: TraceFeedback,
    as_json: bool,
    io: &mut CliIo<'_>,
) -> Result<i32, KernelError> {
    let receipt = kernel.record_feedback(&trace_id, feedback)?;
    if as_json {
        write_line(io.stdout, &serde_json::to_string(&receipt)?)?;
    } else {
        write_line(
            io.stdout,
            &format!(
                "recorded feedback={} for {} (op={})",
                receipt.feedback.as_str(),
                receipt.trace_id,
                receipt.op_kind
            ),
        )?;
        if !receipt.affects_replay {
            write_line(
                io.stdout,
                &format!(
                    "note: feedback on '{}' traces is stored for stats, while `mem replay` evaluates 'gate' traces only",
                    receipt.op_kind
                ),
            )?;
        }
    }
    Ok(0)
}

fn write_trace_explanation(out: &mut dyn Write, t: &TraceRecord) -> Result<(), KernelError> {
    write_line(out, &format!("Trace:    {}", t.trace_id))?;
    write_line(
        out,
        &format!(
            "Op:       {}  |  Scope: {}  |  Channel: {}  |  Model: {}",
            t.op_kind, t.scope_id, t.channel, t.model_id
        ),
    )?;
    write_line(
        out,
        &format!(
            "Latency:  {:.2} ms (kernel pre-commit)  |  Gate fired: {}  |  Injected tokens: {}",
            t.latency_ms, t.gate_fired, t.injected_tokens
        ),
    )?;
    write_line(
        out,
        &format!(
            "Outcome:  cited={:?}  cited_ids={:?}  feedback={:?}",
            t.cited, t.cited_ids, t.feedback
        ),
    )?;
    if !t.emitted_ids.is_empty() {
        write_line(out, &format!("Emitted:  {:?}", t.emitted_ids))?;
    }

    if let Some(payload) = t.gate_payload() {
        if let Some(ref reason) = payload.decision_reason {
            write_line(out, &format!("Decision: {}", reason.short_summary()))?;
        }
        if let Some(ref trig) = payload.trigger_candidate_id {
            let emitted_note = if t.emitted_ids.contains(trig) {
                ""
            } else {
                " (omitted by card budget)"
            };
            write_line(out, &format!("Trigger:  {trig}{emitted_note}"))?;
        }
        if payload.erasure_affected {
            write_line(
                out,
                "Erasure:  affected by ForgetMode::Purge (excluded from mem replay)",
            )?;
        }
        if let Some(recompiled) = payload.zone1_recompiled {
            write_line(
                out,
                &format!(
                    "Zone 1:   {} (kernel reuse={}; critical_invalidation={:?}, hash={:?})",
                    if recompiled { "RECOMPILED" } else { "WARM" },
                    !recompiled,
                    payload.zone1_critical_invalidation,
                    t.zone1_hash.as_deref().map(|h| &h[..h.len().min(12)])
                ),
            )?;
        }
        write_line(
            out,
            &format!("Top candidates ({}):", payload.candidates.len()),
        )?;
        for (idx, c) in payload.candidates.iter().enumerate() {
            let emitted_mark = if t.emitted_ids.contains(&c.id) {
                "*"
            } else {
                " "
            };
            write_line(
                out,
                &format!(
                    " {emitted_mark} #{:<2} {} ({:?} d={}) score={:.3} [bm25={:.3} ent={:.3} scope={:.3} kind={:.3} trust={:.2} exact={}] tok={}",
                    idx + 1,
                    c.id,
                    c.source,
                    c.scope_depth,
                    c.score,
                    c.bm25_norm,
                    c.entity_boost,
                    c.scope_bonus,
                    c.kind_bonus,
                    c.trust_mult,
                    c.has_exact_entity_hit,
                    c.token_cost
                ),
            )?;
        }
    } else if let Some(ref val) = t.candidates_json {
        write_line(out, &format!("Details:  {val}"))?;
    }
    Ok(())
}

fn write_trace_stats(out: &mut dyn Write, s: &TraceStats) -> Result<(), KernelError> {
    write_line(
        out,
        &format!(
            "=== Debrief Kernel Observability Stats (last {} traces) ===",
            s.total_traces
        ),
    )?;
    write_line(out, &format!("Ops:          {:?}", s.counts_by_op))?;
    write_line(out, &format!("Models:       {:?}", s.counts_by_model))?;
    write_line(out, &format!("Channels:     {:?}", s.counts_by_channel))?;
    let silence_str = match s.gate_silence_rate {
        Some(r) => format!("{:.1}% silent", r * 100.0),
        None => "n/a (0 gate samples)".to_owned(),
    };
    let avg_tok_str = match s.avg_injected_tokens_when_fired {
        Some(v) => format!("{v:.1}"),
        None => "n/a".to_owned(),
    };
    write_line(
        out,
        &format!(
            "Gate:         {}/{} fired ({}) | avg_tokens_when_fired={} | total_tokens={}",
            s.gate_fired, s.gate_total, silence_str, avg_tok_str, s.total_injected_tokens
        ),
    )?;
    if !s.gate_decision_counts.is_empty() {
        write_line(out, &format!("Decisions:    {:?}", s.gate_decision_counts))?;
    }
    if let Some(rate) = s.gate_citation_rate {
        write_line(
            out,
            &format!(
                "Citations:    {:.1}% of fired turns with outcome ({}/{} fired outcomes; {} total gate outcomes)",
                rate * 100.0,
                s.gate_fired_cited,
                s.gate_fired_with_outcome,
                s.gate_turns_with_outcome
            ),
        )?;
    } else {
        write_line(
            out,
            &format!(
                "Citations:    n/a (0 fired outcomes; {} total gate outcomes)",
                s.gate_turns_with_outcome
            ),
        )?;
    }
    write_line(
        out,
        &format!(
            "Feedback:     helped={}  hurt={}",
            s.feedback_helped, s.feedback_hurt
        ),
    )?;
    if let Some(warm_rate) = s.zone1_warm_rate {
        write_line(
            out,
            &format!(
                "Zone 1 reuse: {:.1}% kernel warm ({} warm, {} recompiled, {} critical invalidations)",
                warm_rate * 100.0,
                s.zone1_warm_turns,
                s.zone1_recompiled_turns,
                s.zone1_critical_invalidations
            ),
        )?;
    }
    if s.gate_latency.count > 0 {
        write_line(
            out,
            &format!(
                "Gate Latency (kernel pre-commit): p50={:.2}ms  p95={:.2}ms  p99={:.2}ms  max={:.2}ms  (n={})",
                s.gate_latency.p50_ms,
                s.gate_latency.p95_ms,
                s.gate_latency.p99_ms,
                s.gate_latency.max_ms,
                s.gate_latency.count
            ),
        )?;
    }
    Ok(())
}

/// Run `mem diff` (`CON-11`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn cmd_diff<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    launch: &LaunchConfig,
    scope: ScopeId,
    extra_roots: Vec<ScopeId>,
    since_raw: String,
    as_json: bool,
    io: &mut CliIo<'_>,
) -> Result<i32, KernelError> {
    let since_ms = parse_since_arg(&since_raw, kernel.clock().now_ms())?;
    let scope_chain = ScopeChainRequest {
        primary: scope,
        extra_roots,
    };
    let ctx = launch.build_request_context(
        scope_chain.clone(),
        ChannelName::parse("cli")?,
        None,
        None,
    )?;
    let report = kernel.diff(&ctx, &scope_chain, since_ms)?;
    if as_json {
        write_line(io.stdout, &serde_json::to_string(&report)?)?;
    } else {
        write_line(
            io.stdout,
            &format!(
                "diff since {}: {} items, {} events, {} tombstones",
                report.since_ms.0,
                report.items.len(),
                report.events.len(),
                report.tombstones.len()
            ),
        )?;
    }
    Ok(0)
}

/// Run `mem replay` (`CON-11`, `TRC-03`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn cmd_replay<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    last: usize,
    threshold: Option<f64>,
    margin: Option<f64>,
    mmr_lambda: Option<f64>,
    max_card_tokens: Option<u32>,
    as_json: bool,
    io: &mut CliIo<'_>,
) -> Result<i32, KernelError> {
    let mut policy = GatePolicy::default();
    if let Some(v) = threshold {
        policy.score_threshold = v;
    }
    if let Some(v) = margin {
        policy.margin_threshold = v;
    }
    if let Some(v) = mmr_lambda {
        policy.mmr_lambda = v;
    }
    if let Some(v) = max_card_tokens {
        policy.max_card_tokens = v;
    }

    let report = kernel.replay_traces(ReplayRequest::new(last, policy))?;
    if as_json {
        write_line(io.stdout, &serde_json::to_string(&report)?)?;
    } else {
        write_line(
            io.stdout,
            &format!(
                "replay total={} erasure_excluded={} unevaluable={} baseline_fired={} candidate_fired={} helped_retained={} helped_lost={} hurt_eliminated={} token_delta={} passed={}",
                report.total_traces,
                report.erasure_excluded_traces,
                report.unevaluable_traces,
                report.baseline_fired,
                report.candidate_fired,
                report.helped_retained,
                report.helped_lost,
                report.hurt_eliminated,
                report.token_delta_total,
                report.passed_non_regression
            ),
        )?;
    }
    if report.passed_non_regression {
        Ok(0)
    } else {
        Ok(6)
    }
}

/// Run `mem doctor` (`CON-11`, `STO-04`).
pub(crate) fn cmd_doctor<C: Clock, F: WorkspaceFs, E: Entropy>(
    kernel: &Kernel<C, F, E>,
    as_json: bool,
    io: &mut CliIo<'_>,
) -> Result<i32, KernelError> {
    let report = kernel.doctor()?;
    if as_json {
        write_line(io.stdout, &serde_json::to_string(&report)?)?;
    } else if report.ok {
        write_line(
            io.stdout,
            &format!(
                "doctor OK (journal_mode={}, user_version={}, quick_check={}, fts=ok, views=ok)",
                report.journal_mode, report.user_version, report.quick_check
            ),
        )?;
    } else {
        write_line(io.stdout, &format!("doctor FAILED: {:?}", report.errors))?;
    }
    if report.ok { Ok(0) } else { Ok(10) }
}

fn parse_since_arg(raw: &str, now_ms: EpochMs) -> Result<EpochMs, KernelError> {
    let s = raw.trim();
    if let Ok(ms) = s.parse::<i64>() {
        return EpochMs::parse_non_negative(ms);
    }
    // UTF-8 safe suffix matching (never slices mid-character on multi-byte suffixes like "5µ").
    for (unit, mult) in [
        ('s', 1_000_i64),
        ('m', 60_000_i64),
        ('h', 3_600_000_i64),
        ('d', 86_400_000_i64),
    ] {
        if let Some(num_part) = s.strip_suffix(unit)
            && !num_part.is_empty()
            && let Ok(n) = num_part.parse::<i64>()
            && n >= 0
        {
            return Ok(EpochMs(
                now_ms.0.saturating_sub(n.saturating_mul(mult)).max(0),
            ));
        }
    }
    Err(KernelError::InvalidInput(format!(
        "invalid --since value '{raw}' (expected epoch ms or duration like 10m, 2h, 7d)"
    )))
}
