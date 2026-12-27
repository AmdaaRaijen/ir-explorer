"use client";
import { AGENT_MAX_HANDOFF_CHARS, type AgentRunRecord } from "@ir/shared";
import { useEffect, useMemo, useState } from "react";
import { api } from "../lib/api";
import { Badge, CopyButton } from "./Bits";
import Icon from "./Icon";
import Markdown from "./Markdown";

interface Props {
  incidentId: string;
  run: AgentRunRecord;
  allRuns: AgentRunRecord[];
  keepAgent?: boolean;
  canRegenerate?: boolean;
  onUpdated: (updated: AgentRunRecord) => void;
  onSelectRun?: (runId: string) => void;
}

export default function HandoffBox({ incidentId, run, allRuns, keepAgent, canRegenerate = true, onUpdated, onSelectRun }: Props) {
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState(run.handoff_summary);
  const [busy, setBusy] = useState(false);
  const [regenBusy, setRegenBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    setEditing(false);
    setDraft(run.handoff_summary);
    setErr(null);
  }, [run.id, run.handoff_summary]);

  const byId = useMemo(() => new Map(allRuns.map((r) => [r.id, r])), [allRuns]);

  async function save() {
    if (draft.trim().length > AGENT_MAX_HANDOFF_CHARS) {
      setErr(`Maximum ${AGENT_MAX_HANDOFF_CHARS.toLocaleString()} characters.`);
      return;
    }
    setBusy(true);
    setErr(null);
    const r = await api<AgentRunRecord>(`/api/incidents/${incidentId}/agent/runs/${encodeURIComponent(run.id)}/handoff`, {
      method: "PATCH",
      body: { handoff_summary: draft },
    });
    setBusy(false);
    if (!r.ok) {
      setErr(r.err.error);
      return;
    }
    setEditing(false);
    onUpdated(r.data);
  }

  async function regenerate() {
    setRegenBusy(true);
    setErr(null);
    const r = await api<AgentRunRecord>(`/api/incidents/${incidentId}/agent/runs/${encodeURIComponent(run.id)}/handoff/regenerate`, {
      method: "POST",
      body: {},
    });
    setRegenBusy(false);
    if (!r.ok) {
      setErr(r.err.error);
      return;
    }
    setEditing(false);
    onUpdated(r.data);
  }

  const hasSummary = run.handoff_summary.trim().length > 0;

  return (
    <>
      {run.context_run_ids.length > 0 && (
        <div className="agent-ctx-used no-print">
          <small><Icon name="link" size={12} /> Built on prior findings ({run.context_run_ids.length}):</small>
          {run.context_run_ids.map((cid) => {
            const ref = byId.get(cid);
            if (!ref) {
              return <span key={cid} className="agent-step">deleted run ({cid.slice(0, 8)})</span>;
            }
            return onSelectRun ? (
              <button key={cid} type="button" className="btn sm" onClick={() => onSelectRun(ref.id)} title={`Open ${ref.title}`}>
                <Badge kind="info">{ref.mode}</Badge> {ref.title}
              </button>
            ) : (
              <span key={cid} className="agent-step">[{ref.mode}] {ref.title}</span>
            );
          })}
        </div>
      )}

      <details className="agent-handoff no-print" open={editing || undefined}>
        <summary>
          <span className="row" style={{ gap: 6, display: "inline-flex" }}>
            <span>Agent Handoff Summary</span>
            <small className="mono">
              {hasSummary ? `${run.handoff_summary.length.toLocaleString()} chars` : "not generated yet"}
            </small>
            {run.exhausted && <Badge kind="warn">turn limit reached</Badge>}
          </span>
        </summary>

        <div className="agent-handoff-body">
          <div className="row" style={{ gap: 6, marginBottom: 8 }}>
            <small>Compact structured notes passed to future AI investigations when this report is selected as prior context.</small>
            <span className="spacer" />
            {!editing && (
              <>
                {hasSummary && <CopyButton text={run.handoff_summary} label="copy" />}
                <button type="button" className="btn sm" onClick={() => { setDraft(run.handoff_summary); setEditing(true); setErr(null); }}>
                  Edit
                </button>
                {canRegenerate && (
                  <button type="button" className="btn sm" disabled={regenBusy} onClick={() => void regenerate()} title="Generate a fresh handoff summary with AI">
                    <Icon name="refresh" size={11} />{regenBusy ? "Generating..." : hasSummary ? "Regenerate" : "Generate"}
                  </button>
                )}
              </>
            )}
          </div>

          {err && <div className="err-text" role="alert" style={{ fontSize: 12, marginBottom: 6 }}>{err}</div>}

          {editing ? (
            <div className="agent-handoff-edit">
              <textarea
                className="input agent-ta mono"
                rows={10}
                value={draft}
                maxLength={AGENT_MAX_HANDOFF_CHARS}
                onChange={(e) => setDraft(e.target.value)}
                aria-label="Edit Agent Handoff Summary"
                placeholder="Write concise findings, checked/clean areas, saved searches, and open leads for downstream AI agents..."
              />
              <div className="row" style={{ gap: 6, marginTop: 6 }}>
                <small className={`mono${draft.length > AGENT_MAX_HANDOFF_CHARS * 0.9 ? " warn-text" : ""}`}>
                  {draft.length.toLocaleString()} / {AGENT_MAX_HANDOFF_CHARS.toLocaleString()} chars
                </small>
                <span className="spacer" />
                <button type="button" className="btn sm ghost" disabled={busy} onClick={() => { setEditing(false); setDraft(run.handoff_summary); setErr(null); }}>
                  Cancel
                </button>
                <button type="button" className="btn sm primary" disabled={busy} onClick={() => void save()}>
                  {busy ? "Saving..." : "Save handoff"}
                </button>
              </div>
            </div>
          ) : hasSummary ? (
            <div className="agent-handoff-md">
              <Markdown content={run.handoff_summary} incidentId={incidentId} keepAgent={keepAgent} />
            </div>
          ) : (
            <small>No handoff summary saved for this legacy run yet. Click <strong>Generate</strong> or <strong>Edit</strong> — otherwise selecting it as context will use an excerpt of the report.</small>
          )}
        </div>
      </details>
    </>
  );
}
