"use client";
import type { AgentJobSummary, AgentRunStatus } from "@ir/shared";
import Link from "next/link";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api } from "../lib/api";
import { Badge } from "./Bits";
import Icon from "./Icon";

interface ToastItem {
  job: AgentJobSummary;
}

export default function AgentActivityDock() {
  const [jobs, setJobs] = useState<AgentJobSummary[]>([]);
  const [open, setOpen] = useState(false);
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const [cancellingIds, setCancellingIds] = useState<Set<string>>(new Set());

  const initializedRef = useRef(false);
  const prevStatusRef = useRef<Map<string, AgentRunStatus>>(new Map());
  const seenDoneRef = useRef<Set<string>>(new Set());

  const poll = useCallback(async () => {
    const r = await api<AgentJobSummary[]>("/api/agent/jobs");
    if (!r.ok) return;
    const next = r.data;
    setJobs(next);

    if (!initializedRef.current) {
      initializedRef.current = true;
      const m = new Map<string, AgentRunStatus>();
      for (const j of next) {
        m.set(j.id, j.status);
        if (j.status !== "running") seenDoneRef.current.add(j.id);
      }
      prevStatusRef.current = m;
      return;
    }

    const newlyFinished: AgentJobSummary[] = [];
    const nextMap = new Map<string, AgentRunStatus>();
    for (const j of next) {
      const prev = prevStatusRef.current.get(j.id);
      nextMap.set(j.id, j.status);
      // notify when a running job finishes (or a newly started job finishes between two polls)
      if (j.status !== "running" && (prev === "running" || (prev === undefined && !seenDoneRef.current.has(j.id)))) {
        seenDoneRef.current.add(j.id);
        newlyFinished.push(j);
      }
      if (j.status === "running") {
        // if a previously interrupted/exhausted run is resumed, allow future completion toast again
        seenDoneRef.current.delete(j.id);
      }
    }
    prevStatusRef.current = nextMap;

    if (newlyFinished.length > 0) {
      setToasts((cur) => {
        const filtered = cur.filter((t) => !newlyFinished.some((n) => n.id === t.job.id));
        return [...newlyFinished.map((job) => ({ job })), ...filtered].slice(0, 4);
      });
    }
  }, []);

  const runningJobs = useMemo(() => jobs.filter((j) => j.status === "running"), [jobs]);
  const recentJobs = useMemo(() => jobs.filter((j) => j.status !== "running").slice(0, 6), [jobs]);
  const hasRunning = runningJobs.length > 0;

  useEffect(() => {
    void poll();
    const onKick = () => { void poll(); };
    const onVis = () => { if (!document.hidden) void poll(); };
    window.addEventListener("ir:agent-job-update", onKick);
    document.addEventListener("visibilitychange", onVis);
    return () => {
      window.removeEventListener("ir:agent-job-update", onKick);
      document.removeEventListener("visibilitychange", onVis);
    };
  }, [poll]);

  useEffect(() => {
    const ms = hasRunning ? 2500 : 10_000;
    const id = setInterval(() => {
      if (!document.hidden) void poll();
    }, ms);
    return () => clearInterval(id);
  }, [hasRunning, poll]);

  async function cancelJob(job: AgentJobSummary) {
    setCancellingIds((prev) => new Set(prev).add(job.id));
    await api(`/api/incidents/${encodeURIComponent(job.incident_id)}/agent/runs/${encodeURIComponent(job.id)}/cancel`, {
      method: "POST",
      body: {},
    });
    setCancellingIds((prev) => {
      const next = new Set(prev);
      next.delete(job.id);
      return next;
    });
    void poll();
  }

  function dismissToast(id: string) {
    setToasts((cur) => cur.filter((t) => t.job.id !== id));
  }

  if (jobs.length === 0 && toasts.length === 0) return null;

  const leadRunning = runningJobs[0];

  return (
    <div className="agent-dock no-print" aria-live="polite">
      {toasts.length > 0 && (
        <div className="agent-dock-toasts">
          {toasts.map(({ job }) => {
            const isOk = job.status === "completed";
            const href = isOk
              ? `/incidents/${encodeURIComponent(job.incident_id)}/reports?run=${encodeURIComponent(job.id)}`
              : `/incidents/${encodeURIComponent(job.incident_id)}/discover?agent=1&run=${encodeURIComponent(job.id)}`;
            return (
              <div key={job.id} className={`agent-toast${isOk ? " ok" : " warn"}`} role="status">
                <div className="row" style={{ gap: 6, alignItems: "center" }}>
                  <span className="dot" style={{ color: isOk ? "var(--ok)" : "var(--warn)" }} aria-hidden />
                  <strong style={{ fontSize: 12.5 }}>{isOk ? "Investigasi AI Selesai" : "Investigasi AI Terhenti"}</strong>
                  {isOk && job.exhausted && <Badge kind="warn">turn limit</Badge>}
                  <span className="spacer" />
                  <button type="button" className="btn sm ghost" aria-label="Tutup notifikasi" onClick={() => dismissToast(job.id)}>
                    <Icon name="x" size={12} />
                  </button>
                </div>
                <div className="agent-toast-title">{job.title}</div>
                <small className="mono">
                  {job.incident_name} · {job.steps_count} tool calls
                  {!isOk && job.error ? ` · ${job.error.slice(0, 70)}` : ""}
                </small>
                <div className="row" style={{ gap: 6, marginTop: 8 }}>
                  <Link className="btn sm primary" href={href} onClick={() => dismissToast(job.id)}>
                    <Icon name={isOk ? "file" : "refresh"} size={12} />
                    {isOk ? "Buka Laporan" : "Resume Investigasi"}
                  </Link>
                  <button type="button" className="btn sm ghost" onClick={() => { setOpen(true); dismissToast(job.id); }}>
                    Lihat Semua Job
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {open && (
        <section className="agent-dock-card" aria-label="Background AI Agent Jobs">
          <div className="agent-dock-head">
            <div className="row" style={{ gap: 6 }}>
              <Icon name="sparkles" size={14} style={{ color: "var(--accent)" }} />
              <strong style={{ fontSize: 13 }}>AI Agent Jobs</strong>
              {runningJobs.length > 0 && <Badge kind="info">{runningJobs.length} running</Badge>}
            </div>
            <div className="row" style={{ gap: 4 }}>
              <button type="button" className="btn sm ghost" onClick={() => void poll()} title="Refresh status">
                <Icon name="refresh" size={12} />
              </button>
              <button type="button" className="btn sm ghost" aria-label="Tutup panel jobs" onClick={() => setOpen(false)}>
                <Icon name="x" size={13} />
              </button>
            </div>
          </div>

          <div className="agent-dock-body">
            {runningJobs.length > 0 && (
              <div className="agent-dock-sec">
                <div className="agent-dock-sec-h">Sedang Berjalan ({runningJobs.length})</div>
                {runningJobs.map((job) => {
                  const pct = job.max_turns > 0 ? Math.min(100, Math.round(((job.turn + 1) / job.max_turns) * 100)) : 0;
                  const stopping = cancellingIds.has(job.id);
                  return (
                    <div key={job.id} className="agent-job-item running">
                      <div className="row" style={{ gap: 6, alignItems: "center" }}>
                        <span className="dot live" style={{ color: "var(--accent)" }} aria-hidden />
                        <Badge kind="info">{job.mode}</Badge>
                        <strong className="agent-job-title">{job.title}</strong>
                      </div>
                      <small className="mono" style={{ display: "block", marginTop: 3 }}>
                        {job.incident_name} · {job.steps_count} tool calls
                      </small>
                      <div className="agent-job-status">{job.status_text}</div>
                      <div className="agent-job-bar" aria-hidden>
                        <span style={{ width: `${pct}%` }} />
                      </div>
                      <div className="row" style={{ gap: 6, marginTop: 7 }}>
                        <Link
                          className="btn sm"
                          href={`/incidents/${encodeURIComponent(job.incident_id)}/discover?agent=1&run=${encodeURIComponent(job.id)}`}
                          onClick={() => setOpen(false)}
                        >
                          <Icon name="sparkles" size={11} />Lihat di Discover
                        </Link>
                        <span className="spacer" />
                        <button
                          type="button"
                          className="btn sm"
                          disabled={stopping}
                          onClick={() => void cancelJob(job)}
                        >
                          {stopping ? "Stopping..." : "Stop"}
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}

            {recentJobs.length > 0 && (
              <div className="agent-dock-sec">
                <div className="agent-dock-sec-h">Baru Selesai / Terhenti</div>
                {recentJobs.map((job) => {
                  const isOk = job.status === "completed";
                  const href = isOk
                    ? `/incidents/${encodeURIComponent(job.incident_id)}/reports?run=${encodeURIComponent(job.id)}`
                    : `/incidents/${encodeURIComponent(job.incident_id)}/discover?agent=1&run=${encodeURIComponent(job.id)}`;
                  return (
                    <div key={job.id} className="agent-job-item">
                      <div className="row" style={{ gap: 6, alignItems: "center" }}>
                        <span className="dot" style={{ color: isOk ? "var(--ok)" : "var(--warn)" }} aria-hidden />
                        <Badge kind={isOk ? "ok" : "warn"}>{isOk ? "done" : "interrupted"}</Badge>
                        <Badge kind="info">{job.mode}</Badge>
                        <span className="agent-job-title">{job.title}</span>
                      </div>
                      <div className="row" style={{ gap: 6, marginTop: 4, alignItems: "center" }}>
                        <small className="mono">{job.incident_name} · {job.steps_count} calls</small>
                        <span className="spacer" />
                        <Link className="btn sm ghost" href={href} onClick={() => setOpen(false)}>
                          {isOk ? "Buka Laporan" : "Resume"}
                        </Link>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}

            {runningJobs.length === 0 && recentJobs.length === 0 && (
              <small>Belum ada background job AI Agent.</small>
            )}
          </div>
        </section>
      )}

      <button
        type="button"
        className={`agent-dock-pill${hasRunning ? " running" : toasts.length > 0 ? " notify" : ""}`}
        aria-expanded={open}
        onClick={() => setOpen((v) => !v)}
        title="Buka daftar background job AI Agent"
      >
        <span
          className={`dot${hasRunning ? " live" : ""}`}
          style={{ color: hasRunning ? "var(--accent)" : toasts.length > 0 ? "var(--ok)" : "var(--muted)" }}
          aria-hidden
        />
        <Icon name="sparkles" size={13} />
        {hasRunning ? (
          <span>
            <strong>{runningJobs.length} AI Job</strong>
            {leadRunning ? ` · step ${Math.min(leadRunning.turn + 1, leadRunning.max_turns)}/${leadRunning.max_turns}` : ""}
          </span>
        ) : toasts.length > 0 ? (
          <span><strong>{toasts.length} Investigasi Selesai</strong></span>
        ) : (
          <span>AI Jobs ({jobs.length})</span>
        )}
        <Icon name={open ? "chevronDown" : "arrowUp"} size={12} />
      </button>
    </div>
  );
}
