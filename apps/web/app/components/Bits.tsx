"use client";
import { useState, type ReactNode } from "react";
import { copyText } from "../lib/api";

export function CopyButton({ text, label = "copy" }: { text: string; label?: string }) {
  const [done, setDone] = useState(false);
  return (
    <button
      type="button" className="btn sm" title="Copy to clipboard" aria-label={`${label} value`}
      onClick={async (e) => {
        e.stopPropagation();
        if (await copyText(text)) { setDone(true); setTimeout(() => setDone(false), 1200); }
      }}
    >
      {done ? "copied" : label}
    </button>
  );
}

export function ApiDown({ onRetry }: { onRetry?: () => void }) {
  return (
    <div className="banner" role="alert">
      Cannot reach the API. Is it running? {onRetry && <button className="btn sm" onClick={onRetry}>Retry</button>}
    </div>
  );
}

export const Skeleton = ({ rows = 6 }: { rows?: number }) => (
  <div aria-busy="true" aria-label="Loading">
    {Array.from({ length: rows }, (_, i) => <div key={i} className="skel" style={{ width: `${95 - ((i * 13) % 40)}%` }} />)}
  </div>
);

export const Badge = ({ kind, children }: { kind: "ok" | "info" | "warn" | "err" | "muted"; children: ReactNode }) => <span className={`badge ${kind}`}>{children}</span>;
