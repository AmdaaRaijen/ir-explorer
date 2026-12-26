"use client";
import { parseMermaid, type FlowchartLayout, type FlowNode, type SequenceLayout } from "@ir/shared";
import { useId, useMemo, useState } from "react";
import { CopyButton } from "./Bits";

function NodeShapeSvg({ n }: { n: FlowNode }) {
  const { x, y, w, h, shape, isEntry } = n;
  const cls = `mmd-node${isEntry ? " entry" : ""}`;
  if (shape === "diamond") {
    const cx = x + w / 2, cy = y + h / 2;
    return <polygon className={cls} points={`${cx},${y} ${x + w},${cy} ${cx},${y + h} ${x},${cy}`} />;
  }
  if (shape === "circle") {
    return <ellipse className={cls} cx={x + w / 2} cy={y + h / 2} rx={w / 2} ry={h / 2} />;
  }
  if (shape === "stadium") {
    const r = h / 2;
    return <rect className={cls} x={x} y={y} width={w} height={h} rx={r} ry={r} />;
  }
  if (shape === "cylinder") {
    const ry = 7;
    return (
      <g>
        <path className={cls} d={`M ${x} ${y + ry} L ${x} ${y + h - ry} A ${w / 2} ${ry} 0 0 0 ${x + w} ${y + h - ry} L ${x + w} ${y + ry} Z`} />
        <ellipse className={cls} cx={x + w / 2} cy={y + ry} rx={w / 2} ry={ry} />
      </g>
    );
  }
  if (shape === "subroutine") {
    return (
      <g>
        <rect className={cls} x={x} y={y} width={w} height={h} rx={4} />
        <line className="mmd-subline" x1={x + 8} y1={y} x2={x + 8} y2={y + h} />
        <line className="mmd-subline" x1={x + w - 8} y1={y} x2={x + w - 8} y2={y + h} />
      </g>
    );
  }
  return <rect className={cls} x={x} y={y} width={w} height={h} rx={shape === "round" ? 12 : 6} />;
}

function FlowchartSvg({ layout, markerId }: { layout: FlowchartLayout; markerId: string }) {
  return (
    <svg
      className="mmd-svg"
      viewBox={`0 0 ${layout.width} ${layout.height}`}
      width={layout.width}
      height={layout.height}
      role="img"
      aria-label="Attack flow diagram"
    >
      <defs>
        <marker id={markerId} viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
          <path d="M 0 1.5 L 10 5 L 0 8.5 z" className="mmd-arrow" />
        </marker>
      </defs>

      {layout.subgraphs.map((sg) => (
        <g key={sg.id}>
          <rect className="mmd-sg" x={sg.x} y={sg.y} width={sg.w} height={sg.h} rx={8} />
          <text className="mmd-sg-title" x={sg.x + 10} y={sg.y + 18}>{sg.title}</text>
        </g>
      ))}

      {layout.edges.map((e, i) => (
        <g key={i}>
          <path
            d={e.path}
            fill="none"
            className={`mmd-edge${e.style === "thick" ? " thick" : ""}`}
            strokeDasharray={e.style === "dashed" ? "5 4" : undefined}
            markerEnd={e.arrow ? `url(#${markerId})` : undefined}
          />
          {e.label && e.labelX !== undefined && e.labelY !== undefined && (
            <g>
              <rect
                className="mmd-elbl-bg"
                x={e.labelX - Math.max(24, e.label.length * 3.6 + 8)}
                y={e.labelY - 10}
                width={Math.max(48, e.label.length * 7.2 + 16)}
                height={18}
                rx={4}
              />
              <text className="mmd-elbl" x={e.labelX} y={e.labelY + 3} textAnchor="middle">{e.label}</text>
            </g>
          )}
        </g>
      ))}

      {layout.nodes.map((n) => {
        const lineH = 16;
        const startY = n.y + n.h / 2 - ((n.lines.length - 1) * lineH) / 2 + 4;
        return (
          <g key={n.id}>
            <NodeShapeSvg n={n} />
            <text className="mmd-text" x={n.x + n.w / 2} textAnchor="middle">
              {n.lines.map((line, li) => (
                <tspan key={li} x={n.x + n.w / 2} y={startY + li * lineH} className={li === 0 && n.lines.length > 1 ? "mmd-text-head" : undefined}>
                  {line}
                </tspan>
              ))}
            </text>
          </g>
        );
      })}
    </svg>
  );
}

function SequenceSvg({ layout, markerId }: { layout: SequenceLayout; markerId: string }) {
  return (
    <svg
      className="mmd-svg"
      viewBox={`0 0 ${layout.width} ${layout.height}`}
      width={layout.width}
      height={layout.height}
      role="img"
      aria-label="Sequence diagram"
    >
      <defs>
        <marker id={markerId} viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
          <path d="M 0 1.5 L 10 5 L 0 8.5 z" className="mmd-arrow" />
        </marker>
      </defs>

      {layout.participants.map((p) => {
        const cx = p.x + p.w / 2;
        return (
          <g key={p.id}>
            <line className="mmd-lifeline" x1={cx} y1={layout.lifelineTop} x2={cx} y2={layout.lifelineBottom} />
            <rect className="mmd-node entry" x={p.x} y={18} width={p.w} height={36} rx={6} />
            <text className="mmd-text mmd-text-head" x={cx} y={40} textAnchor="middle">{p.label}</text>
          </g>
        );
      })}

      {layout.messages.map((m, i) => {
        const mx = (m.x1 + m.x2) / 2;
        return (
          <g key={i}>
            <line
              className="mmd-edge"
              x1={m.x1}
              y1={m.y}
              x2={m.x2}
              y2={m.y}
              strokeDasharray={m.dashed ? "5 4" : undefined}
              markerEnd={`url(#${markerId})`}
            />
            {m.text && <text className="mmd-elbl" x={mx} y={m.y - 6} textAnchor="middle">{m.text}</text>}
          </g>
        );
      })}
    </svg>
  );
}

export default function MermaidBlock({ code }: { code: string }) {
  const layout = useMemo(() => parseMermaid(code), [code]);
  const [showCode, setShowCode] = useState(false);
  const rawId = useId();
  const markerId = `mmd-arr-${rawId.replace(/[^a-zA-Z0-9_-]/g, "")}`;

  return (
    <div className="md-code md-mermaid">
      <div className="md-code-h">
        <span>Attack Flow Diagram (Mermaid)</span>
        <span className="row" style={{ gap: 6 }}>
          {layout && (
            <button type="button" className="btn sm ghost" onClick={() => setShowCode((v) => !v)}>
              {showCode ? "Diagram" : "Code"}
            </button>
          )}
          <CopyButton text={code} label="copy" />
        </span>
      </div>
      {layout && !showCode ? (
        <div className="md-mermaid-body">
          {layout.kind === "flowchart" ? (
            <FlowchartSvg layout={layout} markerId={markerId} />
          ) : (
            <SequenceSvg layout={layout} markerId={markerId} />
          )}
        </div>
      ) : (
        <pre className="raw">{code}</pre>
      )}
    </div>
  );
}
