"use client";
import type { HistogramResult } from "@ir/shared";
import { useEffect, useRef, useState } from "react";
import { fmtTime, tzName } from "./util";

const css = (name: string) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();

/** ECharts bar chart; drag horizontally to select a range, which calls onRange(from, to) as ISO instants */
export default function Histogram({ data, tz, log, loading, onRange }: {
  data: HistogramResult | null; tz: string; log: boolean; loading: boolean; onRange: (from: string, to: string) => void;
}) {
  const el = useRef<HTMLDivElement>(null);
  const chart = useRef<any>(null);
  const latest = useRef({ data, onRange });
  latest.current = { data, onRange };
  const [ready, setReady] = useState(false);
  const [themeTick, setThemeTick] = useState(0);

  useEffect(() => {
    let disposed = false;
    let ro: ResizeObserver | undefined;
    import("echarts").then((echarts) => {
      if (disposed || !el.current) return;
      const c = echarts.init(el.current);
      chart.current = c;
      c.on("brushEnd", (p: any) => {
        const range = p.areas?.[0]?.coordRange as [number, number] | undefined;
        const { data: d, onRange: cb } = latest.current;
        c.dispatchAction({ type: "brush", areas: [] });
        if (!range || !d?.intervalMs || !d.buckets.length) return;
        const lo = Math.max(0, Math.floor(Math.min(...range)));
        const hi = Math.min(d.buckets.length - 1, Math.ceil(Math.max(...range)));
        cb(d.buckets[lo].t, new Date(Date.parse(d.buckets[hi].t) + d.intervalMs - 1).toISOString());
      });
      ro = new ResizeObserver(() => c.resize());
      ro.observe(el.current);
      setReady(true);
    });
    // redraw when the theme changes (toggle button or OS setting)
    const mo = new MutationObserver(() => setThemeTick((n) => n + 1));
    mo.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
    const mq = matchMedia("(prefers-color-scheme: dark)");
    const onMq = () => setThemeTick((n) => n + 1);
    mq.addEventListener("change", onMq);
    return () => {
      disposed = true;
      ro?.disconnect();
      mo.disconnect();
      mq.removeEventListener("change", onMq);
      chart.current?.dispose();
      chart.current = null;
    };
  }, []);

  useEffect(() => {
    const c = chart.current;
    if (!c) return;
    const b = data?.buckets ?? [];
    const day = (data?.intervalMs ?? 0) >= 86_400_000;
    const label = (t: string) => (day ? fmtTime(t, tz).slice(0, 10) : fmtTime(t, tz).slice(5, 16));
    const text = css("--muted"), line = css("--border"), accent = css("--accent");
    c.setOption(
      {
        animation: false,
        textStyle: { color: text, fontFamily: css("--mono"), fontSize: 11 },
        toolbox: { show: false }, // keeps the brush toolbar icons hidden; drag-select is activated programmatically
        grid: { left: 48, right: 10, top: 8, bottom: 24 },
        tooltip: {
          trigger: "axis", axisPointer: { type: "shadow" }, confine: true,
          backgroundColor: css("--surface"), borderColor: line, textStyle: { color: css("--text"), fontSize: 12 },
          formatter: (ps: any) => {
            const i = ps[0].dataIndex;
            return `${fmtTime(b[i].t, tz)} ${tzName(tz)}<br/><b>${b[i].count}</b> events`; // built from numbers only, no log text
          },
        },
        brush: { brushType: "lineX", brushMode: "single", xAxisIndex: 0, brushStyle: { color: accent, opacity: 0.2, borderColor: accent } },
        xAxis: { type: "category", data: b.map((x) => label(x.t)), axisLine: { lineStyle: { color: line } }, axisLabel: { hideOverlap: true, color: text } },
        yAxis: {
          type: log ? "log" : "value", min: log ? 1 : 0, minInterval: 1,
          splitLine: { lineStyle: { color: line, type: "dashed" } }, axisLabel: { color: text },
        },
        // log axes cannot draw 0: empty buckets become gaps
        series: [{
          type: "bar", data: b.map((x) => (log && x.count === 0 ? null : x.count)), barCategoryGap: "20%",
          itemStyle: { color: accent, borderRadius: [2, 2, 0, 0] }, emphasis: { itemStyle: { color: css("--text") } },
        }],
      },
      true,
    );
    c.dispatchAction({ type: "takeGlobalCursor", key: "brush", brushOption: { brushType: "lineX", brushMode: "single" } });
  }, [data, tz, log, ready, themeTick]);

  return (
    <div className="chart">
      <div style={{ position: "relative", height: 140 }}>
        <div ref={el} style={{ height: "100%", width: "100%" }} />
        {loading && <div className="skel" style={{ position: "absolute", inset: 8, height: "auto", margin: 0, opacity: 0.35 }} aria-hidden />}
        {!loading && data && data.buckets.length === 0 && (
          <div className="muted" style={{ position: "absolute", inset: 0, display: "grid", placeItems: "center" }}>No events with a timestamp in this range</div>
        )}
      </div>
      <small>
        {data?.interval ? `bucket ${data.interval}, ${data.buckets.length} buckets. ` : ""}
        {data && data.missing > 0 ? `${data.missing} events without a timestamp are not shown. ` : ""}
        Drag on the chart to zoom.
      </small>
    </div>
  );
}
