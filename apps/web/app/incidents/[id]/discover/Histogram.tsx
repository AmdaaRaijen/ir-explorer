"use client";
import type { HistogramResult } from "@ir/shared";
import { useEffect, useRef } from "react";
import { fmtTime } from "./util";

/** ECharts bar chart; drag horizontally to select a range, which calls onRange(from, to) as ISO instants */
export default function Histogram({ data, tz, onRange }: { data: HistogramResult | null; tz: string; onRange: (from: string, to: string) => void }) {
  const el = useRef<HTMLDivElement>(null);
  const chart = useRef<any>(null);
  const latest = useRef({ data, onRange });
  latest.current = { data, onRange };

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
      c.dispatchAction({ type: "takeGlobalCursor", key: "brush", brushOption: { brushType: "lineX", brushMode: "single" } });
      draw();
    });
    return () => {
      disposed = true;
      ro?.disconnect();
      chart.current?.dispose();
      chart.current = null;
    };
  }, []);

  function draw() {
    const c = chart.current;
    const d = latest.current.data;
    if (!c) return;
    c.setOption(
      {
        animation: false,
        grid: { left: 45, right: 10, top: 10, bottom: 25 },
        tooltip: { trigger: "axis", axisPointer: { type: "shadow" } },
        brush: { brushType: "lineX", brushMode: "single", xAxisIndex: 0, brushStyle: { color: "rgba(60,120,200,0.2)" } },
        xAxis: { type: "category", data: (d?.buckets ?? []).map((b) => fmtTime(b.t, tz)), axisLabel: { hideOverlap: true } },
        yAxis: { type: "value", minInterval: 1 },
        series: [{ type: "bar", data: (d?.buckets ?? []).map((b) => b.count), barCategoryGap: "10%", itemStyle: { color: "#3b78c4" } }],
      },
      true,
    );
    c.dispatchAction({ type: "takeGlobalCursor", key: "brush", brushOption: { brushType: "lineX", brushMode: "single" } });
  }

  useEffect(draw, [data, tz]);

  return (
    <div>
      <div ref={el} style={{ height: 140, width: "100%" }} />
      <small>
        {data?.interval ? `bucket ${data.interval}` : "no events with a timestamp"}
        {data && data.missing > 0 ? `; ${data.missing} events have no timestamp (not shown)` : ""}
        {" "}- drag on the chart to zoom
      </small>
    </div>
  );
}
