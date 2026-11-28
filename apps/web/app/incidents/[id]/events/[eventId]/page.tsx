"use client";
import type { EventRow } from "@ir/shared";
import Link from "next/link";
import { useParams, useSearchParams } from "next/navigation";
import { Suspense, useEffect, useState } from "react";
import { CopyButton, Skeleton } from "../../../../components/Bits";
import { api } from "../../../../lib/api";
import EventDetail from "../../discover/Detail";

const AROUND = 5 * 60 * 1000;

/** stable link for one log line, meant to be pasted into reports: /incidents/<id>/events/<eventId> */
function EventPage() {
  const { id, eventId } = useParams<{ id: string; eventId: string }>();
  const tz = useSearchParams().get("tz") ?? "";
  const [e, setE] = useState<EventRow | null>(null);
  const [url, setUrl] = useState("");

  useEffect(() => {
    setUrl(window.location.href.split("#")[0]);
    api<EventRow>(`/api/incidents/${id}/events/${eventId}`).then((r) => r.ok && setE(r.data));
  }, [id, eventId]);

  const t = e?.["@timestamp"] ? Date.parse(String(e["@timestamp"])) : null;
  const around = t === null ? null
    : `/incidents/${id}/discover?${new URLSearchParams({ from: new Date(t - AROUND).toISOString(), to: new Date(t + AROUND).toISOString(), host: String(e!.host_id), tz })}`;

  return (
    <main>
      <div className="row" style={{ marginBottom: 8 }}>
        <h1 style={{ margin: 0, fontSize: 18 }}>Event <span className="mono muted">{eventId}</span></h1>
        {url && <CopyButton text={url} label="copy link" />}
        {around && <Link className="btn sm" href={around}>Show in Discover (±5 min)</Link>}
        <Link className="btn sm" href={`/incidents/${id}/discover`}>Discover</Link>
      </div>
      <EventDetail incident={id} id={eventId} tz={tz} />
    </main>
  );
}

export default function Page() {
  return <Suspense fallback={<Skeleton />}><EventPage /></Suspense>;
}
