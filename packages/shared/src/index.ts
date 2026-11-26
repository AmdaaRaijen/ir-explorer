export interface Incident { id: string; name: string; created_at: string; notes: string | null }
export interface Host { id: string; incident_id: string; hostname: string; timezone: string | null }
export interface Acquisition {
  id: string; host_id: string; kind: string; source_path: string;
  acquired_at: string | null; imported_at: string | null;
}
export type JobStatus = "queued" | "running" | "done" | "failed";
export interface Job {
  id: string; incident_id: string; kind: string; status: JobStatus; progress: number;
  error: string | null; created_at: string; finished_at: string | null; log: string | null;
}
export interface IncidentDetail extends Incident { hosts: Host[]; acquisitions: Acquisition[] }
