// Paired Windows agent devices (design windows-agent-lan-v1 §5.3, §10 step 8). Read from `/api/devices`.
// Devices are identified only by their stored `srv:` pseudonym (never a computer name, user name or path).
import type { Severity } from './socTypes';

export type LanDeviceStatus = 'active' | 'revoked';
export type SourceStatus = 'read' | 'unreadable_or_absent' | 'not_configured';
export type DetectionStatus = 'visible' | 'partial' | 'not_visible' | 'no_baseline' | 'inactive';

export interface SourceCoverage {
  status: SourceStatus;
  records: number;
  hours?: number | null;
}

export interface EngineCoverage {
  sources: Record<string, SourceCoverage>;
  detections: Record<string, DetectionStatus>;
  health: string[];
}

/** Counters kept on the PC by the offline queue (design §4.3). */
export interface QueueStatus {
  queued_batches: number;
  queued_findings: number;
  queue_overflow_batches_dropped: number;
  queue_overflow_findings_dropped: number;
  queue_expired_findings_count: number;
  local_rejected_batches_count: number;
}

/** What the agent last reported. It is `{}` until the first batch or heartbeat arrives. */
export interface DeviceCoverage {
  engines?: Record<string, EngineCoverage>;
  queue_status?: QueueStatus;
}

export interface LanDevice {
  id: number;
  device_ref: string;
  display_label: string | null;
  status: LanDeviceStatus;
  agent_version: string | null;
  engine_versions: Record<string, string>;
  paired_at: string | null;
  last_seen_at: string | null;
  revoked_at: string | null;
  revoked_reason: string | null;
  last_coverage: DeviceCoverage;
  notice_version_ack: string | null;
  findings_by_severity: Record<string, number>;
  findings_by_domain: Record<string, number>;
  open_incidents: number;
}

export interface LanDeviceList {
  total: number;
  limit: number;
  offset: number;
  items: LanDevice[];
}

export interface LanBatch {
  batch_id: string;
  sent_at: string | null;
  received_at: string | null;
  agent_version: string | null;
  accepted_findings: number;
  duplicate_findings: number;
}

export interface LanFinding {
  id: number;
  engine: string;
  domain: string;
  kind: string;
  severity: Severity;
  confidence: string;
  observed_at: string | null;
  reasons: string[];
  account_ref: string | null;
  incident_id: number | null;
  source: 'agent' | 'import';
  from_revoked_device: boolean;
}

export interface LanDeviceDetail extends LanDevice {
  batches: LanBatch[];
  findings: { total: number; limit: number; offset: number; items: LanFinding[] };
  incidents: { id: number; title: string; severity: Severity; status: string }[];
}
