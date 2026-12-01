// Pure helpers for the "Devices (LAN)" view (design windows-agent-lan-v1 §8 F1, F2, F4).
// The rule behind all of them: what the agent could not see is shown as "not visible",
// never as zero findings and never as "clean".
import type {
  DetectionStatus, DeviceCoverage, EngineCoverage, LanDevice, QueueStatus, SourceCoverage,
} from './deviceTypes';

export const AGENT_ENGINES = ['host.windows', 'malware.files', 'network.windows'] as const;
export type AgentEngine = (typeof AGENT_ENGINES)[number];

/** No batch or heartbeat for more than 24 hours marks an active device as stale (design §8 F2). */
export const STALE_AFTER_MS = 24 * 60 * 60 * 1000;

export type DisplayStatus = 'active' | 'stale' | 'revoked';

export function displayStatus(device: Pick<LanDevice, 'status' | 'last_seen_at'>, now: number = Date.now()): DisplayStatus {
  if (device.status === 'revoked') return 'revoked';
  if (!device.last_seen_at) return 'stale';
  const seen = Date.parse(device.last_seen_at);
  if (Number.isNaN(seen)) return 'stale';
  return now - seen > STALE_AFTER_MS ? 'stale' : 'active';
}

export interface EngineView {
  engine: AgentEngine;
  /** False until the agent has reported coverage for this engine. Never rendered as "0". */
  reported: boolean;
  sources: [string, SourceCoverage][];
  detections: [string, DetectionStatus][];
  health: string[];
  /** Sources the agent could not read plus rules it could not see. */
  gaps: number;
}

export function engineView(coverage: DeviceCoverage | null | undefined, engine: AgentEngine): EngineView {
  const raw: EngineCoverage | undefined = coverage?.engines?.[engine];
  if (!raw) return { engine, reported: false, sources: [], detections: [], health: [], gaps: 0 };
  const sources = Object.entries(raw.sources ?? {});
  const detections = Object.entries(raw.detections ?? {});
  const health = [...(raw.health ?? [])];
  const gaps = sources.filter(([, s]) => s.status !== 'read').length
    + detections.filter(([, d]) => d === 'not_visible' || d === 'partial').length
    + (health.includes('engine_not_configured') || health.includes('engine_unavailable') ? 1 : 0);
  return { engine, reported: true, sources, detections, health, gaps };
}

export type CoverageSummary = { kind: 'none' } | { kind: 'gaps'; count: number } | { kind: 'full' };

/** One line for the list: nothing reported yet, N gaps, or no gaps reported. */
export function coverageSummary(coverage: DeviceCoverage | null | undefined): CoverageSummary {
  const views = AGENT_ENGINES.map((engine) => engineView(coverage, engine));
  if (views.every((view) => !view.reported)) return { kind: 'none' };
  const count = views.reduce((sum, view) => sum + view.gaps + (view.reported ? 0 : 1), 0);
  return count > 0 ? { kind: 'gaps', count } : { kind: 'full' };
}

export interface QueueNotes {
  overflowBatches: number;
  overflowFindings: number;
  expiredFindings: number;
  rejectedBatches: number;
  queuedBatches: number;
  queuedFindings: number;
}

/** Null when the agent reported no queue status at all. Counts are shown as they are, including zero. */
export function queueNotes(coverage: DeviceCoverage | null | undefined): QueueNotes | null {
  const q: QueueStatus | undefined = coverage?.queue_status;
  if (!q) return null;
  return {
    overflowBatches: q.queue_overflow_batches_dropped ?? 0,
    overflowFindings: q.queue_overflow_findings_dropped ?? 0,
    expiredFindings: q.queue_expired_findings_count ?? 0,
    rejectedBatches: q.local_rejected_batches_count ?? 0,
    queuedBatches: q.queued_batches ?? 0,
    queuedFindings: q.queued_findings ?? 0,
  };
}

export function hasQueueLoss(notes: QueueNotes | null): boolean {
  return notes !== null && (notes.overflowBatches > 0 || notes.overflowFindings > 0);
}

export function totalFindings(device: Pick<LanDevice, 'findings_by_severity'>): number {
  return Object.values(device.findings_by_severity ?? {}).reduce((sum, count) => sum + count, 0);
}
