// Types for the host.windows import API (design host-engine-v1 §6.7, §7). Read-only.
// No field carries a user or computer name, address, command, script text or path: devices and
// accounts appear only as keyed references.
import type { AttackMatrix, Severity } from './socTypes';

export type HostKind =
  | 'password_spraying'
  | 'new_local_admin'
  | 'new_scheduled_task'
  | 'audit_log_tampering'
  | 'outside_rdp_logon'
  | 'office_spawned_shell'
  | 'sigma_rule_match';
export type HostHealthReason = 'rules_missing' | 'sigma_backend_unavailable';
/** `inactive`: the rule did not ship. `partial`: its log has none of its events, or only the program starts Windows records at boot. */
export type HostRuleState = 'visible' | 'partial' | 'not_visible' | 'inactive';

export interface HostCoverage {
  detections?: Record<string, HostRuleState>;
  reasons?: Record<string, string>;
  channels?: Record<string, { events: number; first: string | null; last: string | null }>;
  other_channels?: number;
}

export interface HostImportSummary {
  id: number;
  started_at: string;
  finished_at: string | null;
  engine_version: string;
  manifest_sha256: string | null;
  span_first: string | null;
  span_last: string | null;
  files: { sha256: string; size: number; events: number }[];
  counts: { events: Record<string, number>; alerts: number };
  coverage: HostCoverage;
  findings_by_kind: Partial<Record<HostKind, number>>;
}

export interface HostImportsResponse {
  total_matching: number;
  limit: number;
  offset: number;
  results: HostImportSummary[];
}

/** Attribution the Detection Rule License 1.1 requires with every match. */
export interface SigmaAttribution {
  id: string;
  title: string;
  author: string | null;
  level: Severity;
  path: string;
  release: string;
  licence: string;
  link: string;
}

export interface HostFinding {
  id: string;
  kind: HostKind;
  severity: Severity;
  confidence: 'confirmed' | 'corroborated' | 'single_signal' | 'undetermined';
  observed_at: string;
  incident_id: number | null;
  engine_version: string;
  reasons: string[];
  detection?: string;
  level?: Severity;
  event_counts?: Record<string, number>;
  host_ref?: string;
  account_ref?: string;
  logon_type?: number;
  source_locality?: 'local' | 'outside' | 'unknown';
  parent?: string;
  child?: string;
  record_ids?: number[];
  rule_validation?: 'samples' | 'unvalidated_on_samples';
  attack_basis?: string[];
  window: { start: string | null; end: string | null };
  sigma: SigmaAttribution | null;
  attack: { technique_id: string; matrix: AttackMatrix; attack_version: string; basis: string; name: string | null }[];
}

export interface HostImportDetail extends HostImportSummary {
  findings: HostFinding[];
}

export interface HostHealth {
  engine: 'host.windows';
  domain: 'host';
  source: 'registered_engine' | 'local_files';
  available: boolean;
  status: HostHealthReason | 'available';
  reason: HostHealthReason | null;
  reasons: HostHealthReason[];
  rules_detail: string | null;
  sigma_detail: string | null;
  shipped_rules: string[];
  running_rules: number;
  version: string;
  imports_start_from: string;
  last_import: { id: number; started_at: string; engine_version: string } | null;
}
