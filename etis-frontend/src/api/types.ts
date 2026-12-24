export type SenderType = 'company_name' | 'short_code' | 'mobile_number' | 'unknown';
export interface AnalyzeRequest { url?: string; text?: string; sender_type?: SenderType }
export type Verdict = 'LOW' | 'MEDIUM' | 'HIGH' | 'INCOMPLETE';
export interface CheckedLink {
  url: string; host: string; bare: boolean; analysis_complete: boolean;
  brand: {score: number; matched_brand: string | null; technique: string | null; decisive: boolean;
    official_contact: {phone:string;source:string;verified_on:string;country:string}|null};
  patterns: [string, number, string | null][];
  blacklist: {score: number; match_type: 'exact' | 'domain' | null};
}
export interface AnalyzeResponse {
  verdict: Verdict; final_score: number; decisive_reason: string; supporting_signals: string[];
  checked_links: CheckedLink[]; links_truncated: boolean;
  text_finding: {score: number; probability: number; model: string; version: string; windows: number} | null;
  analysis_complete: boolean; checks_unavailable: string[]; policy_version: string;
  timing_ms: number; saved: boolean; save_error: string | null;
  /** Explanation only: never changes the verdict (backend/app/engines/sender_checks.py). */
  sender_checks?: SenderCheck[];
  /** Explanation only: documented Egyptian scam methods the message resembles (backend/app/engines/egypt_threats.py). */
  egypt_threats?: EgyptThreatMatch[];
  /** Explanation only: details the message asks for; null when no text was given (backend/app/engines/requested_details.py). */
  requested_details?: string[] | null;
}
export interface SenderCheck { code: string; tone: 'reassuring' | 'warning'; brands?: string[] }
// ---- GET /threats ----

export interface ThreatEntry {
  id: number;
  domain: string;
  source: string;
  brand_target: string | null;
  reputation_score: number;
  is_active: boolean;
  first_seen: string; // ISO date, e.g. "2026-07-11"
  last_seen: string;
}

export interface ThreatsQueryParams {
  source?: string;
  is_active?: boolean;
  limit?: number; // backend default 50, max 500
  offset?: number; // backend default 0
}

export interface ThreatsResponse {
  total_matching: number;
  limit: number;
  offset: number;
  results: ThreatEntry[];
}

// ---- GET /stats ----
// Confirmed against a real response — matches _blacklist_stats()/
// _scan_stats() exactly. Index signatures kept since stats.py's own
// docstring says this is deliberately meant to grow over time.

export interface BlacklistStats {
  total_entries: number;
  active_entries: number;
  by_source: Record<string, number>;
  [key: string]: unknown;
}

export interface ScanStats {
  total_scans: number;
  by_verdict: Record<Verdict, number>;
  average_final_score: number | null;
  [key: string]: unknown;
}

export interface StatsResponse {
  blacklist: BlacklistStats;
  scans: ScanStats;
  [key: string]: unknown;
}

export interface EgyptThreatMatch {
  id: string; name_en: string; name_ar: string; do_en: string; do_ar: string; attack: string[]; source_url: string;
}
export interface EgyptThreatSource { publisher: string; date: string; title: string; url: string }
export interface EgyptDetection { kind: string; engine: string; logic: string; emits: string }
export interface EgyptThreatEntry {
  id: string; rule_id: string; name_en: string; name_ar: string; detection: EgyptDetection;
  attack: string[]; etis_checks: string[]; sources: EgyptThreatSource[]; ioc_count: number;
}
export interface EgyptLandscapeResponse { catalog_version: string; sources_checked: string | null; ioc_pack_version: string; entries: EgyptThreatEntry[] }

export type GpsMode = 'walk' | 'vehicle' | 'ship' | 'aircraft';
export interface GpsFinding { code: string; fix_index: number; [detail: string]: string | number }
export interface GpsCheckResponse {
  status: 'consistent' | 'check_carefully' | 'do_not_trust' | 'insufficient_data';
  mode: GpsMode; fixes: number; receiver_invalid_fixes: number; timed_fixes: number;
  counts: Record<string, number>; findings: GpsFinding[]; known_interference_areas: string[]; note: string;
}
