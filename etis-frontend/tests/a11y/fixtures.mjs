// Invented records for the local browser audit. No backend or external data is needed.
const at = '2000-01-01T12:00:00Z';
export const url = 'https://audit.example/check';
const deviceRef = 'srv:' + 'ab'.repeat(16);
const list = (...results) => ({ total_matching: results.length, limit: 20, offset: 0, results });
const incident = {
  id: 11, title: 'Audit incident', severity: 'low', status: 'open', domain: 'network',
  opened_at: at, last_activity_at: at, brands: [], finding_count: 0,
};
const scan = {
  id: 12, started_at: at, finished_at: at, engine_version: 'fixture', model_id: 'fixture',
  counts: { walk: { pe: 1 } }, findings_by_kind: { known_bad_hash: 1 },
};
const networkImport = {
  id: 13, started_at: at, finished_at: at, span_first: at, span_last: at, engine_version: 'fixture',
  files: [], counts: { events: { dns_client: 1 }, skipped: {}, alerts: 1 },
  coverage: { sources: { dns_client: { records: 1 } } }, findings_by_kind: { rare_destination: 1 },
};
const hostImport = {
  id: 16, started_at: at, finished_at: at, span_first: at, span_last: at, engine_version: 'fixture',
  files: [], counts: { events: { 'Security:4698': 1 }, alerts: 1 },
  coverage: { detections: { H7: 'visible', H11: 'not_visible' }, reasons: {} }, findings_by_kind: { new_scheduled_task: 1 },
};
const device = {
  device_ref: deviceRef, band: 'none', points: 0, engines: [], counted_findings: 0,
  last_finding_at: at, device_status: null,
};
const technique = {
  technique_id: 'TEST-1', name: 'Fixture technique', tactics: ['discovery'], platforms: [], url: null,
};
const matrix = { matrix: 'enterprise', installed: true, attack_version: 'fixture', copyright: 'Audit fixture' };
const health = { available: true, reasons: [] };
const finding = { id: 'fixture', severity: 'low', confidence: 'single_signal', incident_id: null, reasons: [], attack: [] };

export const responses = {
  '/extension/v1/status': { paired: false, revoked: false, approved_origin: null, server_instance_id: 'fixture' },
  '/analyze': {
    verdict: 'LOW', requested_details: ['card_pin', 'one_time_code'], final_score: 0, decisive_reason: 'no_warning_signs', supporting_signals: [],
    checked_links: [], links_truncated: false,
    text_finding: { score: 0, probability: 0, model: 'fixture', version: 'fixture', windows: 1 }, analysis_complete: true,
    checks_unavailable: [], policy_version: 'fixture', timing_ms: 1, saved: true, save_error: null,
    egypt_threats: [{ id: 'EG-FIXTURE', name_en: 'Fixture scam', name_ar: 'نصب تجريبي', do_en: 'Fixture advice.',
      do_ar: 'نصيحة تجريبية.', attack: ['T1660'], source_url: 'https://audit.example/source' }],
  },
  '/gps/check': {
    status: 'check_carefully', mode: 'vehicle', fixes: 2, receiver_invalid_fixes: 0, timed_fixes: 2,
    counts: { satellite_drop: 1 }, findings: [{ code: 'satellite_drop', fix_index: 1, before: 10, after: 2 }],
    known_interference_areas: ['port_said_suez'], note: 'fixture',
  },
  '/threats/egypt-landscape': {
    catalog_version: '2000-01-01', sources_checked: 'fixture', ioc_pack_version: '2000-01-01', entries: [{
      id: 'EG-FIXTURE', rule_id: 'egy_fixture', name_en: 'Fixture scam', name_ar: 'نصب تجريبي',
      detection: { kind: 'text_rule', engine: 'intel.egypt', logic: 'fixture logic', emits: 'fixture' },
      attack: ['T1660'], etis_checks: ['text_model'], ioc_count: 0,
      sources: [{ publisher: 'Fixture', date: '2000-01-01', title: 'Fixture source', url: 'https://audit.example/source' }],
    }],
  },
  '/threats': list({
    id: 10, domain: 'audit.example', source: 'manual', brand_target: null, reputation_score: 1,
    is_active: true, first_seen: at, last_seen: at,
  }),
  '/stats': {
    blacklist: { total_entries: 1, active_entries: 1, by_source: { manual: 1 } },
    scans: { total_scans: 1, average_final_score: 0, by_verdict: { LOW: 1, MEDIUM: 0, HIGH: 0, INCOMPLETE: 0 } },
  },
  '/incidents': list(incident),
  '/incidents/11': { ...incident, findings: [], indicators: [], techniques: [], links: [], events: [] },
  '/campaigns': list(),
  '/campaigns/suggestions': list(),
  '/malware/scans': list(scan),
  '/malware/scans/12': { ...scan, findings: [{
    ...finding, kind: 'known_bad_hash',
    layers: { hash_lists: { lists: [{ name: 'Audit list', role: 'malicious', version: 'fixture', match: true }] },
      yara: { rules: [] }, model: {} },
  }] },
  '/malware/health': { ...health, model: 'fixture' },
  '/network/windows/imports': list(networkImport),
  '/network/windows/imports/13': { ...networkImport, findings: [{
    ...finding, kind: 'rare_destination', window: { first: at, last: at }, lists: [], values: {},
  }] },
  '/network/windows/health': { ...health, version: 'fixture' },
  '/host/imports': list(hostImport),
  '/host/imports/16': { ...hostImport, findings: [{
    ...finding, kind: 'new_scheduled_task', detection: 'H7', window: { start: at, end: at }, sigma: null,
  }] },
  '/host/health': { ...health, version: 'fixture', shipped_rules: ['H7'], running_rules: 1 },
  '/device-risk': { total: 1, results: [device], version: 'fixture', computed_at: at },
  '/device-risk/detail': {
    ...device, version: 'fixture', computed_at: at, windows: {}, window_days: 1,
    counted: [], not_counted: [], cross_engine: { points: 0, domains: [] },
  },
  '/community-reports': list({
    id: 14, reported_value: url, reporter_note: 'Audit report', status: 'pending', submitted_at: at, reviewed_at: null,
  }),
  '/indicators': {
    found: true, type: 'url', indicator: {
      id: 15, type: 'url', value: url, value_hash: 'cd'.repeat(32), first_seen: at, last_seen: at,
      registered_domain: 'audit.example', sightings: [], findings: [], incidents: [],
    },
  },
  '/attack/coverage': {
    ...matrix, total_findings: 1, tactics: [{ tactic: 'discovery', techniques: [{ ...technique, findings: 1, incidents: 0 }] }],
    uncatalogued: [],
  },
  '/attack/techniques/TEST-1': { ...matrix, technique, technique_id: technique.technique_id, findings: 1, incidents: [] },
};
