import type {
  AnalyzeRequest,
  AnalyzeResponse,
  ThreatsQueryParams,
  ThreatsResponse,
  StatsResponse,
} from './types';
import type {
  AttackCoverage,
  AttackMatrix,
  AttackTechniqueDetail,
  Campaign,
  CampaignSuggestion,
  CommunityReport,
  HashAlgo,
  IndicatorDetail,
  IndicatorLookup,
  IndicatorType,
  IncidentDetail,
  IncidentUpdate,
  IncidentsQueryParams,
  IncidentsResponse,
} from './socTypes';
import type { MalwareHealth, MalwareScanDetail, MalwareScansResponse } from './malwareTypes';
import type { NetworkHealth, NetworkImportDetail, NetworkImportsResponse } from './networkTypes';
import type { HostHealth, HostImportDetail, HostImportsResponse } from './hostTypes';
import type { DeviceRiskDetail, DeviceRiskList } from './deviceRiskTypes';
import type { LanDevice, LanDeviceDetail, LanDeviceList } from './deviceTypes';
import type { EgyptLandscapeResponse, GpsCheckResponse, GpsMode } from './types';

const BASE_URL = '/api';

export class ApiError extends Error {
  readonly status: number;
  readonly body: unknown;

  constructor(status: number, body: unknown, message: string) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.body = body;
  }
}

function buildHeaders(hasJsonBody: boolean): HeadersInit {
  return hasJsonBody ? { 'Content-Type': 'application/json' } : {};
}

/**
 * Shared request handler. Error body shape confirmed from main.py's global
 * exception handler: { error: "<ExceptionClassName>", detail: "<message>" }
 * for any ETISException subclass (InvalidScanInputError -> 400,
 * BlacklistLookupError -> 502, EngineFailureError -> 500, anything else
 * unmapped -> 500). Uncaught non-ETISException errors would fall through
 * to FastAPI's default handler instead, which has a different shape
 * ({"detail": ...} with no "error" key) -- ApiError.body is left as
 * `unknown` rather than typed as EtisErrorResponse for that reason, but
 * EtisErrorResponse is exported from types.ts so callers can safely check
 * for it (e.g. `if (err.body && 'error' in err.body)`).
 */
async function request<TResponse>(
  path: string,
  options: RequestInit & { hasJsonBody?: boolean } = {},
): Promise<TResponse> {
  const { hasJsonBody = false, ...init } = options;
  const url = `${BASE_URL}${path}`;

  let response: Response;
  try {
    response = await fetch(url, {
      ...init,
      headers: { ...buildHeaders(hasJsonBody), ...init.headers },
    });
  } catch (networkError) {
    throw new ApiError(
      0,
      networkError,
      `Network error reaching ${url} — is the backend running and is VITE_API_BASE_URL correct?`,
    );
  }

  const rawText = await response.text();
  const body = rawText ? safeJsonParse(rawText) : null;

  if (!response.ok) {
    throw new ApiError(
      response.status,
      body,
      `ETIS API ${response.status} on ${path}`,
    );
  }

  return body as TResponse;
}

function safeJsonParse(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return text; // non-JSON error body (e.g. a plain-text 500) — don't crash on it
  }
}

function buildQueryString(params: object): string {
  const searchParams = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== null) {
      searchParams.set(key, String(value));
    }
  }
  const query = searchParams.toString();
  return query ? `?${query}` : '';
}

// ---- Public API ----

export function analyzeScan(payload: AnalyzeRequest): Promise<AnalyzeResponse> {
  return request<AnalyzeResponse>('/analyze', {
    method: 'POST',
    body: JSON.stringify(payload),
    hasJsonBody: true,
  });
}

export function getThreats(params: ThreatsQueryParams = {}): Promise<ThreatsResponse> {
  return request<ThreatsResponse>(`/threats${buildQueryString(params)}`);
}

export function getEgyptLandscape(): Promise<EgyptLandscapeResponse> {
  return request<EgyptLandscapeResponse>('/threats/egypt-landscape');
}

export function checkGpsTrack(payload: { content: string; mode: GpsMode }): Promise<GpsCheckResponse> {
  return sendJson<GpsCheckResponse>('/gps/check', 'POST', payload);
}

export function getStats(): Promise<StatsResponse> {
  return request<StatsResponse>('/stats');
}

// ---- SOC console (design core-v1 §6) ----

function sendJson<TResponse>(path: string, method: 'POST' | 'PATCH', payload: object): Promise<TResponse> {
  return request<TResponse>(path, { method, body: JSON.stringify(payload), hasJsonBody: true });
}

export function getIncidents(params: IncidentsQueryParams = {}): Promise<IncidentsResponse> {
  return request<IncidentsResponse>(`/incidents${buildQueryString(params)}`);
}

export function getIncident(id: number): Promise<IncidentDetail> {
  return request<IncidentDetail>(`/incidents/${id}`);
}

export function updateIncident(id: number, update: IncidentUpdate): Promise<IncidentDetail> {
  return sendJson<IncidentDetail>(`/incidents/${id}`, 'PATCH', update);
}

export function mergeIncident(id: number, into: number, note?: string): Promise<IncidentDetail> {
  return sendJson<IncidentDetail>(`/incidents/${id}/merge`, 'POST', note ? { into, note } : { into });
}

export function getCampaigns(): Promise<{ results: Campaign[] }> {
  return request<{ results: Campaign[] }>('/campaigns');
}

export function createCampaign(name: string): Promise<Campaign> {
  return sendJson<Campaign>('/campaigns', 'POST', { name });
}

export function assignCampaign(campaignId: number, incidentId: number): Promise<IncidentDetail> {
  return sendJson<IncidentDetail>(`/campaigns/${campaignId}/incidents`, 'POST', { incident_id: incidentId });
}

export function getCampaignSuggestions(): Promise<{ results: CampaignSuggestion[] }> {
  return request<{ results: CampaignSuggestion[] }>('/campaigns/suggestions');
}

/** Exact lookup: the backend normalizes and hashes the value; it is not stored or logged. */
export function lookupIndicator(type: IndicatorType, q: string, hashAlgo?: HashAlgo): Promise<IndicatorLookup> {
  return request<IndicatorLookup>(`/indicators${buildQueryString({ type, q, hash_algo: type === 'hash' ? hashAlgo : undefined })}`);
}

export function getIndicator(id: number): Promise<IndicatorDetail> {
  return request<IndicatorDetail>(`/indicators/${id}`);
}

export function getCommunityReports(status?: CommunityReport['status']): Promise<{ total_matching: number; results: CommunityReport[] }> {
  return request<{ total_matching: number; results: CommunityReport[] }>(`/community-reports${buildQueryString({ status })}`);
}

export function getAttackCoverage(matrix: AttackMatrix, since?: string, until?: string): Promise<AttackCoverage> {
  return request<AttackCoverage>(`/attack/coverage${buildQueryString({ matrix, since, until })}`);
}

export function getAttackTechnique(techniqueId: string, matrix: AttackMatrix): Promise<AttackTechniqueDetail> {
  return request<AttackTechniqueDetail>(`/attack/techniques/${encodeURIComponent(techniqueId)}${buildQueryString({ matrix })}`);
}

export function reviewCommunityReport(id: number, status: 'confirmed' | 'rejected', indicatorType?: IndicatorType): Promise<CommunityReport> {
  return sendJson<CommunityReport>(`/community-reports/${id}`, 'PATCH',
    status === 'confirmed' ? { status, indicator_type: indicatorType } : { status });
}

// ---- Malware file scans (design malware-engine-v1 §6.8): read-only; scans start only from the local command ----

export function getMalwareScans(limit = 20, offset = 0): Promise<MalwareScansResponse> {
  return request<MalwareScansResponse>(`/malware/scans${buildQueryString({ limit, offset })}`);
}

export function getMalwareScan(id: number): Promise<MalwareScanDetail> {
  return request<MalwareScanDetail>(`/malware/scans/${id}`);
}

export function getMalwareHealth(): Promise<MalwareHealth> {
  return request<MalwareHealth>('/malware/health');
}

// ---- Device risk (design core-v2 §3.5): read-only; devices are srv: pseudonyms only ----

export function getDeviceRiskList(limit = 100, offset = 0): Promise<DeviceRiskList> {
  return request<DeviceRiskList>(`/device-risk${buildQueryString({ limit, offset })}`);
}

export function getDeviceRiskDetail(deviceRef: string): Promise<DeviceRiskDetail> {
  return request<DeviceRiskDetail>(`/device-risk/detail${buildQueryString({ device_ref: deviceRef })}`);
}

// ---- Paired Windows agent devices (design windows-agent-lan-v1 §5.3, §10 step 8) ----
// List and detail are read-only. The one write is revoking a single device: it stops that agent from sending and
// keeps its findings. Invitations, label changes and purges are not reachable from the browser.

export function getLanDevices(limit = 50, offset = 0): Promise<LanDeviceList> {
  return request<LanDeviceList>(`/devices${buildQueryString({ limit, offset })}`);
}

export function getLanDevice(id: number, limit = 10): Promise<LanDeviceDetail> {
  return request<LanDeviceDetail>(`/devices/${id}${buildQueryString({ limit })}`);
}

export function revokeLanDevice(id: number): Promise<LanDevice> {
  return sendJson<LanDevice>(`/devices/${id}/revoke`, 'POST', {});
}

// ---- host.windows imports (design host-engine-v1 §6.7): read-only; imports start only from the local command ----

export function getHostImports(limit = 20, offset = 0): Promise<HostImportsResponse> {
  return request<HostImportsResponse>(`/host/imports${buildQueryString({ limit, offset })}`);
}

export function getHostImport(id: number): Promise<HostImportDetail> {
  return request<HostImportDetail>(`/host/imports/${id}`);
}

export function getHostHealth(): Promise<HostHealth> {
  return request<HostHealth>('/host/health');
}

// ---- network.windows imports (design network-windows-v1 §6.7): read-only; imports start only from the local command ----

export function getNetworkImports(limit = 20, offset = 0): Promise<NetworkImportsResponse> {
  return request<NetworkImportsResponse>(`/network/windows/imports${buildQueryString({ limit, offset })}`);
}

export function getNetworkImport(id: number): Promise<NetworkImportDetail> {
  return request<NetworkImportDetail>(`/network/windows/imports/${id}`);
}

export function getNetworkHealth(): Promise<NetworkHealth> {
  return request<NetworkHealth>('/network/windows/health');
}
