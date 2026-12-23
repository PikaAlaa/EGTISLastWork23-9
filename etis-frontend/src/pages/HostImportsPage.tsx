// "Host (Windows)" console tab (design host-engine-v1 §6.7, §7). Read-only.
// Imports start only from the local command; this page never shows a user or computer name, address,
// command, script text or path. Commands in the help panel are inert text, never run from here.
import { useEffect, useState, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import {
  Alert,
  Box,
  Button,
  Chip,
  CircularProgress,
  Divider,
  Link,
  Paper,
  Stack,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableRow,
  Typography,
} from '@mui/material';
import DetailIcon from '@mui/icons-material/Computer';

import { getHostHealth, getHostImport, getHostImports } from '../api/client';
import type {
  HostCoverage,
  HostFinding,
  HostHealth,
  HostImportDetail,
  HostImportSummary,
  HostRuleState,
  SigmaAttribution,
} from '../api/hostTypes';
import { ScanSurface } from '../components/ScanSurface';
import { detailStatus } from '../components/detailStatus';
import { InertValue } from '../components/InertValue';
import { SeverityChip, Timestamp } from '../components/SocChips';
import { ConsoleTableRow } from '../components/ConsoleTableRow';

const MONO_FONT = "'IBM Plex Mono', monospace";
const PAGE_SIZE = 20;
const SIGMA_LINK_PREFIX = 'https://github.com/SigmaHQ/sigma/blob/';
const IMPORT_COMMAND =
  'python data/scripts/import_host.py --evtx C:\\exports\\Security.evtx C:\\exports\\System.evtx [--local-net 192.168.1.0/24]';
const HELP_COMMANDS: { key: string; command?: string }[] = [
  { key: 'security', command: 'wevtutil epl Security C:\\exports\\Security.evtx' },
  { key: 'system', command: 'wevtutil epl System C:\\exports\\System.evtx' },
  { key: 'powershell', command: 'wevtutil epl Microsoft-Windows-PowerShell/Operational C:\\exports\\PowerShell.evtx' },
  { key: 'sysmon' },
];
const STATE_COLOR: Record<Exclude<HostRuleState, 'inactive'>, 'success' | 'warning' | 'error'> = {
  visible: 'success',
  partial: 'warning',
  not_visible: 'error',
};

/** Navigate inside the single-page app (App listens to popstate). */
function openIncident(id: number) {
  history.pushState(null, '', `/incidents?id=${id}`);
  window.dispatchEvent(new PopStateEvent('popstate'));
}

export function HostImportsPage() {
  const { t } = useTranslation();
  const [health, setHealth] = useState<HostHealth | null>(null);
  const [imports, setImports] = useState<HostImportSummary[]>([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(false);
  const [retry, setRetry] = useState(0);
  const [selected, setSelected] = useState<number | null>(null);

  useEffect(() => {
    let cancelled = false;
    getHostHealth().then((h) => { if (!cancelled) setHealth(h); }).catch(() => { if (!cancelled) setHealth(null); });
    return () => { cancelled = true; };
  }, [retry]);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(false);
    getHostImports(PAGE_SIZE, offset)
      .then((response) => {
        if (cancelled) return;
        setImports(response.results);
        setTotal(response.total_matching);
      })
      .catch(() => { if (!cancelled) setError(true); })
      .finally(() => { if (!cancelled) setLoading(false); });
    return () => { cancelled = true; };
  }, [offset, retry]);

  return (
    <Box sx={{ py: 4, maxWidth: 1200, mx: 'auto' }}>
      <Typography variant="h1" component="h1" gutterBottom>{t('nav.host')}</Typography>
      <Typography color="text.secondary" sx={{ mb: 5 }}>{t('host.intro')}</Typography>

      {health && <HealthBanner health={health} />}

      {loading && <CircularProgress size={24} aria-label={t('scan.loading')} />}
      {error && (
        <Alert severity="error" action={<Button color="inherit" onClick={() => setRetry((r) => r + 1)}>{t('common.retry')}</Button>}>
          {t('error.requestFailed')}
        </Alert>
      )}

      {!loading && !error && imports.length === 0 && (
        <Paper variant="outlined" sx={{ p: 5, textAlign: 'center' }}>
          <Typography variant="body2" color="text.secondary">{t('host.noImports')}</Typography>
          <Box sx={{ mt: 1 }}><InertValue value={IMPORT_COMMAND} /></Box>
        </Paper>
      )}

      {imports.length > 0 && (
        <Paper variant="outlined" sx={{ overflowX: 'auto' }}>
          <Table size="small" aria-label={t('host.imports')}>
            <TableHead>
              <TableRow sx={{ bgcolor: 'action.hover' }}>
                <TableCell sx={{ fontWeight: 600 }}>#</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>{t('host.started')}</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>{t('host.span')}</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>{t('host.eventCount')}</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>{t('host.findings')}</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {imports.map((item) => (
                <TableRow component={ConsoleTableRow} key={item.id} hover selected={selected === item.id} onClick={() => setSelected(item.id)}
                  sx={{ cursor: 'pointer' }}>
                  <TableCell sx={{ fontFamily: MONO_FONT, fontSize: '0.8rem' }}>{item.id}</TableCell>
                  <TableCell><Timestamp value={item.started_at} /></TableCell>
                  <TableCell>
                    <Timestamp value={item.span_first} />{' – '}<Timestamp value={item.span_last} />
                  </TableCell>
                  <TableCell>{Object.values(item.counts.events).reduce((sum, n) => sum + n, 0)}</TableCell>
                  <TableCell><KindCounts counts={item.findings_by_kind} /></TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
          <Stack direction="row" sx={{ p: 3, gap: 2, flexWrap: 'wrap', alignItems: 'center', justifyContent: 'flex-end' }}>
            <Typography variant="body2" color="text.secondary">
              {t('host.range', { from: offset + 1, to: offset + imports.length, total })}
            </Typography>
            <Button size="small" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}>
              {t('host.previous')}
            </Button>
            <Button size="small" disabled={offset + PAGE_SIZE >= total} onClick={() => setOffset(offset + PAGE_SIZE)}>
              {t('host.next')}
            </Button>
          </Stack>
        </Paper>
      )}

      {selected !== null && <ImportDetailPanel key={selected} id={selected} />}
      <HelpPanel />
    </Box>
  );
}

function HealthBanner({ health }: { health: HostHealth }) {
  const { t } = useTranslation();
  const severity = !health.available ? 'error' : health.reasons.length ? 'warning' : 'success';
  const detail = health.rules_detail ?? health.sigma_detail;
  return (
    <Alert severity={severity} sx={{ mb: 4 }}>
      <Stack direction="row" useFlexGap sx={{ gap: 1, flexWrap: 'wrap', alignItems: 'center' }}>
        <span>
          {health.available
            ? t('host.health.available', { running: health.running_rules, total: health.shipped_rules.length })
            : t('host.health.unavailable')}
        </span>
        {health.reasons.map((reason) => (
          <Chip key={reason} size="small" variant="outlined" label={t(`host.health.${reason}`)} />
        ))}
        {detail && <Chip size="small" variant="outlined" label={t(`host.detail.${detail}`)} />}
        <InertValue value={health.version} muted />
      </Stack>
    </Alert>
  );
}

function HelpPanel() {
  const { t } = useTranslation();
  return (
    <Paper variant="outlined" sx={{ p: 4, mt: 12 }}>
      <Typography variant="subtitle1" component="h2" sx={{ fontWeight: 600 }}>{t('host.help.title')}</Typography>
      <Typography variant="body2" color="text.secondary" sx={{ mb: 1 }}>{t('host.help.ownerOnly')}</Typography>
      <Stack sx={{ gap: 1 }}>
        {HELP_COMMANDS.map(({ key, command }) => (
          <Box key={key}>
            <Typography variant="body2">{t(`host.help.${key}`)}</Typography>
            {command && <InertValue value={command} />}
          </Box>
        ))}
        <Box>
          <Typography variant="body2">{t('host.help.import')}</Typography>
          <InertValue value={IMPORT_COMMAND} />
        </Box>
      </Stack>
      <Typography variant="caption" color="text.secondary" component="p" sx={{ mt: 1 }}>{t('host.help.privacy')}</Typography>
    </Paper>
  );
}

function KindCounts({ counts }: { counts: HostImportSummary['findings_by_kind'] }) {
  const { t } = useTranslation();
  const entries = Object.entries(counts).filter(([, n]) => (n ?? 0) > 0);
  if (entries.length === 0) return <Typography variant="body2" color="text.secondary">{t('host.none')}</Typography>;
  return (
    <Stack direction="row" useFlexGap sx={{ gap: 0.5, flexWrap: 'wrap' }}>
      {entries.map(([kind, n]) => <Chip key={kind} size="small" variant="outlined" label={`${t(`soc.kind.${kind}`)} · ${n}`} />)}
    </Stack>
  );
}

function ImportDetailPanel({ id }: { id: number }) {
  const { t } = useTranslation();
  const [detail, setDetail] = useState<HostImportDetail | null>(null);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    let cancelled = false;
    getHostImport(id).then((d) => { if (!cancelled) setDetail(d); }).catch(() => { if (!cancelled) setFailed(true); });
    return () => { cancelled = true; };
  }, [id]);

  if (failed) return <Alert severity="error" sx={{ mt: 2 }}>{t('error.requestFailed')}</Alert>;
  const { severity, status } = detailStatus(detail);
  return (
    <Box sx={{ mt: 8 }}>
      <ScanSurface status={status} variant="radar" icon={<DetailIcon />} title={t('host.importTitle', { id })}
        statusLabel={severity ? t('scan.highestSeverity', { severity: t(`soc.severity.${severity}`) }) : undefined} />
      {detail && <ImportDetail detail={detail} />}
    </Box>
  );
}

function ImportDetail({ detail }: { detail: HostImportDetail }) {
  const { t } = useTranslation();
  return (
    <Paper variant="outlined" sx={{ mt: 3, p: { xs: 4, sm: 5 }, overflowWrap: 'anywhere' }}>
      <Stack direction="row" useFlexGap sx={{ gap: 2, flexWrap: 'wrap', mb: 1 }}>
        <Field label={t('host.started')}><Timestamp value={detail.started_at} /></Field>
        <Field label={t('host.span')}>
          <Timestamp value={detail.span_first} />{' – '}<Timestamp value={detail.span_last} />
        </Field>
        <Field label={t('host.engineVersion')}><InertValue value={detail.engine_version} /></Field>
      </Stack>
      <CoveragePanel coverage={detail.coverage} />
      <Typography variant="subtitle2" component="h3" sx={{ mt: 2 }}>{t('host.files')}</Typography>
      <Stack sx={{ gap: 0.5, mb: 1 }}>
        {detail.files.map((file, index) => (
          <Box key={`${index}:${file.sha256}`} sx={{ fontSize: '0.875rem' }}>
            {t('host.fileEvents', { n: file.events })} · <InertValue value={`sha256:${file.sha256.slice(0, 16)}…`} muted />
          </Box>
        ))}
      </Stack>
      <Divider sx={{ my: 2 }} />
      {detail.findings.length === 0 && <Typography variant="body2" color="text.secondary">{t('host.noFindings')}</Typography>}
      <Stack sx={{ gap: 2 }}>
        {detail.findings.map((finding) => <FindingCard key={finding.id} finding={finding} />)}
      </Stack>
    </Paper>
  );
}

function CoveragePanel({ coverage }: { coverage: HostCoverage }) {
  const { t } = useTranslation();
  // Rules that did not ship are not part of the engine, so they are not listed as gaps here.
  const rules = Object.entries(coverage.detections ?? {}).flatMap(([id, state]) => (state === 'inactive' ? [] : [{ id, state }]));
  return (
    <Box sx={{ mt: 1 }}>
      <Typography variant="subtitle2" component="h3">{t('host.coverage')}</Typography>
      <Typography variant="caption" color="text.secondary" component="p" sx={{ mb: 0.5 }}>{t('host.coverageNote')}</Typography>
      <Stack direction="row" useFlexGap sx={{ gap: 0.5, flexWrap: 'wrap' }}>
        {rules.map(({ id, state }) => {
          const sigma = id.startsWith('sigma:');
          const name = sigma ? t(`host.sigmaTitle.${id.slice(6)}`, { defaultValue: id }) : t(`host.detection.${id}`);
          return (
            <Chip key={id} size="small" color={STATE_COLOR[state]} variant={state === 'visible' ? 'filled' : 'outlined'}
              label={`${sigma ? 'Sigma' : id} · ${name} · ${t(`host.state.${state}`)}`} />
          );
        })}
      </Stack>
    </Box>
  );
}

function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <Box>
      <Typography variant="caption" color="text.secondary" component="div">{label}</Typography>
      <Box sx={{ fontSize: '0.875rem' }}>{children}</Box>
    </Box>
  );
}

function FindingCard({ finding }: { finding: HostFinding }) {
  const { t } = useTranslation();
  return (
    <Paper variant="outlined" sx={{ p: 4, overflowWrap: 'anywhere' }}>
      <Stack direction="row" useFlexGap sx={{ gap: 1, flexWrap: 'wrap', alignItems: 'center', mb: 1.5 }}>
        <Typography variant="subtitle1" component="h3" sx={{ fontWeight: 600 }}>{t(`soc.kind.${finding.kind}`)}</Typography>
        <SeverityChip severity={finding.severity} />
        <Chip size="small" variant="outlined" label={t(`soc.confidence.${finding.confidence}`)} />
        {finding.detection && finding.detection !== 'sigma' && <Chip size="small" label={finding.detection} />}
        {finding.rule_validation === 'unvalidated_on_samples' && (
          <Chip size="small" color="warning" variant="outlined" label={t('host.unvalidated')} />
        )}
        <Box sx={{ flexGrow: 1 }} />
        {finding.incident_id !== null ? (
          <Button size="small" variant="outlined" onClick={() => openIncident(finding.incident_id as number)}>
            {t('host.openIncident', { id: finding.incident_id })}
          </Button>
        ) : (
          <Typography variant="caption" color="text.secondary">{t('host.noIncident')}</Typography>
        )}
      </Stack>

      <Stack direction="row" useFlexGap sx={{ gap: 0.5, flexWrap: 'wrap', mb: 1.5 }}>
        {finding.reasons.map((code) => <Chip key={code} size="small" variant="outlined" label={t(`host.reason.${code}`)} />)}
      </Stack>

      {finding.sigma && <SigmaLine rule={finding.sigma} />}

      <Stack direction="row" useFlexGap sx={{ gap: 3, flexWrap: 'wrap', mb: 1.5 }}>
        <Field label={t('host.window')}>
          <Timestamp value={finding.window.start} />{' – '}<Timestamp value={finding.window.end} />
        </Field>
        <Field label={t('host.events')}>
          {Object.entries(finding.event_counts ?? {}).map(([event, n]) => (
            <Box key={event}><InertValue value={`${event} × ${n}`} /></Box>
          ))}
        </Field>
        <Field label={t('host.device')}>{finding.host_ref ? <InertValue value={finding.host_ref} /> : '—'}</Field>
        {finding.account_ref && <Field label={t('host.account')}><InertValue value={finding.account_ref} /></Field>}
        {finding.source_locality && (
          <Field label={t('host.sourceLocality')}>{t(`host.locality.${finding.source_locality}`)}</Field>
        )}
        {finding.parent && finding.child && (
          <Field label={t('host.processes')}><InertValue value={`${finding.parent} → ${finding.child}`} /></Field>
        )}
        {finding.record_ids && finding.record_ids.length > 0 && (
          <Field label={t('host.recordIds')}><InertValue value={finding.record_ids.join(', ')} /></Field>
        )}
      </Stack>

      {finding.attack.length > 0 && (
        <>
          <Typography variant="subtitle2" component="h4" sx={{ mt: 1 }}>ATT&CK</Typography>
          <Stack direction="row" useFlexGap sx={{ gap: 0.5, flexWrap: 'wrap' }}>
            {finding.attack.map((a) => (
              <Chip key={a.technique_id} size="small" variant="outlined"
                label={a.name ? `${a.technique_id} · ${a.name}` : a.technique_id} />
            ))}
          </Stack>
        </>
      )}
    </Paper>
  );
}

/** Author, licence and source of the matched rule, shown with every Sigma match (DRL 1.1). */
function SigmaLine({ rule }: { rule: SigmaAttribution }) {
  const { t } = useTranslation();
  return (
    <Box sx={{ fontSize: '0.875rem', mb: 1.5 }}>
      {t('host.sigmaRule')}: <bdi>{rule.title}</bdi>
      {rule.author && <>{' · '}{t('host.sigmaAuthor')}: <bdi>{rule.author}</bdi></>}
      {' · '}{t('host.sigmaLicence')}: <bdi>{rule.licence}</bdi>
      {' · '}
      {rule.link.startsWith(SIGMA_LINK_PREFIX) ? (
        <Link href={rule.link} target="_blank" rel="noopener noreferrer">{t('host.sigmaSource')}</Link>
      ) : (
        <InertValue value={rule.link} />
      )}
    </Box>
  );
}
