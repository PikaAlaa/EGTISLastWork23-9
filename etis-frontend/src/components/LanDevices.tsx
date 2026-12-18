// "Devices (LAN)" view (design windows-agent-lan-v1 §5.3, §8, §10 step 8): the PCs paired with this server
// through the ETIS Windows agent. Devices appear only by their stored srv: pseudonym; this page never shows a
// computer name, user name, address or path. What an agent could not see is shown as "not visible", never as
// zero findings or "clean". The only action is revoking one device, after an explicit confirmation.
import { useEffect, useId, useState, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import {
  Alert,
  Box,
  Button,
  Chip,
  CircularProgress,
  Dialog,
  DialogActions,
  DialogContent,
  DialogContentText,
  DialogTitle,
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
import { getLanDevice, getLanDevices, revokeLanDevice } from '../api/client';
import type { DetectionStatus, LanDevice, LanDeviceDetail, SourceStatus } from '../api/deviceTypes';
import {
  AGENT_ENGINES, coverageSummary, displayStatus, engineView, hasQueueLoss, queueNotes, totalFindings,
  type DisplayStatus, type EngineView,
} from '../api/lanDevices';
import { EtisBot } from './EtisBot';
import { InertValue } from './InertValue';
import { SeverityChip, Timestamp } from './SocChips';
import { ConsoleTableRow } from './ConsoleTableRow';

const PAGE_SIZE = 50;

/** i18n keys may not contain dots: `malware.files` -> `malware_files`. */
const engineKey = (engine: string) => engine.replace(/\./g, '_');

function shortRef(ref: string): string {
  return ref.length > 16 ? `${ref.slice(0, 12)}…` : ref;
}

/** Navigate inside the single-page app (App listens to popstate). */
function openIncident(id: number) {
  history.pushState(null, '', `/incidents?id=${id}`);
  window.dispatchEvent(new PopStateEvent('popstate'));
}

export function LanDevices() {
  const { t } = useTranslation();
  const [devices, setDevices] = useState<LanDevice[]>([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(false);
  const [reload, setReload] = useState(0);
  const [selected, setSelected] = useState<number | null>(null);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(false);
    getLanDevices(PAGE_SIZE, offset)
      .then((response) => {
        if (cancelled) return;
        setDevices(response.items);
        setTotal(response.total);
      })
      .catch(() => { if (!cancelled) setError(true); })
      .finally(() => { if (!cancelled) setLoading(false); });
    return () => { cancelled = true; };
  }, [offset, reload]);

  return (
    <Box>
      <Typography color="text.secondary" sx={{ mb: 5 }}>{t('lan.intro')}</Typography>

      {loading && <CircularProgress size={24} aria-label={t('scan.loading')} />}
      {error && (
        <Alert severity="error" action={<Button color="inherit" onClick={() => setReload((r) => r + 1)}>{t('common.retry')}</Button>}>
          {t('error.requestFailed')}
        </Alert>
      )}

      {!loading && !error && devices.length === 0 && (
        <Paper variant="outlined" sx={{ p: 5 }}>
          <Stack direction={{ xs: 'column', sm: 'row' }} spacing={4} sx={{ alignItems: 'center' }}>
            <EtisBot state="idle" size={72} />
            <Typography variant="body2" color="text.secondary">{t('lan.empty')}</Typography>
          </Stack>
        </Paper>
      )}

      {devices.length > 0 && (
        <Paper variant="outlined" sx={{ overflowX: 'auto' }}>
          <Table size="small" aria-label={t('lan.listLabel')}>
            <TableHead>
              <TableRow sx={{ bgcolor: 'action.hover' }}>
                <TableCell sx={{ fontWeight: 600 }}>{t('lan.device')}</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>{t('lan.status')}</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>{t('lan.lastSeen')}</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>{t('lan.agentVersion')}</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>{t('lan.findings')}</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>{t('lan.openIncidents')}</TableCell>
                <TableCell sx={{ fontWeight: 600 }}>{t('lan.coverage')}</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {devices.map((device) => (
                <TableRow component={ConsoleTableRow} key={device.id} hover selected={selected === device.id}
                  onClick={() => setSelected(device.id)} sx={{ cursor: 'pointer' }}>
                  <TableCell>
                    <Stack spacing={0.5}>
                      <Box component="span" sx={{ whiteSpace: 'nowrap' }}><InertValue value={shortRef(device.device_ref)} /></Box>
                      {device.display_label && <InertValue value={device.display_label} muted />}
                    </Stack>
                  </TableCell>
                  <TableCell><StatusChip status={displayStatus(device)} /></TableCell>
                  <TableCell>{device.last_seen_at ? <Timestamp value={device.last_seen_at} /> : t('lan.never')}</TableCell>
                  <TableCell>{device.agent_version ? <InertValue value={device.agent_version} /> : '—'}</TableCell>
                  <TableCell><InertValue value={String(totalFindings(device))} /></TableCell>
                  <TableCell><InertValue value={String(device.open_incidents)} /></TableCell>
                  <TableCell><CoverageChip device={device} /></TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
          <Stack direction="row" sx={{ p: 3, gap: 2, flexWrap: 'wrap', alignItems: 'center', justifyContent: 'flex-end' }}>
            <Typography variant="body2" color="text.secondary">
              {t('devices.range', { from: offset + 1, to: offset + devices.length, total })}
            </Typography>
            <Button size="small" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}>
              {t('network.previous')}
            </Button>
            <Button size="small" disabled={offset + PAGE_SIZE >= total} onClick={() => setOffset(offset + PAGE_SIZE)}>
              {t('network.next')}
            </Button>
          </Stack>
        </Paper>
      )}

      {selected !== null && (
        <LanDevicePanel key={selected} id={selected} onChanged={() => setReload((r) => r + 1)} />
      )}
    </Box>
  );
}

function StatusChip({ status }: { status: DisplayStatus }) {
  const { t } = useTranslation();
  // The label is always shown, so the state never depends on colour alone.
  return <Chip size="small" variant={status === 'active' ? 'outlined' : 'filled'}
    color={status === 'revoked' ? 'default' : status === 'stale' ? 'warning' : 'success'}
    label={t(`lan.statusLabel.${status}`)} />;
}

function CoverageChip({ device }: { device: LanDevice }) {
  const { t } = useTranslation();
  const summary = coverageSummary(device.last_coverage);
  if (summary.kind === 'none') return <Chip size="small" variant="outlined" label={t('lan.noReport')} />;
  if (summary.kind === 'full') return <Chip size="small" variant="outlined" label={t('lan.noGaps')} />;
  return <Chip size="small" color="warning" label={t('lan.gaps', { count: summary.count })} />;
}

function LanDevicePanel({ id, onChanged }: { id: number; onChanged: () => void }) {
  const { t } = useTranslation();
  const [detail, setDetail] = useState<LanDeviceDetail | null>(null);
  const [failed, setFailed] = useState(false);
  const [version, setVersion] = useState(0);

  useEffect(() => {
    let cancelled = false;
    getLanDevice(id)
      .then((d) => { if (!cancelled) { setDetail(d); setFailed(false); } })
      .catch(() => { if (!cancelled) setFailed(true); });
    return () => { cancelled = true; };
  }, [id, version]);

  if (failed) return <Alert severity="error" sx={{ mt: 2 }}>{t('error.requestFailed')}</Alert>;
  if (!detail) return <CircularProgress size={24} sx={{ mt: 4 }} aria-label={t('scan.loading')} />;
  return <LanDeviceDetailView detail={detail} onRevoked={() => { setVersion((v) => v + 1); onChanged(); }} />;
}

function LanDeviceDetailView({ detail, onRevoked }: { detail: LanDeviceDetail; onRevoked: () => void }) {
  const { t } = useTranslation();
  const status = displayStatus(detail);
  const lastBatch = detail.batches[0];
  const notes = queueNotes(detail.last_coverage);
  const [confirm, setConfirm] = useState(false);
  const [busy, setBusy] = useState(false);
  const [outcome, setOutcome] = useState<'done' | 'failed' | null>(null);
  const titleId = useId();
  const bodyId = useId();

  async function revoke() {
    setBusy(true);
    try {
      await revokeLanDevice(detail.id);
      setOutcome('done');
      setConfirm(false);
      onRevoked();
    } catch {
      setOutcome('failed');
      setConfirm(false);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Paper variant="outlined" sx={{ mt: 6, p: { xs: 4, sm: 5 }, overflowWrap: 'anywhere' }}
      component="section" aria-labelledby={`${titleId}-heading`}>
      <Stack direction="row" sx={{ gap: 2, flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between' }}>
        <Typography id={`${titleId}-heading`} variant="h6" component="h2">
          {t('lan.deviceTitle')} <InertValue value={shortRef(detail.device_ref)} />
        </Typography>
        <Stack direction="row" sx={{ gap: 2, alignItems: 'center' }}>
          <StatusChip status={status} />
          {detail.status === 'active' && (
            <Button color="error" variant="outlined" size="small" onClick={() => { setOutcome(null); setConfirm(true); }}>
              {t('lan.revoke')}
            </Button>
          )}
        </Stack>
      </Stack>

      {outcome === 'done' && <Alert severity="success" sx={{ mt: 3 }}>{t('lan.revokeDone')}</Alert>}
      {outcome === 'failed' && <Alert severity="error" sx={{ mt: 3 }}>{t('lan.revokeFailed')}</Alert>}
      {status === 'stale' && detail.status === 'active' && (
        <Alert severity="warning" variant="outlined" sx={{ mt: 3 }}>{t('lan.staleNote')}</Alert>
      )}

      <Stack component="dl" spacing={1} sx={{ mt: 4, mb: 0 }}>
        <Fact label={t('lan.pairedAt')}><Timestamp value={detail.paired_at} /></Fact>
        <Fact label={t('lan.lastSeen')}>{detail.last_seen_at ? <Timestamp value={detail.last_seen_at} /> : t('lan.never')}</Fact>
        <Fact label={t('lan.agentVersion')}>{detail.agent_version ? <InertValue value={detail.agent_version} /> : '—'}</Fact>
        <Fact label={t('lan.noticeAccepted')}>{detail.notice_version_ack ? <InertValue value={detail.notice_version_ack} /> : '—'}</Fact>
        {detail.status === 'revoked' && (
          <Fact label={t('lan.revokedAt')}>
            <Timestamp value={detail.revoked_at} />
            {detail.revoked_reason && <> · <InertValue value={detail.revoked_reason} muted /></>}
          </Fact>
        )}
      </Stack>

      <Section title={t('lan.lastBatch')}>
        {lastBatch ? (
          <Typography variant="body2">
            <Timestamp value={lastBatch.received_at} />{' · '}
            {t('lan.batchLine', { accepted: lastBatch.accepted_findings, duplicates: lastBatch.duplicate_findings })}
          </Typography>
        ) : (
          <Typography variant="body2" color="text.secondary">{t('lan.noBatch')}</Typography>
        )}
      </Section>

      <Section title={t('lan.coverageHeading')}>
        <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>{t('lan.coverageNote')}</Typography>
        <Stack spacing={3}>
          {AGENT_ENGINES.map((engine) => <EngineCard key={engine} view={engineView(detail.last_coverage, engine)} />)}
        </Stack>
      </Section>

      <Section title={t('lan.queueHeading')}>
        {notes === null ? (
          <Typography variant="body2" color="text.secondary">{t('lan.queueNone')}</Typography>
        ) : (
          <Stack spacing={1}>
            {hasQueueLoss(notes) && (
              <Alert severity="warning" variant="outlined">
                {t('lan.queueLoss', { batches: notes.overflowBatches, findings: notes.overflowFindings })}
              </Alert>
            )}
            <Typography variant="body2">
              {t('lan.queueWaiting', { batches: notes.queuedBatches, findings: notes.queuedFindings })}
            </Typography>
            <Typography variant="body2" color="text.secondary">
              {t('lan.queueExpired', { findings: notes.expiredFindings, rejected: notes.rejectedBatches })}
            </Typography>
          </Stack>
        )}
      </Section>

      <Section title={t('lan.findingsHeading')}>
        {detail.findings.items.length === 0 ? (
          <Typography variant="body2" color="text.secondary">{t('lan.noFindings')}</Typography>
        ) : (
          <Paper variant="outlined" sx={{ overflowX: 'auto' }}>
            <Table size="small">
              <TableHead>
                <TableRow>
                  <TableCell sx={{ fontWeight: 600 }}>{t('devices.engine.heading')}</TableCell>
                  <TableCell sx={{ fontWeight: 600 }}>{t('incidents.kind')}</TableCell>
                  <TableCell sx={{ fontWeight: 600 }}>{t('incidents.severity')}</TableCell>
                  <TableCell sx={{ fontWeight: 600 }}>{t('lan.observed')}</TableCell>
                  <TableCell sx={{ fontWeight: 600 }}>{t('devices.incident')}</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {detail.findings.items.map((row) => (
                  <TableRow key={row.id}>
                    <TableCell>{t(`devices.engine.${engineKey(row.engine)}`, { defaultValue: row.engine })}</TableCell>
                    <TableCell>
                      {t(`soc.kind.${row.kind}`, { defaultValue: row.kind })}
                      {row.from_revoked_device && <Chip size="small" variant="outlined" sx={{ mt: 0.5, display: 'flex', width: 'fit-content' }} label={t('devices.revoked')} />}
                    </TableCell>
                    <TableCell><SeverityChip severity={row.severity} /></TableCell>
                    <TableCell><Timestamp value={row.observed_at} /></TableCell>
                    <TableCell>
                      {row.incident_id !== null
                        ? <Link component="button" onClick={() => openIncident(row.incident_id!)}>#{row.incident_id}</Link>
                        : '—'}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </Paper>
        )}
      </Section>

      <Dialog open={confirm} onClose={() => { if (!busy) setConfirm(false); }} aria-labelledby={titleId} aria-describedby={bodyId}>
        <DialogTitle id={titleId}>{t('lan.revokeTitle')}</DialogTitle>
        <DialogContent>
          <DialogContentText id={bodyId}>{t('lan.revokeBody')}</DialogContentText>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setConfirm(false)} disabled={busy} autoFocus>{t('lan.cancel')}</Button>
          <Button color="error" variant="contained" onClick={revoke} disabled={busy}>{t('lan.revokeConfirm')}</Button>
        </DialogActions>
      </Dialog>
    </Paper>
  );
}

function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <Stack direction="row" sx={{ gap: 2, flexWrap: 'wrap' }}>
      <Typography component="dt" variant="body2" color="text.secondary" sx={{ minWidth: 160 }}>{label}</Typography>
      <Typography component="dd" variant="body2" sx={{ m: 0 }}>{children}</Typography>
    </Stack>
  );
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <Box sx={{ mt: 6 }}>
      <Typography variant="subtitle1" component="h3" sx={{ fontWeight: 600, mb: 2 }}>{title}</Typography>
      {children}
    </Box>
  );
}

const SOURCE_LABEL: Record<SourceStatus, string> = {
  read: 'lan.sourceStatus.read',
  unreadable_or_absent: 'lan.sourceStatus.unreadable_or_absent',
  not_configured: 'lan.sourceStatus.not_configured',
};
const DETECTION_LABEL: Record<DetectionStatus, string> = {
  visible: 'lan.detectionStatus.visible',
  partial: 'lan.detectionStatus.partial',
  not_visible: 'lan.detectionStatus.not_visible',
  no_baseline: 'lan.detectionStatus.no_baseline',
  inactive: 'lan.detectionStatus.inactive',
};

function EngineCard({ view }: { view: EngineView }) {
  const { t } = useTranslation();
  const name = t(`devices.engine.${engineKey(view.engine)}`, { defaultValue: view.engine });
  return (
    <Paper variant="outlined" sx={{ p: 3 }}>
      <Typography variant="subtitle2" component="h4" sx={{ fontWeight: 600 }}>{name}</Typography>
      {!view.reported ? (
        <Typography variant="body2" color="text.secondary" sx={{ mt: 1 }}>{t('lan.notReported')}</Typography>
      ) : (
        <Stack spacing={2} sx={{ mt: 1 }}>
          {view.sources.length > 0 && (
            <ChipRow label={t('lan.sources')}>
              {view.sources.map(([key, source]) => (
                <Chip key={key} size="small" variant={source.status === 'read' ? 'outlined' : 'filled'}
                  color={source.status === 'read' ? 'default' : 'warning'}
                  label={<><InertValue value={key} muted /> · {source.status === 'read'
                    ? t(SOURCE_LABEL.read, { records: source.records })
                    : t(SOURCE_LABEL[source.status])}</>} />
              ))}
            </ChipRow>
          )}
          {view.detections.length > 0 && (
            <ChipRow label={t('lan.rules')}>
              {view.detections.map(([rule, state]) => (
                <Chip key={rule} size="small" variant={state === 'visible' ? 'outlined' : 'filled'}
                  color={state === 'not_visible' ? 'warning' : 'default'}
                  label={<><InertValue value={rule} muted /> · {t(DETECTION_LABEL[state])}</>} />
              ))}
            </ChipRow>
          )}
          {view.health.length > 0 && (
            <ChipRow label={t('lan.health')}>
              {view.health.map((code) => (
                <Chip key={code} size="small" variant="outlined" label={t(`lan.healthCode.${code}`, { defaultValue: code })} />
              ))}
            </ChipRow>
          )}
          {view.sources.length === 0 && view.detections.length === 0 && view.health.length === 0 && (
            <Typography variant="body2" color="text.secondary">{t('lan.nothingToReport')}</Typography>
          )}
        </Stack>
      )}
    </Paper>
  );
}

function ChipRow({ label, children }: { label: string; children: ReactNode }) {
  return (
    <Box>
      <Typography variant="caption" color="text.secondary" component="p" sx={{ mb: 0.5 }}>{label}</Typography>
      <Stack direction="row" useFlexGap sx={{ gap: 0.5, flexWrap: 'wrap' }}>{children}</Stack>
    </Box>
  );
}
