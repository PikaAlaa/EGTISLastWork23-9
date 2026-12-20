import { useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Alert, Box, Button, Chip, Link, MenuItem, Paper, Stack, Table, TableBody, TableCell, TableHead, TableRow, TextField, Typography } from '@mui/material';
import { ApiError, checkGpsTrack } from '../api/client';
import type { GpsCheckResponse, GpsMode } from '../api/types';

const MODES: GpsMode[] = ['vehicle', 'ship', 'aircraft', 'walk'];
const MAX_BYTES = 5 * 1024 * 1024;
const STATUS_COLOR = { consistent: 'success', check_carefully: 'warning', do_not_trust: 'error', insufficient_data: 'default' } as const;

/** Software-only GPS track check (design gps-track-check-v1). Detection only: software cannot stop jamming or spoofing. */
export function GpsCheckPage() {
  const { t } = useTranslation();
  const [content, setContent] = useState('');
  const [mode, setMode] = useState<GpsMode>('vehicle');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<GpsCheckResponse | null>(null);
  const fileInput = useRef<HTMLInputElement>(null);

  async function onFile(file: File | undefined) {
    if (!file) return;
    if (file.size > MAX_BYTES) { setError('track_too_large'); return; }
    setError(null);
    setContent(await file.text());
  }

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    setBusy(true); setError(null); setResult(null);
    try {
      setResult(await checkGpsTrack({ content, mode }));
    } catch (err) {
      const detail = err instanceof ApiError ? (err.body as { detail?: unknown } | null)?.detail : undefined;
      setError(typeof detail === 'string' ? detail : 'requestFailed');
    } finally {
      setBusy(false);
    }
  }

  return (
    <Box>
      <Typography variant="h1" component="h1" gutterBottom>{t('nav.gps')}</Typography>
      <Typography variant="body2" color="text.secondary" sx={{ mb: 1, maxWidth: '75ch' }}>{t('gps.intro')}</Typography>
      <Alert severity="info" sx={{ mb: 3 }}>{t('gps.detectionOnly')}</Alert>

      <Paper variant="outlined" component="form" onSubmit={submit} sx={{ p: 3, mb: 4 }}>
        <Stack spacing={2}>
          <input ref={fileInput} hidden type="file" accept=".gpx,.nmea,.txt,.csv,.log" onChange={e => onFile(e.target.files?.[0])} />
          <Button variant="outlined" onClick={() => fileInput.current?.click()} sx={{ alignSelf: 'flex-start' }}>
            {t('gps.chooseFile')}
          </Button>
          <TextField label={t('gps.trackLabel')} helperText={t('gps.trackHelp')} multiline minRows={6} maxRows={14}
            value={content} onChange={e => setContent(e.target.value)} slotProps={{ htmlInput: { dir: 'ltr', spellCheck: false } }} />
          <TextField select label={t('gps.mode')} value={mode} onChange={e => setMode(e.target.value as GpsMode)} sx={{ maxWidth: 260 }}>
            {MODES.map(m => <MenuItem key={m} value={m}>{t(`gps.modes.${m}`)}</MenuItem>)}
          </TextField>
          <Button type="submit" variant="contained" disabled={busy || !content.trim()} sx={{ alignSelf: 'flex-start' }}>{t('gps.submit')}</Button>
        </Stack>
      </Paper>

      {error && <Alert severity="error" sx={{ mb: 3 }}>{t(`gps.errors.${error}`, { defaultValue: t('error.requestFailed') })}</Alert>}

      {result && (
        <Box component="section" aria-labelledby="gps-result-heading">
          <Typography id="gps-result-heading" variant="h5" component="h2" gutterBottom>{t('gps.resultHeading')}</Typography>
          <Stack direction="row" useFlexGap spacing={1} sx={{ flexWrap: 'wrap', mb: 2, alignItems: 'center' }}>
            <Chip color={STATUS_COLOR[result.status]} label={t(`gps.status.${result.status}`)} />
            <Typography variant="body2">{t('gps.fixCount', { count: result.fixes, timed: result.timed_fixes })}</Typography>
            {result.receiver_invalid_fixes > 0 && <Typography variant="body2">{t('gps.invalidFixes', { count: result.receiver_invalid_fixes })}</Typography>}
          </Stack>
          {result.known_interference_areas.map(area => (
            <Alert key={area} severity="warning" sx={{ mb: 2 }}>
              {t(`gps.areas.${area}`)} <Link href="/threats">{t('gps.seeLandscape')}</Link>
            </Alert>
          ))}
          {result.findings.length > 0 ? (
            <Paper variant="outlined" sx={{ overflowX: 'auto' }}>
              <Table size="small">
                <TableHead>
                  <TableRow>
                    <TableCell sx={{ fontWeight: 600 }}>{t('gps.finding')}</TableCell>
                    <TableCell sx={{ fontWeight: 600 }}>{t('gps.fixIndex')}</TableCell>
                    <TableCell sx={{ fontWeight: 600 }}>{t('gps.detail')}</TableCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {result.findings.map((f, i) => {
                    const { code, fix_index, ...detail } = f;
                    return (
                      <TableRow key={`${code}-${fix_index}-${i}`}>
                        <TableCell>{t(`gps.codes.${code}`, { defaultValue: code })}</TableCell>
                        <TableCell dir="ltr">{fix_index}</TableCell>
                        <TableCell dir="ltr" sx={{ fontFamily: "'IBM Plex Mono', monospace", fontSize: '0.8rem' }}>
                          {Object.entries(detail).map(([k, v]) => `${k}=${v}`).join(' · ')}
                        </TableCell>
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
            </Paper>
          ) : (
            <Typography variant="body2" color="text.secondary">{t('gps.noFindings')}</Typography>
          )}
        </Box>
      )}
    </Box>
  );
}
