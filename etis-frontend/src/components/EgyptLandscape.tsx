import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Alert, Box, Button, Chip, CircularProgress, Link, Paper, Table, TableBody, TableCell, TableHead, TableRow, Typography } from '@mui/material';
import { getEgyptLandscape } from '../api/client';
import type { EgyptLandscapeResponse, EgyptThreatEntry } from '../api/types';

const MONO = "'IBM Plex Mono', monospace";

function status(entry: EgyptThreatEntry): 'active' | 'after_import' | 'pending' | 'not_covered' {
  const kind = entry.detection.kind;
  if (kind === 'not_covered') return 'not_covered';
  if (kind === 'network_rule') return 'pending';
  if (kind === 'ioc') return 'after_import';
  return 'active';
}
const STATUS_COLOR = { active: 'success', after_import: 'info', pending: 'warning', not_covered: 'default' } as const;

/** Egypt detection pack (design egypt-threat-landscape-v1): one row per rule, read-only. */
export function EgyptLandscape() {
  const { t, i18n } = useTranslation();
  const ar = i18n.language === 'ar';
  const [data, setData] = useState<EgyptLandscapeResponse | null>(null);
  const [error, setError] = useState(false);
  const [retry, setRetry] = useState(0);

  useEffect(() => {
    let cancelled = false;
    setError(false);
    getEgyptLandscape().then(d => { if (!cancelled) setData(d); }).catch(() => { if (!cancelled) setError(true); });
    return () => { cancelled = true; };
  }, [retry]);

  return (
    <Box component="section" aria-labelledby="egypt-pack-heading" sx={{ mb: 6 }}>
      <Typography id="egypt-pack-heading" variant="h5" component="h2" gutterBottom>{t('egyptThreats.packHeading')}</Typography>
      <Typography variant="body2" color="text.secondary" sx={{ mb: 2, maxWidth: '80ch' }}>{t('egyptThreats.packIntro')}</Typography>
      {error && <Alert severity="error" action={<Button color="inherit" onClick={() => setRetry(r => r + 1)}>{t('common.retry')}</Button>}>{t('error.requestFailed')}</Alert>}
      {!data && !error && <CircularProgress size={24} aria-label={t('scan.loading')} />}
      {data && (
        <Paper variant="outlined" sx={{ overflowX: 'auto' }}>
          <Table size="small">
            <TableHead>
              <TableRow>
                {(['rule', 'threat', 'type', 'engine', 'logic', 'attack', 'iocs', 'status', 'sourcesShort'] as const).map(c => (
                  <TableCell key={c} sx={{ fontWeight: 600, whiteSpace: 'nowrap' }}>{t(`egyptThreats.${c}`)}</TableCell>))}
              </TableRow>
            </TableHead>
            <TableBody>
              {data.entries.map(entry => {
                const s = status(entry);
                return (
                  <TableRow key={entry.id}>
                    <TableCell dir="ltr" sx={{ fontFamily: MONO, fontSize: '0.8rem', whiteSpace: 'nowrap' }}>{entry.rule_id}</TableCell>
                    <TableCell sx={{ minWidth: 200 }}>{ar ? entry.name_ar : entry.name_en}</TableCell>
                    <TableCell dir="ltr" sx={{ fontFamily: MONO, fontSize: '0.8rem', whiteSpace: 'nowrap' }}>{entry.detection.kind}</TableCell>
                    <TableCell dir="ltr" sx={{ fontFamily: MONO, fontSize: '0.8rem', minWidth: 160 }}>{entry.detection.engine}</TableCell>
                    <TableCell dir="ltr" sx={{ fontFamily: MONO, fontSize: '0.75rem', minWidth: 320 }}>{entry.detection.logic}</TableCell>
                    <TableCell dir="ltr" sx={{ fontFamily: MONO, fontSize: '0.8rem', whiteSpace: 'nowrap', minWidth: 110 }}>
                      {entry.attack.length ? entry.attack.map(id => <Box component="span" key={id} sx={{ display: 'block' }}>{id}</Box>) : '—'}
                    </TableCell>
                    <TableCell dir="ltr" sx={{ fontFamily: MONO }}>{entry.ioc_count}</TableCell>
                    <TableCell><Chip size="small" color={STATUS_COLOR[s]} label={t(`egyptThreats.statusValue.${s}`)} /></TableCell>
                    <TableCell sx={{ whiteSpace: 'nowrap' }}>
                      {entry.sources.map((src, i) => (
                        <Link key={src.url} href={src.url} target="_blank" rel="noopener noreferrer" sx={{ mr: 1 }}
                          aria-label={`[${i + 1}] ${src.publisher}: ${src.title}`}>[{i + 1}]</Link>))}
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
          <Typography variant="caption" color="text.secondary" component="p" dir="ltr" sx={{ p: 2 }}>
            {t('egyptThreats.packVersion', { catalog: data.catalog_version, iocs: data.ioc_pack_version })}
          </Typography>
        </Paper>
      )}
    </Box>
  );
}
