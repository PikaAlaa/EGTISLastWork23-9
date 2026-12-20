import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Accordion, AccordionDetails, AccordionSummary, Alert, Box, Button, Chip, CircularProgress, Link, Paper, Stack, Typography } from '@mui/material';
import ExpandMoreIcon from '@mui/icons-material/ExpandMore';
import { getEgyptLandscape } from '../api/client';
import type { EgyptLandscapeResponse } from '../api/types';

/** Egypt threat landscape (design egypt-threat-landscape-v1): sourced reference catalog, read-only. */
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
    <Box component="section" aria-labelledby="egypt-landscape-heading" sx={{ mb: 6 }}>
      <Typography id="egypt-landscape-heading" variant="h5" component="h2" gutterBottom>{t('egyptThreats.landscapeHeading')}</Typography>
      <Typography variant="body2" color="text.secondary" sx={{ mb: 2, maxWidth: '70ch' }}>{t('egyptThreats.landscapeIntro')}</Typography>
      {error && <Alert severity="error" action={<Button color="inherit" onClick={() => setRetry(r => r + 1)}>{t('common.retry')}</Button>}>{t('error.requestFailed')}</Alert>}
      {!data && !error && <CircularProgress size={24} aria-label={t('scan.loading')} />}
      {data && (
        <Paper variant="outlined">
          {data.entries.map(entry => (
            <Accordion key={entry.id} disableGutters elevation={0} square>
              <AccordionSummary expandIcon={<ExpandMoreIcon />} aria-controls={`${entry.id}-body`} id={`${entry.id}-head`}>
                <Stack spacing={0.5}>
                  <Typography component="span" sx={{ fontWeight: 600 }}>{ar ? entry.name_ar : entry.name_en}</Typography>
                  <Stack direction="row" useFlexGap spacing={1} sx={{ flexWrap: 'wrap' }}>
                    <Chip size="small" label={t(`egyptThreats.audienceValue.${entry.audience}`, { defaultValue: entry.audience })} />
                    {entry.channels.map(c => <Chip key={c} size="small" variant="outlined" label={t(`egyptThreats.channel.${c}`, { defaultValue: c })} />)}
                  </Stack>
                </Stack>
              </AccordionSummary>
              <AccordionDetails id={`${entry.id}-body`}>
                <Typography variant="subtitle2" component="h3">{t('egyptThreats.how')}</Typography>
                <Typography variant="body2" sx={{ mb: 2 }}>{ar ? entry.how_ar : entry.how_en}</Typography>
                <Typography variant="subtitle2" component="h3">{t('egyptThreats.signs')}</Typography>
                <Box component="ul" sx={{ mt: 0.5, mb: 2, paddingInlineStart: 3 }}>
                  {(ar ? entry.signs_ar : entry.signs_en).map(s => <Typography component="li" variant="body2" key={s}>{s}</Typography>)}
                </Box>
                <Typography variant="subtitle2" component="h3">{t('egyptThreats.advice')}</Typography>
                <Typography variant="body2" sx={{ mb: 2 }}>{ar ? entry.do_ar : entry.do_en}</Typography>
                <Typography variant="body2" sx={{ mb: 0.5 }}>
                  <Box component="span" sx={{ fontWeight: 600 }}>{t('egyptThreats.attack')}: </Box>
                  <Box component="span" dir="ltr">{entry.attack.join(', ')}</Box>
                </Typography>
                <Typography variant="body2" sx={{ mb: 2 }}>
                  <Box component="span" sx={{ fontWeight: 600 }}>{t('egyptThreats.checks')}: </Box>
                  {entry.etis_checks.map(c => t(`egyptThreats.check.${c}`, { defaultValue: c })).join('، ')}
                </Typography>
                <Typography variant="subtitle2" component="h3">{t('egyptThreats.sources')}</Typography>
                <Box component="ul" sx={{ mt: 0.5, mb: 0, paddingInlineStart: 3 }}>
                  {entry.sources.map(s => (
                    <Typography component="li" variant="body2" key={s.url}>
                      <Link href={s.url} target="_blank" rel="noopener noreferrer">{s.title}</Link>
                      {' — '}{s.publisher}, <Box component="span" dir="ltr">{s.date}</Box>
                    </Typography>
                  ))}
                </Box>
              </AccordionDetails>
            </Accordion>
          ))}
          {data.sources_checked && (
            <Typography variant="caption" color="text.secondary" component="p" sx={{ p: 2 }}>
              {t('egyptThreats.sourcesChecked', { date: data.catalog_version })}
            </Typography>
          )}
        </Paper>
      )}
    </Box>
  );
}
