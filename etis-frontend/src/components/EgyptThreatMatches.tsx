import { Box, Link, Stack, Typography } from '@mui/material';
import { useTranslation } from 'react-i18next';
import type { EgyptThreatMatch } from '../api/types';

/** Explanation-only: documented Egyptian scam methods the message resembles. Never changes the verdict. */
export function EgyptThreatMatches({ matches }: { matches: EgyptThreatMatch[] }) {
  const { t, i18n } = useTranslation();
  const ar = i18n.language === 'ar';
  return (
    <Box component="section" aria-labelledby="egypt-threats-heading" sx={{ mt: 5 }}>
      <Typography id="egypt-threats-heading" variant="h6" component="h3">{t('egyptThreats.heading')}</Typography>
      <Typography variant="body2" color="text.secondary" sx={{ mb: 1 }}>{t('egyptThreats.note')}</Typography>
      <Stack component="ul" spacing={2} sx={{ paddingInlineStart: 0, listStyle: 'none', m: 0 }}>
        {matches.map(match => (
          <Box component="li" key={match.id} sx={{ borderInlineStart: 3, borderColor: 'warning.main', paddingInlineStart: 2 }}>
            <Typography component="p" sx={{ fontWeight: 600 }}>{ar ? match.name_ar : match.name_en}</Typography>
            <Typography component="p" variant="body2">
              <Box component="span" sx={{ fontWeight: 600 }}>{t('egyptThreats.advice')}: </Box>
              {ar ? match.do_ar : match.do_en}
            </Typography>
            <Typography component="p" variant="caption" color="text.secondary">
              <Link href={match.source_url} target="_blank" rel="noopener noreferrer">{t('egyptThreats.source')}</Link>
              {' · '}<Box component="span" dir="ltr">{t('egyptThreats.attack')}: {match.attack.join(', ')}</Box>
            </Typography>
          </Box>
        ))}
      </Stack>
    </Box>
  );
}
