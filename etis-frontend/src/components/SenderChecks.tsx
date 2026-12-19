import { Box, Stack, Typography } from '@mui/material';
import { useTranslation } from 'react-i18next';
import type { SenderCheck } from '../api/types';

/** Explanation-only sender checks under the verdict. They never change LOW / MEDIUM / HIGH. */
export function SenderChecks({ checks }: { checks: SenderCheck[] }) {
  const { t } = useTranslation();
  const label = (check: SenderCheck) => check.code === 'links_match_official_domain'
    ? (check.brands?.length ? t('senderChecks.links_match_official_domain', { brands: check.brands.join('، ') }) : t('senderChecks.links_match_official_domain_nobrand'))
    : t(`senderChecks.${check.code}`, { defaultValue: check.code });
  return (
    <Box component="section" aria-labelledby="sender-checks-heading" sx={{ mt: 5 }}>
      <Typography id="sender-checks-heading" variant="h6" component="h3">{t('senderChecks.heading')}</Typography>
      <Typography variant="body2" color="text.secondary" sx={{ mb: 1 }}>{t('senderChecks.note')}</Typography>
      <Stack component="ul" spacing={1} sx={{ paddingInlineStart: 0, listStyle: 'none', m: 0 }}>
        {checks.map(check => (
          <Box component="li" key={check.code} sx={{ display: 'flex', gap: 1.5, alignItems: 'flex-start' }}>
            <Box aria-hidden="true" sx={{ flexShrink: 0, mt: '7px', width: 10, height: 10, borderRadius: '50%',
              bgcolor: check.tone === 'reassuring' ? 'success.main' : 'warning.main' }} />
            <Typography component="span">
              {label(check)}
            </Typography>
          </Box>
        ))}
      </Stack>
    </Box>
  );
}
