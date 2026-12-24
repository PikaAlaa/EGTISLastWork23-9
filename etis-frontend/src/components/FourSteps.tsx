import { Box, Stack, Typography } from '@mui/material';
import { useTranslation } from 'react-i18next';
import { fourStepStatus } from '../api/fourSteps';
import type { AnalyzeResponse } from '../api/types';

/** Which phishing steps this result covered. Explanation only: never changes LOW / MEDIUM / HIGH. */
export function FourSteps({ result }: { result: AnalyzeResponse }) {
  const { t, i18n } = useTranslation();
  const status = fourStepStatus(result);
  const items = (result.requested_details ?? []).map(code => t(`fourSteps.details.${code}`, { defaultValue: code }))
    .join(i18n.language.startsWith('ar') ? '، ' : ', ');
  return (
    <Box component="section" aria-labelledby="four-steps-heading" sx={{ mt: 5 }}>
      <Typography id="four-steps-heading" variant="h6" component="h3">{t('fourSteps.heading')}</Typography>
      <Typography variant="body2" color="text.secondary" sx={{ mb: 1 }}>{t('fourSteps.note')}</Typography>
      <Stack component="ul" spacing={1} sx={{ paddingInlineStart: 0, listStyle: 'none', m: 0 }}>
        {status.map((value, index) => (
          <Box component="li" key={index}>
            <Typography component="span">{t(`fourSteps.step${index + 1}`)}: </Typography>
            <Typography component="span" sx={{ fontWeight: 700 }}>{t(`fourSteps.${value}`)}</Typography>
            {index === 0 && value === 'warning' && <Typography variant="body2">{t('fourSteps.asksFor', { items })}</Typography>}
          </Box>
        ))}
      </Stack>
      <Typography variant="body2" color="text.secondary" sx={{ mt: 1 }}>{t('fourSteps.useExtension')}</Typography>
    </Box>
  );
}
