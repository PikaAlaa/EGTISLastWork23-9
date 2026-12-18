import { Box, Paper, Typography } from '@mui/material';
import { useTranslation } from 'react-i18next';
import type { BotState } from './botState';
import { GuardianSvg } from './GuardianSvg';

/**
 * ETIS guardian (docs/design/egyptian-redesign/): the console's pharaonic brand character.
 * It is not a chatbot: no input, no generated text. It only mirrors scan state and can
 * show one fixed tip per state from the mascot.tips.* i18n keys.
 * `size` is the width in px; the height follows the 300 x 380 drawing.
 */
export function EtisBot({ state = 'idle', size = 112, tip = false, decorative = false }: {
  state?: BotState; size?: number; tip?: boolean; decorative?: boolean;
}) {
  const { t } = useTranslation();
  const label = decorative ? undefined : t(`mascot.state.${state}`);
  return (
    <Box className="etis-bot" data-state={state} sx={{ gap: 1.5 }}>
      <GuardianSvg state={state} size={size} label={label} />
      {tip && (
        <Paper key={state} variant="outlined" className="etis-bot__tip" role="note"
          sx={{ px: 3, py: 2, maxWidth: 260, borderRadius: 3, bgcolor: 'background.paper' }}>
          <Typography variant="body2" color="text.secondary">{t(`mascot.tips.${state}`)}</Typography>
        </Paper>
      )}
    </Box>
  );
}
