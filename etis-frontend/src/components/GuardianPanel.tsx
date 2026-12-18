import { Box } from '@mui/material';
import type { BotState } from './botState';
import { EtisBot } from './EtisBot';
import { HieroglyphWall } from './HieroglyphWall';

/** The guardian on its carved lapis wall; `danger` adds the red alarm pulse around the panel. */
export function GuardianPanel({ state, size, tip = false, compact = false }: {
  state: BotState; size: number; tip?: boolean; compact?: boolean;
}) {
  return (
    <Box className="etis-guardian-panel" data-state={state}
      sx={{ px: compact ? 3 : 4, pt: compact ? 4 : 6, pb: compact ? 2 : 4, display: 'flex', justifyContent: 'center',
        width: compact ? 'auto' : '100%', flexShrink: 0 }}>
      <HieroglyphWall tone="dark" />
      <EtisBot state={state} size={size} tip={tip} />
    </Box>
  );
}
