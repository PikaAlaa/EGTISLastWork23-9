import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Box, IconButton, Tooltip } from '@mui/material';
import ContentCopyIcon from '@mui/icons-material/ContentCopy';
import CheckIcon from '@mui/icons-material/Check';
import { copyText, type DefangType } from '../api/defang';
import { InertValue } from './InertValue';

/**
 * An indicator value (URL, domain, IP, e-mail, phone, hash) for people to read: always
 * de-fanged with `defang-v1` (docs/design/core-v2.md §4), inert, never a link, never fetched,
 * and left-to-right inside Arabic layouts. `InertValue` stays for non-indicator text.
 *
 * With `copyable`, a copy button copies the **de-fanged** value shown on screen (core-v2 §4.3),
 * and only when it is explicitly clicked. Nothing is copied on render, hover or selection.
 */
export function IndicatorValue({
  type,
  value,
  muted = false,
  copyable = false,
}: {
  type?: DefangType;
  value: string;
  muted?: boolean;
  copyable?: boolean;
}) {
  const { t } = useTranslation();
  const [state, setState] = useState<'idle' | 'copied' | 'failed'>('idle');
  const shown = copyText(type, value);

  async function copyDefanged() {
    try {
      await navigator.clipboard.writeText(shown);
      setState('copied');
    } catch {
      setState('failed');
    }
    window.setTimeout(() => setState('idle'), 2000);
  }

  return (
    <Box component="span" sx={{ display: 'inline-flex', alignItems: 'center', gap: 1, maxWidth: '100%' }}>
      <InertValue value={shown} muted={muted} />
      {copyable && (
        <Tooltip title={state === 'idle' ? t('indicatorValue.copyDefanged') : t(`indicatorValue.${state}`)}>
          <IconButton size="small" onClick={copyDefanged} aria-label={t('indicatorValue.copyDefanged')}
            sx={{ p: 0.5 }}>
            {state === 'copied' ? <CheckIcon fontSize="inherit" /> : <ContentCopyIcon fontSize="inherit" />}
          </IconButton>
        </Tooltip>
      )}
      {copyable && (
        <Box component="span" role="status" aria-live="polite"
          sx={{ position: 'absolute', width: '1px', height: '1px', m: '-1px', p: 0, border: 0, overflow: 'hidden',
            clip: 'rect(0 0 0 0)', whiteSpace: 'nowrap' }}>
          {state === 'idle' ? '' : t(`indicatorValue.${state}`)}
        </Box>
      )}
    </Box>
  );
}
