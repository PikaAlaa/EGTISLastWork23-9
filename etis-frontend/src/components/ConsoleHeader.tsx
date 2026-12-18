import { AppBar, Box, Button, IconButton, Stack, Tab, Tabs, Toolbar, Tooltip, Typography } from '@mui/material';
import { useTranslation } from 'react-i18next';
import { NAV, type PageKey } from '../navigation';
import DarkModeOutlinedIcon from '@mui/icons-material/DarkModeOutlined';
import LightModeOutlinedIcon from '@mui/icons-material/LightModeOutlined';
import TranslateIcon from '@mui/icons-material/Translate';
import { TOKENS, type ColorMode } from '../theme/tokens';

interface HeaderProps {
  mode: ColorMode;
  page: PageKey;
  onNavigate: (page: PageKey) => void;
  onToggleMode: () => void;
}

export function ConsoleHeader({ mode, page, onNavigate, onToggleMode }: HeaderProps) {
  const { t, i18n } = useTranslation();
  const isRtl = i18n.language === 'ar';
  return (
    <AppBar position="static" sx={{ bgcolor: TOKENS[mode].navy, color: TOKENS[mode].onNavy }}>
      <a className="etis-skip-link" href="#console-panel">{t('common.skipToContent')}</a>
      <Toolbar sx={{ gap: 2, flexWrap: 'wrap', py: 2 }}>
        <Stack direction="row" spacing={2} sx={{ alignItems: 'center', flexGrow: 1, minWidth: 0 }}>
          <span className="etis-cartouche" aria-hidden="true">
            <svg width="20" height="24" viewBox="0 0 26 30" aria-hidden="true" focusable="false">
              <path d="M13 1 L24 5 L24 14 C24 22 19 27 13 29 C7 27 2 22 2 14 L2 5 Z" fill="none" stroke="#D4AF37" strokeWidth="2" />
              <path d="M6 14 Q13 8 20 14 Q13 19 6 14 Z" fill="#2FA4A0" />
              <circle cx="13" cy="14" r="2.3" fill="#0E1A3A" />
            </svg>
            <span className="etis-cartouche__name" aria-hidden="true">ETIS</span>
          </span>
          <Box sx={{ minWidth: 0 }}>
            <Typography variant="h6" component="div" sx={{ lineHeight: 1.2 }}>{t('app.title')}</Typography>
            <Typography variant="caption" sx={{ color: TOKENS[mode].accentOnNavy, display: { xs: 'none', sm: 'block' } }}>{t('app.subtitle')}</Typography>
          </Box>
        </Stack>
        <Tooltip title={t(mode === 'light' ? 'app.darkTheme' : 'app.lightTheme')}>
          <IconButton color="inherit" onClick={onToggleMode}
            aria-label={t(mode === 'light' ? 'app.darkTheme' : 'app.lightTheme')}>
            {mode === 'light' ? <DarkModeOutlinedIcon /> : <LightModeOutlinedIcon />}
          </IconButton>
        </Tooltip>
        <Button color="inherit" lang={isRtl ? 'en' : 'ar'} startIcon={<TranslateIcon />} onClick={() => i18n.changeLanguage(isRtl ? 'en' : 'ar')}>
          {t('app.switchLanguage')}
        </Button>
      </Toolbar>
      <Box component="nav" aria-label={t('common.navigation')}>
        <Tabs value={page} onChange={(_, value: PageKey) => onNavigate(value)} variant="scrollable" scrollButtons="auto" allowScrollButtonsMobile
          aria-label={t('common.navigation')} textColor="inherit"
          sx={{ px: 2, '& .MuiTabs-indicator': { bgcolor: TOKENS[mode].accentOnNavy, height: 3, borderRadius: 3 } }}>
          {NAV.map(([key, Icon]) => <Tab key={key} id={`console-tab-${key}`} aria-controls={page === key ? 'console-panel' : undefined}
            value={key} icon={<Icon />} iconPosition="start" label={t(`nav.${key}`)} />)}
        </Tabs>
      </Box>
      <div className="etis-zig" aria-hidden="true" />
    </AppBar>
  );
}
