import { lazy, Suspense, useEffect, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { CacheProvider } from '@emotion/react';
import { ThemeProvider, CssBaseline, Box, CircularProgress, Container, useMediaQuery } from '@mui/material';
import type { ComponentType } from 'react';
import { ConsoleHeader } from './components/ConsoleHeader';
import { PageLoadBoundary } from './components/PageLoadBoundary';
import { HieroglyphWall } from './components/HieroglyphWall';
import { pageFromPath, type PageKey } from './navigation';
import { createConsoleTheme } from './theme/consoleTheme';
import type { ColorMode } from './theme/tokens';
import { createRtlCache, createLtrCache } from './theme/rtlCache';

const pages = {
  scan: lazy(() => import('./pages/ScanPage').then(m => ({ default: m.ScanPage }))),
  threats: lazy(() => import('./pages/ThreatFeedPage').then(m => ({ default: m.ThreatFeedPage }))),
  stats: lazy(() => import('./pages/StatsPage').then(m => ({ default: m.StatsPage }))),
  incidents: lazy(() => import('./pages/IncidentsPage').then(m => ({ default: m.IncidentsPage }))),
  files: lazy(() => import('./pages/FileScansPage').then(m => ({ default: m.FileScansPage }))),
  network: lazy(() => import('./pages/NetworkWindowsPage').then(m => ({ default: m.NetworkWindowsPage }))),
  host: lazy(() => import('./pages/HostImportsPage').then(m => ({ default: m.HostImportsPage }))),
  devices: lazy(() => import('./pages/DevicesPage').then(m => ({ default: m.DevicesPage }))),
  indicators: lazy(() => import('./pages/IndicatorsPage').then(m => ({ default: m.IndicatorsPage }))),
  attack: lazy(() => import('./pages/AttackPage').then(m => ({ default: m.AttackPage }))),
  gps: lazy(() => import('./pages/GpsCheckPage').then(m => ({ default: m.GpsCheckPage }))),
} satisfies Record<PageKey, ComponentType>;

const THEME_KEY = 'etis-console-theme';

function storedMode(): ColorMode | null {
  try {
    const mode = localStorage.getItem(THEME_KEY);
    return mode === 'light' || mode === 'dark' ? mode : null;
  } catch {
    return null;
  }
}

export default function App() {
  const { t, i18n } = useTranslation();
  const [activePage, setActivePage] = useState(pageFromPath);
  const Page = pages[activePage];
  const prefersDark = useMediaQuery('(prefers-color-scheme: dark)', { noSsr: true });
  const [override, setOverride] = useState(storedMode);
  const mode = override ?? (prefersDark ? 'dark' : 'light');

  useEffect(() => {
    const update = () => setActivePage(pageFromPath());
    window.addEventListener('popstate', update);
    return () => window.removeEventListener('popstate', update);
  }, []);

  const isRtl = i18n.language === 'ar';
  const direction = isRtl ? 'rtl' : 'ltr';

  const theme = useMemo(() => createConsoleTheme(mode, direction), [mode, direction]);
  const cache = useMemo(() => (isRtl ? createRtlCache() : createLtrCache()), [isRtl]);

  useEffect(() => {
    document.documentElement.dir = direction;
    document.documentElement.lang = i18n.language;
  }, [direction, i18n.language]);

  function navigate(page: PageKey) {
    history.pushState(null, '', '/' + page);
    setActivePage(page);
  }

  function toggleMode() {
    const next = mode === 'light' ? 'dark' : 'light';
    setOverride(next);
    try {
      localStorage.setItem(THEME_KEY, next);
    } catch {
      // Storage can be unavailable in a private browsing context.
    }
  }

  return (
    <CacheProvider value={cache}>
      <ThemeProvider theme={theme}>
        <CssBaseline />
        <div className="etis-page-bg" data-mode={mode}>
        <HieroglyphWall tone={mode === 'light' ? 'light' : 'dark'} drift />
        <ConsoleHeader page={activePage} mode={mode} onNavigate={navigate} onToggleMode={toggleMode} />
        <Container key={activePage} maxWidth="lg" component="main" className="etis-page-in"
          sx={{ px: { xs: 4, sm: 6 }, pt: { xs: 5, sm: 8 }, pb: 12 }}>
          <div role="tabpanel" id="console-panel" aria-labelledby={`console-tab-${activePage}`} tabIndex={0}>
            <PageLoadBoundary message={t('error.requestFailed')} retryLabel={t('common.retry')}>
              <Suspense fallback={
                <Box role="status" sx={{ display: 'flex', justifyContent: 'center', py: 8 }}>
                  <CircularProgress size={24} aria-label={t('common.loadingPage')} />
                </Box>}>
                <Page />
              </Suspense>
            </PageLoadBoundary>
          </div>
        </Container>
        </div>
      </ThemeProvider>
    </CacheProvider>
  );
}
