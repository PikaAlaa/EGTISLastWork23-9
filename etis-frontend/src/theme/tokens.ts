/**
 * ETIS console design tokens (docs/design/console-redesign-v1.md, recoloured by
 * docs/design/egyptian-redesign/: lapis and gold on papyrus cream).
 *
 * Lapis base, one accent (lapis in light, gold in dark), papyrus neutrals. Verdict colours
 * carry meaning only: LOW teal-green, MEDIUM amber, HIGH muted red.
 * `text` verdict values meet WCAG AA (>= 4.5:1) on both `surface` and
 * their own `tint`; `solid` values are for graphics (mascot body, rings).
 */
export type ColorMode = 'light' | 'dark';
export type VerdictKey = 'LOW' | 'MEDIUM' | 'HIGH';

export interface VerdictTone { text: string; solid: string; tint: string; border: string }

export interface ModeTokens {
  bg: string;
  surface: string;
  surface2: string;
  border: string;
  text: string;
  textMuted: string;
  navy: string;
  onNavy: string;
  accentOnNavy: string;
  accent: string;
  onAccent: string;
  accentSoft: string;
  incomplete: string;
  visor: string;
  eye: string;
  verdict: Record<VerdictKey, VerdictTone>;
}

export const TOKENS: Record<ColorMode, ModeTokens> = {
  // Egyptian redesign (docs/design/egyptian-redesign/): papyrus cream, lapis, gold, terracotta.
  // Every text pair was measured with the WCAG 2.x formula (README in that folder): all >= 4.5:1.
  light: {
    bg: '#F5EDDC',
    surface: '#FFFBF1',
    surface2: '#EFE3C4',
    border: '#D6C38F',
    text: '#1B2340',
    textMuted: '#594D2C',
    navy: '#0E1A3A',
    onNavy: '#F5EDDC',
    accentOnNavy: '#D4AF37',
    accent: '#1F3A8A',
    onAccent: '#FFFFFF',
    accentSoft: '#E4E9F7',
    incomplete: '#5E5A4C',
    visor: '#0E1A3A',
    eye: '#2FA4A0',
    verdict: {
      LOW: { text: '#1D6B4F', solid: '#2A8C6A', tint: '#E5F1E6', border: '#A9D3B5' },
      MEDIUM: { text: '#7F4A00', solid: '#C98A1B', tint: '#F8EBD2', border: '#E6C485' },
      HIGH: { text: '#9A3412', solid: '#B4532A', tint: '#F8E6DC', border: '#E3B39A' },
    },
  },
  dark: {
    bg: '#0A1230',
    surface: '#101C42',
    surface2: '#16244B',
    border: '#2A3A6B',
    text: '#F5EDDC',
    textMuted: '#C9D3EA',
    navy: '#0E1A3A',
    onNavy: '#F5EDDC',
    accentOnNavy: '#D4AF37',
    accent: '#D4AF37',
    onAccent: '#0E1A3A',
    accentSoft: '#2B2A1A',
    incomplete: '#A3AEC7',
    visor: '#0A1230',
    eye: '#2FA4A0',
    verdict: {
      LOW: { text: '#6FD3A8', solid: '#4DB98E', tint: '#12302F', border: '#2C6B57' },
      MEDIUM: { text: '#EBB65E', solid: '#E0A443', tint: '#30291A', border: '#6E5526' },
      HIGH: { text: '#F49A7A', solid: '#E2643A', tint: '#3A1E22', border: '#7A3A2E' },
    },
  },
};

/** Motion: three durations, two easings. Reduced motion turns movement into fades. */
export const MOTION = {
  fast: 150,
  base: 220,
  slow: 300,
  scanCycle: 2400,
  easeStandard: 'cubic-bezier(0.2, 0, 0, 1)',
  easeExit: 'cubic-bezier(0.4, 0, 1, 1)',
} as const;

/** Type scale in px (Marcellus for Latin headings, Cairo for Arabic + Latin body, IBM Plex Mono for data). */
export const TYPE_SCALE = { caption: 12, small: 13, body: 15, lead: 18, h3: 22, h2: 28, h1: 34 } as const;

/** 4 px spacing base; MUI spacing(1) = 4 px in the console theme. */
export const SPACE = [0, 4, 8, 12, 16, 24, 32, 48, 64] as const;

export const RADIUS = { sm: 8, md: 12, lg: 16 } as const;

/** CSS custom properties consumed by src/design/motion.css. */
export function cssVars(mode: ColorMode): Record<string, string> {
  const t = TOKENS[mode];
  return {
    '--etis-bg': t.bg,
    '--etis-surface': t.surface,
    '--etis-surface2': t.surface2,
    '--etis-border': t.border,
    '--etis-text': t.text,
    '--etis-muted': t.textMuted,
    '--etis-accent': t.accent,
    '--etis-accent-soft': t.accentSoft,
    '--etis-visor': t.visor,
    '--etis-eye': t.eye,
    '--etis-incomplete': t.incomplete,
    '--etis-low-text': t.verdict.LOW.text,
    '--etis-medium-text': t.verdict.MEDIUM.text,
    '--etis-high-text': t.verdict.HIGH.text,
    '--etis-low': t.verdict.LOW.solid,
    '--etis-low-tint': t.verdict.LOW.tint,
    '--etis-low-border': t.verdict.LOW.border,
    '--etis-medium': t.verdict.MEDIUM.solid,
    '--etis-medium-tint': t.verdict.MEDIUM.tint,
    '--etis-medium-border': t.verdict.MEDIUM.border,
    '--etis-high': t.verdict.HIGH.solid,
    '--etis-high-tint': t.verdict.HIGH.tint,
    '--etis-high-border': t.verdict.HIGH.border,
    '--etis-fast': `${MOTION.fast}ms`,
    '--etis-base': `${MOTION.base}ms`,
    '--etis-slow': `${MOTION.slow}ms`,
    '--etis-scan': `${MOTION.scanCycle}ms`,
    '--etis-ease': MOTION.easeStandard,
  };
}
