import { useId } from 'react';

/**
 * Carved hieroglyph wall: a decorative background of security hieroglyphs
 * (Eye of Horus = monitoring, ankh-key = encryption, scarab shield = protection,
 * cartouche lock = access control, djed = integrity, maat feather = verification,
 * shield = defence, was sceptre = authority). `tone="dark"` for lapis panels,
 * `tone="light"` (drifting, with a gold light sweep) for the cream page.
 * Purely decorative: aria-hidden, no pointer events, behind the content.
 */
export function HieroglyphWall({ tone = 'dark', drift = false }: { tone?: 'dark' | 'light'; drift?: boolean }) {
  const id = useId().replace(/[^a-zA-Z0-9]/g, '') + '-';
  return (
    <div className={`etis-wall etis-wall--${tone}`} aria-hidden="true">
      <svg className="etis-wall__svg" width="100%" height="100%" preserveAspectRatio="none" focusable="false">
        <defs>
<symbol id={`${id}hg-eye`} viewBox="0 0 48 48"><path d="M4 22 Q24 8 44 22 Q24 32 4 22 Z"/><circle cx="24" cy="21" r="5"/><path d="M6 12 Q24 2 42 12"/><path d="M20 30 L16 43"/><path d="M27 30 Q33 41 40 37 Q43 33 38 32"/></symbol>
<symbol id={`${id}hg-ankhkey`} viewBox="0 0 48 48"><ellipse cx="24" cy="12" rx="7" ry="9"/><path d="M24 21 V46 M12 25 H36 M24 37 H32 M24 42 H30"/></symbol>
<symbol id={`${id}hg-scarab`} viewBox="0 0 48 48"><path d="M24 3 L42 9 V24 C42 35 34 42 24 46 C14 42 6 35 6 24 V9 Z"/><ellipse cx="24" cy="27" rx="7" ry="9"/><circle cx="24" cy="15" r="3"/><path d="M24 18 V36 M17 22 L11 19 M31 22 L37 19 M17 32 L12 36 M31 32 L36 36"/></symbol>
<symbol id={`${id}hg-djed`} viewBox="0 0 48 48"><path d="M18 44 V12 M30 44 V12 M13 8 H35 M13 14 H35 M13 20 H35 M13 26 H35 M11 44 H37"/></symbol>
<symbol id={`${id}hg-feather`} viewBox="0 0 48 48"><path d="M22 46 V8 Q38 12 34 30 Q30 41 22 43"/><path d="M22 16 L31 14 M22 23 L33 22 M22 30 L32 30 M22 37 L29 38"/></symbol>
<symbol id={`${id}hg-lock`} viewBox="0 0 48 48"><rect x="10" y="3" width="28" height="38" rx="14"/><path d="M8 45 H40"/><rect x="17" y="21" width="14" height="11" rx="2"/><path d="M19 21 V17 Q24 10 29 17 V21 M24 25 V28"/></symbol>
<symbol id={`${id}hg-shield`} viewBox="0 0 48 48"><path d="M24 3 L41 10 V24 C41 35 33 42 24 46 C15 42 7 35 7 24 V10 Z"/><path d="M15 25 L22 32 L34 18"/></symbol>
<symbol id={`${id}hg-was`} viewBox="0 0 48 48"><path d="M20 46 V12 L16 6 Q24 3 30 10 L24 12 M20 46 L16 42 M20 46 L24 42"/><path d="M28 30 L40 24 M28 34 L40 30"/></symbol>
<pattern id={`${id}wall`} width="220" height="296" patternUnits="userSpaceOnUse"><path d="M4 0 V296 M8 0 V296 M114 0 V296 M118 0 V296" className={`etis-wall__line`}/><path d="M8 74 H114 M8 148 H114 M8 222 H114" className={`etis-wall__line etis-wall__line--thin`}/><use href={`#${id}hg-eye`} x="31.4" y="19.4" width="46" height="46" className={`etis-wall__shadow`}/><use href={`#${id}hg-eye`} x="30" y="18" width="46" height="46" className={`etis-wall__glyph`}/><use href={`#${id}hg-ankhkey`} x="31.4" y="93.4" width="46" height="46" className={`etis-wall__shadow`}/><use href={`#${id}hg-ankhkey`} x="30" y="92" width="46" height="46" className={`etis-wall__glyph`}/><use href={`#${id}hg-scarab`} x="31.4" y="167.4" width="46" height="46" className={`etis-wall__shadow`}/><use href={`#${id}hg-scarab`} x="30" y="166" width="46" height="46" className={`etis-wall__glyph`}/><use href={`#${id}hg-lock`} x="31.4" y="241.4" width="46" height="46" className={`etis-wall__shadow`}/><use href={`#${id}hg-lock`} x="30" y="240" width="46" height="46" className={`etis-wall__glyph`}/><use href={`#${id}hg-djed`} x="141.4" y="56.4" width="46" height="46" className={`etis-wall__shadow`}/><use href={`#${id}hg-djed`} x="140" y="55" width="46" height="46" className={`etis-wall__glyph`}/><use href={`#${id}hg-feather`} x="141.4" y="130.4" width="46" height="46" className={`etis-wall__shadow`}/><use href={`#${id}hg-feather`} x="140" y="129" width="46" height="46" className={`etis-wall__glyph`}/><use href={`#${id}hg-shield`} x="141.4" y="204.4" width="46" height="46" className={`etis-wall__shadow`}/><use href={`#${id}hg-shield`} x="140" y="203" width="46" height="46" className={`etis-wall__glyph`}/><use href={`#${id}hg-was`} x="141.4" y="278.4" width="46" height="46" className={`etis-wall__shadow`}/><use href={`#${id}hg-was`} x="140" y="277" width="46" height="46" className={`etis-wall__glyph`}/></pattern></defs>
        <g className={drift ? 'etis-wall__drift' : undefined}>
          <rect x="0" y="0" width="100%" height="4000" fill={`url(#${id}wall)`} />
        </g>
      </svg>
      {drift && <div className="etis-wall__sweep" />}
    </div>
  );
}
