import { useId } from 'react';
import type { BotState } from './botState';

/**
 * ETIS guardian: the pharaonic robot of the Egyptian redesign (docs/design/egyptian-redesign/).
 * Striped nemes, uraeus gem, Eye-of-Horus visor, usekh collar, ankh core and a hologram base.
 * Eye colour and shape follow the scan state; danger adds red angry eyes, flare and rays.
 * Every SVG id is prefixed with a per-instance id so several guardians can share a page.
 * All motion is CSS (src/design/motion.css) and stops under reduced motion.
 */
const EYE = { idle: '#2FA4A0', scanning: '#D4AF37', safe: '#5CC49A', warning: '#E9A23B', danger: '#FF3B30' } as const;
const CALM_BROW = 'M114 111 Q128 104 141 110 M159 110 Q172 104 186 111';
const ANGRY_BROW = 'M111 105 L141 114 M159 114 L189 105';
const ANGRY_L = 'M113 116 L142 121 Q129 128 114 122 Z';
const ANGRY_R = 'M187 116 L158 121 Q171 128 186 122 Z';

function eyePaths(ry: number): [string, string] {
  const top = (121 - ry * 1.9).toFixed(1);
  const bottom = (121 + ry * 1.3).toFixed(1);
  return [`M114 121 Q128 ${top} 142 121 Q128 ${bottom} 114 121 Z`, `M158 121 Q172 ${top} 186 121 Q172 ${bottom} 158 121 Z`];
}

const OPEN: Record<Exclude<BotState, 'danger'>, number> = { idle: 6, scanning: 3, safe: 6, warning: 4.5 };

export function GuardianSvg({ state, size, label }: { state: BotState; size: number; label?: string }) {
  const id = useId().replace(/[^a-zA-Z0-9]/g, '') + '-';
  const eye = EYE[state];
  const danger = state === 'danger';
  const [eyeL, eyeR] = danger ? [ANGRY_L, ANGRY_R] : eyePaths(OPEN[state]);
  const brow = danger ? ANGRY_BROW : CALM_BROW;
  const rays = danger ? '1' : '0';
  const hot = danger ? '1' : '0';
  return (
    <svg className="etis-guardian" data-state={state} width={size} height={Math.round(size * 380 / 300)}
      viewBox="0 0 300 380" role={label ? 'img' : undefined} aria-label={label} aria-hidden={label ? undefined : true}
      focusable="false" style={{ overflow: 'visible' }}>

<defs>
<symbol id={`${id}hg-eye`} viewBox="0 0 48 48"><path d="M4 22 Q24 8 44 22 Q24 32 4 22 Z"/><circle cx="24" cy="21" r="5"/><path d="M6 12 Q24 2 42 12"/><path d="M20 30 L16 43"/><path d="M27 30 Q33 41 40 37 Q43 33 38 32"/></symbol>
<symbol id={`${id}hg-ankhkey`} viewBox="0 0 48 48"><ellipse cx="24" cy="12" rx="7" ry="9"/><path d="M24 21 V46 M12 25 H36 M24 37 H32 M24 42 H30"/></symbol>
<symbol id={`${id}hg-scarab`} viewBox="0 0 48 48"><path d="M24 3 L42 9 V24 C42 35 34 42 24 46 C14 42 6 35 6 24 V9 Z"/><ellipse cx="24" cy="27" rx="7" ry="9"/><circle cx="24" cy="15" r="3"/><path d="M24 18 V36 M17 22 L11 19 M31 22 L37 19 M17 32 L12 36 M31 32 L36 36"/></symbol>
<symbol id={`${id}hg-djed`} viewBox="0 0 48 48"><path d="M18 44 V12 M30 44 V12 M13 8 H35 M13 14 H35 M13 20 H35 M13 26 H35 M11 44 H37"/></symbol>
<symbol id={`${id}hg-feather`} viewBox="0 0 48 48"><path d="M22 46 V8 Q38 12 34 30 Q30 41 22 43"/><path d="M22 16 L31 14 M22 23 L33 22 M22 30 L32 30 M22 37 L29 38"/></symbol>
<symbol id={`${id}hg-lock`} viewBox="0 0 48 48"><rect x="10" y="3" width="28" height="38" rx="14"/><path d="M8 45 H40"/><rect x="17" y="21" width="14" height="11" rx="2"/><path d="M19 21 V17 Q24 10 29 17 V21 M24 25 V28"/></symbol>
<symbol id={`${id}hg-shield`} viewBox="0 0 48 48"><path d="M24 3 L41 10 V24 C41 35 33 42 24 46 C15 42 7 35 7 24 V10 Z"/><path d="M15 25 L22 32 L34 18"/></symbol>
<symbol id={`${id}hg-was`} viewBox="0 0 48 48"><path d="M20 46 V12 L16 6 Q24 3 30 10 L24 12 M20 46 L16 42 M20 46 L24 42"/><path d="M28 30 L40 24 M28 34 L40 30"/></symbol>

<linearGradient id={`${id}gdGold`} x1="0" y1="0" x2="1" y2="1"><stop offset="0" stopColor="#FFF1B8"/><stop offset=".22" stopColor="#E8C455"/><stop offset=".5" stopColor="#B8891F"/><stop offset=".72" stopColor="#F2D36B"/><stop offset="1" stopColor="#7A5410"/></linearGradient>
<linearGradient id={`${id}gdGoldV`} x1="0" y1="0" x2="0" y2="1"><stop offset="0" stopColor="#FFF3C4"/><stop offset=".35" stopColor="#E2B945"/><stop offset=".7" stopColor="#A8781A"/><stop offset="1" stopColor="#5E3F0A"/></linearGradient>
<linearGradient id={`${id}gdLapis`} x1="0" y1="0" x2="0" y2="1"><stop offset="0" stopColor="#3E63C9"/><stop offset=".5" stopColor="#1F3A8A"/><stop offset="1" stopColor="#0B1640"/></linearGradient>
<linearGradient id={`${id}gdCyl`} x1="0" y1="0" x2="1" y2="0"><stop offset="0" stopColor="#000" stopOpacity=".62"/><stop offset=".2" stopColor="#000" stopOpacity=".12"/><stop offset=".42" stopColor="#fff" stopOpacity=".16"/><stop offset=".6" stopColor="#000" stopOpacity="0"/><stop offset=".85" stopColor="#000" stopOpacity=".3"/><stop offset="1" stopColor="#000" stopOpacity=".7"/></linearGradient>
<linearGradient id={`${id}gdTopShade`} x1="0" y1="0" x2="0" y2="1"><stop offset="0" stopColor="#fff" stopOpacity=".18"/><stop offset=".55" stopColor="#000" stopOpacity="0"/><stop offset="1" stopColor="#000" stopOpacity=".45"/></linearGradient>
<radialGradient id={`${id}gdFace`} cx="38%" cy="28%" r="80%"><stop offset="0" stopColor="#FFFDF4"/><stop offset=".45" stopColor="#EBDDB8"/><stop offset=".8" stopColor="#C8B07A"/><stop offset="1" stopColor="#8E7540"/></radialGradient>
<linearGradient id={`${id}gdGlass`} x1="0" y1="0" x2="0" y2="1"><stop offset="0" stopColor="#25345E"/><stop offset=".5" stopColor="#070C22"/><stop offset="1" stopColor="#121D45"/></linearGradient>
<linearGradient id={`${id}gdMetal`} x1="0" y1="0" x2="1" y2="0"><stop offset="0" stopColor="#0A1030"/><stop offset=".45" stopColor="#3A4874"/><stop offset=".55" stopColor="#4C5C8C"/><stop offset="1" stopColor="#0A1030"/></linearGradient>
<linearGradient id={`${id}gdShineBand`} x1="0" y1="0" x2="1" y2="0"><stop offset="0" stopColor="#fff" stopOpacity="0"/><stop offset=".5" stopColor="#fff" stopOpacity=".55"/><stop offset="1" stopColor="#fff" stopOpacity="0"/></linearGradient>
<pattern id={`${id}gdStripes`} width="300" height="14" patternUnits="userSpaceOnUse"><rect width="300" height="14" fill={`url(#${id}gdLapis)`}/><rect y="0" width="300" height="6" fill="#D9B24A"/><rect y="0" width="300" height="1.6" fill="#FFF0B0" opacity=".8"/><rect y="5" width="300" height="1" fill="#5E3F0A" opacity=".7"/></pattern>
<filter id={`${id}gdGlow`} x="-80%" y="-80%" width="260%" height="260%"><feGaussianBlur stdDeviation="4" result="b"/><feMerge><feMergeNode in="b"/><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter>
<filter id={`${id}gdSoft`} x="-20%" y="-20%" width="140%" height="150%"><feDropShadow dx="0" dy="6" stdDeviation="6" floodColor="#000" floodOpacity=".55"/></filter>
<filter id={`${id}gdBlur`}><feGaussianBlur stdDeviation="6"/></filter>
<filter id={`${id}gdBlur2`}><feGaussianBlur stdDeviation="1.6"/></filter>
<radialGradient id={`${id}gdRayFade`} cx="150" cy="122" r="210" gradientUnits="userSpaceOnUse"><stop offset="0" stopColor="#fff"/><stop offset=".35" stopColor="#fff" stopOpacity=".6"/><stop offset="1" stopColor="#fff" stopOpacity="0"/></radialGradient>
<mask id={`${id}gdRayMask`} maskUnits="userSpaceOnUse" x="-150" y="-150" width="600" height="600"><rect x="-150" y="-150" width="600" height="600" fill={`url(#${id}gdRayFade)`}/></mask>
<linearGradient id={`${id}gdFlare`} x1="0" y1="0" x2="1" y2="0"><stop offset="0" stopColor="#fff" stopOpacity="0"/><stop offset=".5" stopColor="#fff"/><stop offset="1" stopColor="#fff" stopOpacity="0"/></linearGradient>
<clipPath id={`${id}gdHeadClip`}><path d="M84 116 Q84 38 150 32 Q216 38 216 116 L246 262 Q228 274 204 268 L198 176 L102 176 L96 268 Q72 274 54 262 Z"/></clipPath>
<clipPath id={`${id}gdVisorClip`}><rect x="106" y="100" width="88" height="40" rx="18"/></clipPath>
</defs>


<g opacity={`${rays}`} mask={`url(#${id}gdRayMask)`}><g className="gd-rays"><path d="M150 122 L389.0 100.4 L389.0 143.6 Z M150 122 L374.7 206.3 L356.0 245.1 Z M150 122 L315.9 295.4 L282.2 322.3 Z M150 122 L224.2 350.2 L182.2 359.8 Z M150 122 L117.8 359.8 L75.8 350.2 Z M150 122 L17.8 322.3 L-15.9 295.4 Z M150 122 L-56.0 245.1 L-74.7 206.3 Z M150 122 L-89.0 143.6 L-89.0 100.4 Z M150 122 L-74.7 37.7 L-56.0 -1.1 Z M150 122 L-15.9 -51.4 L17.8 -78.3 Z M150 122 L75.8 -106.2 L117.8 -115.8 Z M150 122 L182.2 -115.8 L224.2 -106.2 Z M150 122 L282.2 -78.3 L315.9 -51.4 Z M150 122 L356.0 -1.1 L374.7 37.7 Z" fill={`${eye}`} opacity=".5"/></g><circle className="gd-pulse" cx="150" cy="122" r="120" fill={`${eye}`} opacity=".25" filter={`url(#${id}gdBlur)`}/></g>


<ellipse className="gd-shadow" cx="150" cy="366" rx="104" ry="13" fill="#000" opacity=".55" filter={`url(#${id}gdBlur)`}/>
<ellipse cx="150" cy="360" rx="118" ry="17" fill="none" stroke={`${eye}`} strokeWidth="1.6" strokeDasharray="4 10" opacity=".55" className="gd-ring"/>
<ellipse cx="150" cy="360" rx="96" ry="12" fill="none" stroke="#D4AF37" strokeWidth="1.2" strokeDasharray="22 8 2 8" opacity=".6" className="gd-ring2"/>


<g stroke={`${eye}`} fill="none" strokeWidth="2.4" strokeLinecap="round" filter={`url(#${id}gdGlow)`}>
<use className="gd-rise" href={`#${id}hg-ankhkey`} x="30" y="240" width="22" height="22"/>
<use className="gd-rise d2" href={`#${id}hg-eye`} x="246" y="220" width="24" height="24"/>
<use className="gd-rise d3" href={`#${id}hg-shield`} x="258" y="290" width="20" height="20"/>
</g>

<g className="gd-float">

<g filter={`url(#${id}gdSoft)`}>
<path d="M66 372 L78 290 Q150 262 222 290 L234 372 Z" fill={`url(#${id}gdLapis)`}/>
<path d="M66 372 L78 290 Q150 262 222 290 L234 372 Z" fill={`url(#${id}gdCyl)`}/>
<path d="M78 290 Q150 262 222 290" fill="none" stroke={`url(#${id}gdGold)`} strokeWidth="3"/>
<path d="M120 300 L116 372 M180 300 L184 372" stroke="#0A1338" strokeWidth="2" opacity=".7"/>

<ellipse cx="74" cy="290" rx="34" ry="20" fill={`url(#${id}gdGoldV)`}/><ellipse cx="74" cy="290" rx="24" ry="12" fill={`url(#${id}gdLapis)`}/><ellipse cx="68" cy="284" rx="14" ry="4" fill="#fff" opacity=".25"/>
<ellipse cx="226" cy="290" rx="34" ry="20" fill={`url(#${id}gdGoldV)`}/><ellipse cx="226" cy="290" rx="24" ry="12" fill={`url(#${id}gdLapis)`}/><ellipse cx="220" cy="284" rx="14" ry="4" fill="#fff" opacity=".25"/>
</g>


<circle cx="150" cy="330" r="22" fill="#060B24" stroke={`url(#${id}gdGold)`} strokeWidth="3"/>
<circle className="gd-pulse" cx="150" cy="330" r="16" fill={`${eye}`} opacity=".35" filter={`url(#${id}gdGlow)`}/>
<g className="gd-pulse" stroke={`${eye}`} strokeWidth="3.2" fill="none" strokeLinecap="round" filter={`url(#${id}gdGlow)`}><ellipse cx="150" cy="321" rx="5" ry="6.5"/><path d="M150 327.5 V344 M141 331 H159"/></g>


<g filter={`url(#${id}gdSoft)`}>
<g clipPath={`url(#${id}gdHeadClip)`}>
<rect x="40" y="20" width="220" height="260" fill={`url(#${id}gdStripes)`}/>
<rect x="40" y="20" width="220" height="260" fill={`url(#${id}gdCyl)`}/>
<rect x="40" y="20" width="220" height="260" fill={`url(#${id}gdTopShade)`}/>
<rect className="gd-shine" x="100" y="20" width="60" height="260" fill={`url(#${id}gdShineBand)`} transform="skewX(-18)"/>
</g>
<path d="M84 116 Q84 38 150 32 Q216 38 216 116 L246 262 Q228 274 204 268 L198 176 L102 176 L96 268 Q72 274 54 262 Z" fill="none" stroke="#5E3F0A" strokeWidth="1.5" opacity=".8"/>
</g>


<rect x="128" y="186" width="44" height="66" rx="8" fill={`url(#${id}gdMetal)`}/>
<path d="M128 204 H172 M128 216 H172 M128 228 H172" stroke={`url(#${id}gdGold)`} strokeWidth="2.4"/>
<path d="M136 190 V250 M164 190 V250" stroke="#000" strokeWidth="1.4" opacity=".5"/>


<g filter={`url(#${id}gdSoft)`}>
<path d="M102 176 L92 280 Q104 290 122 282 L124 184 Z" fill={`url(#${id}gdStripes)`}/>
<path d="M102 176 L92 280 Q104 290 122 282 L124 184 Z" fill={`url(#${id}gdCyl)`}/>
<path d="M198 176 L208 280 Q196 290 178 282 L176 184 Z" fill={`url(#${id}gdStripes)`}/>
<path d="M198 176 L208 280 Q196 290 178 282 L176 184 Z" fill={`url(#${id}gdCyl)`}/>
</g>


<g fill="none" strokeLinecap="round" filter={`url(#${id}gdSoft)`}>
<path d="M98 246 A52 32 0 0 0 202 246" stroke={`url(#${id}gdGold)`} strokeWidth="7"/>
<path d="M90 248 A60 40 0 0 0 210 248" stroke="#2FA4A0" strokeWidth="7" strokeDasharray=".1 8.2"/>
<path d="M84 250 A66 48 0 0 0 216 250" stroke={`url(#${id}gdGold)`} strokeWidth="4"/>
<path d="M78 252 A72 55 0 0 0 222 252" stroke="#1F3A8A" strokeWidth="7" strokeDasharray=".1 8.2"/>
<path d="M73 254 A77 61 0 0 0 227 254" stroke="#B4532A" strokeWidth="6" strokeDasharray=".1 7.6"/>
<path d="M68 256 A82 67 0 0 0 232 256" stroke={`url(#${id}gdGold)`} strokeWidth="4"/>
</g>


<g filter={`url(#${id}gdSoft)`}>
<rect x="141" y="190" width="18" height="44" rx="6" fill={`url(#${id}gdGold)`}/>
<path d="M141 198 Q150 202 159 198 M141 206 Q150 210 159 206 M141 214 Q150 218 159 214 M141 222 Q150 226 159 222" stroke="#5E3F0A" strokeWidth="1.4" fill="none"/>
<rect x="143" y="191" width="3" height="40" rx="1.5" fill="#fff" opacity=".35"/>
</g>


<g filter={`url(#${id}gdSoft)`}>
<circle cx="99" cy="126" r="14" fill={`url(#${id}gdGold)`}/><circle cx="99" cy="126" r="8" fill={`url(#${id}gdLapis)`}/><circle cx="99" cy="126" r="3" fill={`${eye}`} className="gd-pulse"/>
<circle cx="201" cy="126" r="14" fill={`url(#${id}gdGold)`}/><circle cx="201" cy="126" r="8" fill={`url(#${id}gdLapis)`}/><circle cx="201" cy="126" r="3" fill={`${eye}`} className="gd-pulse"/>
</g>


<g filter={`url(#${id}gdSoft)`}>
<path d="M104 92 Q104 74 122 72 L178 72 Q196 74 196 92 L194 152 Q192 188 150 196 Q108 188 106 152 Z" fill={`url(#${id}gdFace)`}/>
<path d="M104 92 Q104 74 122 72 L178 72 Q196 74 196 92 L194 152 Q192 188 150 196 Q108 188 106 152 Z" fill="none" stroke="#7A5E2A" strokeWidth="1.2" opacity=".6"/>
<path d="M190 96 L188 154 Q186 180 160 192" fill="none" stroke={`${eye}`} strokeWidth="2" opacity=".35" filter={`url(#${id}gdBlur2)`}/>
<ellipse cx="128" cy="84" rx="20" ry="6" fill="#fff" opacity=".6" filter={`url(#${id}gdBlur2)`}/>

<path d="M114 144 Q118 168 140 182 M186 144 Q182 168 160 182" fill="none" stroke="#8E7540" strokeWidth="1" opacity=".7"/>
<path d="M118 150 H128 M117 155 H128 M118 160 H128 M172 150 H182 M172 155 H183 M172 160 H182" stroke="#5E4A22" strokeWidth="1.6" strokeLinecap="round"/>
<circle cx="112" cy="94" r="1.6" fill="#8E7540"/><circle cx="188" cy="94" r="1.6" fill="#8E7540"/>
</g>


<rect x="106" y="100" width="88" height="40" rx="18" fill={`url(#${id}gdGlass)`} stroke={`url(#${id}gdGold)`} strokeWidth="2.4"/>
<g clipPath={`url(#${id}gdVisorClip)`}>
<rect className="gd-scan" x="106" y="100" width="88" height="2" fill={`${eye}`} opacity=".8" filter={`url(#${id}gdBlur2)`}/>
<path d="M112 104 L150 104 L136 112 L110 112 Z" fill="#fff" opacity=".12"/>
</g>
<path d={`${brow}`} stroke={`url(#${id}gdGold)`} strokeWidth="2.6" fill="none" strokeLinecap="round"/>
<g className="gd-blink">
<g filter={`url(#${id}gdGlow)`}>
<path d={`${eyeL}`} fill={`${eye}`}/>
<path d={`${eyeR}`} fill={`${eye}`}/>
</g>
<g className="gd-pupil"><circle cx="128" cy="120" r="3.2" fill="#020617"/><circle cx="172" cy="120" r="3.2" fill="#020617"/><circle cx="129.2" cy="118.8" r="1" fill="#fff"/><circle cx="173.2" cy="118.8" r="1" fill="#fff"/></g>
<g opacity={`${hot}`} className="gd-flicker"><ellipse cx="128" cy="121" rx="7" ry="2.2" fill="#FFE9D6" filter={`url(#${id}gdBlur2)`}/><ellipse cx="172" cy="121" rx="7" ry="2.2" fill="#FFE9D6" filter={`url(#${id}gdBlur2)`}/></g>
</g>
<g opacity={`${hot}`}><g className="gd-flare"><rect x="40" y="120" width="120" height="2.4" fill={`url(#${id}gdFlare)`} filter={`url(#${id}gdBlur2)`}/><rect x="140" y="120" width="120" height="2.4" fill={`url(#${id}gdFlare)`} filter={`url(#${id}gdBlur2)`}/><rect x="40" y="119" width="220" height="4" fill={`${eye}`} opacity=".5" mask={`url(#${id}gdRayMask)`} filter={`url(#${id}gdBlur2)`}/></g></g>

<path d="M114 121 L107 125 M186 121 L193 125" stroke="#0A0F2A" strokeWidth="2.6" strokeLinecap="round"/>
<path d="M124 140 Q121 150 114 152 M176 140 Q179 150 186 152" stroke="#0A0F2A" strokeWidth="2.6" fill="none" strokeLinecap="round"/>


<rect x="130" y="162" width="40" height="13" rx="6.5" fill="#070C22" stroke={`url(#${id}gdGold)`} strokeWidth="1.4"/>
<g fill={`${eye}`} filter={`url(#${id}gdGlow)`} opacity="1">
<rect className="gd-talk" x="137" y="165" width="3" height="7" rx="1.5"/><rect className="gd-talk" x="143" y="164" width="3" height="9" rx="1.5" style={{ animationDelay: '.2s' }}/><rect className="gd-talk" x="149" y="163.5" width="3" height="10" rx="1.5" style={{ animationDelay: '.4s' }}/><rect className="gd-talk" x="155" y="164" width="3" height="9" rx="1.5" style={{ animationDelay: '.6s' }}/><rect className="gd-talk" x="161" y="165" width="3" height="7" rx="1.5" style={{ animationDelay: '.8s' }}/>
</g>


<g filter={`url(#${id}gdSoft)`}>
<path d="M92 82 Q150 50 208 82 L206 94 Q150 64 94 94 Z" fill={`url(#${id}gdGold)`}/>
<path d="M98 86 Q150 60 202 86" stroke="#1F3A8A" strokeWidth="2.4" fill="none"/>
<path d="M96 80 Q150 52 204 80" stroke="#FFF3C4" strokeWidth="1" fill="none" opacity=".8"/>
</g>


<g filter={`url(#${id}gdSoft)`}>
<path d="M150 70 Q132 60 136 40 Q140 24 150 22 Q160 24 164 40 Q168 60 150 70 Z" fill={`url(#${id}gdGold)`} stroke="#5E3F0A" strokeWidth="1"/>
<path d="M150 64 Q140 56 142 42 Q145 32 150 30 Q155 32 158 42 Q160 56 150 64 Z" fill={`url(#${id}gdLapis)`}/>
<path d="M150 22 Q146 14 150 9 Q154 14 150 22 Z" fill={`url(#${id}gdGoldV)`}/>
<circle cx="150" cy="46" r="8" fill={`${eye}`} className="gd-pulse" filter={`url(#${id}gdGlow)`}/>
<circle cx="147.5" cy="43.5" r="2.4" fill="#fff" opacity=".85"/>
</g>
</g>

    </svg>
  );
}
