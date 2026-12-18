# Shared pieces: detailed 3D guardian SVG + hieroglyph wall + CSS animations
GLYPH_DEFS = '''
<symbol id="hg-eye" viewBox="0 0 48 48"><path d="M4 22 Q24 8 44 22 Q24 32 4 22 Z"/><circle cx="24" cy="21" r="5"/><path d="M6 12 Q24 2 42 12"/><path d="M20 30 L16 43"/><path d="M27 30 Q33 41 40 37 Q43 33 38 32"/></symbol>
<symbol id="hg-ankhkey" viewBox="0 0 48 48"><ellipse cx="24" cy="12" rx="7" ry="9"/><path d="M24 21 V46 M12 25 H36 M24 37 H32 M24 42 H30"/></symbol>
<symbol id="hg-scarab" viewBox="0 0 48 48"><path d="M24 3 L42 9 V24 C42 35 34 42 24 46 C14 42 6 35 6 24 V9 Z"/><ellipse cx="24" cy="27" rx="7" ry="9"/><circle cx="24" cy="15" r="3"/><path d="M24 18 V36 M17 22 L11 19 M31 22 L37 19 M17 32 L12 36 M31 32 L36 36"/></symbol>
<symbol id="hg-djed" viewBox="0 0 48 48"><path d="M18 44 V12 M30 44 V12 M13 8 H35 M13 14 H35 M13 20 H35 M13 26 H35 M11 44 H37"/></symbol>
<symbol id="hg-feather" viewBox="0 0 48 48"><path d="M22 46 V8 Q38 12 34 30 Q30 41 22 43"/><path d="M22 16 L31 14 M22 23 L33 22 M22 30 L32 30 M22 37 L29 38"/></symbol>
<symbol id="hg-lock" viewBox="0 0 48 48"><rect x="10" y="3" width="28" height="38" rx="14"/><path d="M8 45 H40"/><rect x="17" y="21" width="14" height="11" rx="2"/><path d="M19 21 V17 Q24 10 29 17 V21 M24 25 V28"/></symbol>
<symbol id="hg-shield" viewBox="0 0 48 48"><path d="M24 3 L41 10 V24 C41 35 33 42 24 46 C15 42 7 35 7 24 V10 Z"/><path d="M15 25 L22 32 L34 18"/></symbol>
<symbol id="hg-was" viewBox="0 0 48 48"><path d="M20 46 V12 L16 6 Q24 3 30 10 L24 12 M20 46 L16 42 M20 46 L24 42"/><path d="M28 30 L40 24 M28 34 L40 30"/></symbol>
'''

def glyph_wall(pid, opacity=0.2):
    """Temple-wall pattern of carved security hieroglyphs (columns with register lines)."""
    cells = [
        ("hg-eye", 30, 18), ("hg-ankhkey", 30, 92), ("hg-scarab", 30, 166), ("hg-lock", 30, 240),
        ("hg-djed", 140, 55), ("hg-feather", 140, 129), ("hg-shield", 140, 203), ("hg-was", 140, 277),
    ]
    uses = []
    for sym, x, y in cells:
        uses.append(f'<use href="#{sym}" x="{x+1.4}" y="{y+1.4}" width="48" height="48" stroke="#02061A" stroke-width="3.2" fill="none" stroke-linecap="round" stroke-linejoin="round"/>')
        uses.append(f'<use href="#{sym}" x="{x}" y="{y}" width="48" height="48" stroke="#D4AF37" stroke-width="2.2" fill="none" stroke-linecap="round" stroke-linejoin="round"/>')
    return f'''<svg aria-hidden="true" style="position: absolute; inset: 0; width: 100%; height: 100%; pointer-events: none" preserveAspectRatio="none">
<defs>{GLYPH_DEFS}
<pattern id="{pid}" width="220" height="296" patternUnits="userSpaceOnUse">
<path d="M4 0 V296 M8 0 V296 M114 0 V296 M118 0 V296" stroke="#D4AF37" stroke-width="1" opacity=".55"/>
<path d="M8 74 H114 M8 148 H114 M8 222 H114" stroke="#D4AF37" stroke-width=".6" opacity=".35"/>
{''.join(uses)}
</pattern>
<radialGradient id="{pid}-fade" cx="50%" cy="45%" r="70%"><stop offset="0" stop-color="#0E1A3A" stop-opacity=".55"/><stop offset="1" stop-color="#0E1A3A" stop-opacity="0"/></radialGradient>
</defs>
<rect width="100%" height="100%" fill="url(#{pid})" opacity="{opacity}"/>
<rect width="100%" height="100%" fill="url(#{pid}-fade)"/>
</svg>'''

CSS = '''
.gd-float{animation:gdFloat 5s ease-in-out infinite}
.gd-shadow{transform-box:fill-box;transform-origin:center;animation:gdShadow 5s ease-in-out infinite}
.gd-blink{transform-box:fill-box;transform-origin:center;animation:gdBlink 6s ease-in-out infinite}
.gd-pupil{animation:gdPupil 4.5s ease-in-out infinite}
.gd-scan{animation:gdScan 2.8s linear infinite}
.gd-pulse{animation:gdPulse 2.4s ease-in-out infinite}
.gd-shine{animation:gdShine 7s ease-in-out infinite}
.gd-ring{animation:gdRing 9s linear infinite}
.gd-ring2{animation:gdRing 14s linear infinite reverse}
.gd-talk{transform-box:fill-box;transform-origin:center;animation:gdTalk 1.6s ease-in-out infinite}
.gd-rise{animation:gdRise 8s linear infinite;opacity:0}
.gd-rise.d2{animation-delay:2.6s}.gd-rise.d3{animation-delay:5.2s}
.gd-rays{transform-box:view-box;transform-origin:150px 122px;animation:gdSpin 24s linear infinite, gdPulse 1.8s ease-in-out infinite}
.gd-flicker{animation:gdFlicker 2.2s steps(1) infinite}
.gd-flare{transform-box:fill-box;transform-origin:center;animation:gdFlare 3.2s ease-in-out infinite}
.gd-alarm{animation:gdAlarm 1.8s ease-in-out infinite}
.bg-drift{animation:bgDrift 60s linear infinite}
.bg-sweep{animation:bgSweep 11s ease-in-out infinite}
@keyframes gdSpin{to{transform:rotate(360deg)}}
@keyframes gdFlicker{0%,100%{opacity:1}12%{opacity:.4}14%{opacity:1}62%{opacity:.6}64%{opacity:1}}
@keyframes gdFlare{0%,100%{transform:scaleX(.35);opacity:.4}50%{transform:scaleX(1);opacity:1}}
@keyframes gdAlarm{0%,100%{box-shadow:0 0 0 0 rgba(255,59,48,.0), inset 0 0 30px rgba(255,59,48,.15)}50%{box-shadow:0 0 34px 4px rgba(255,59,48,.55), inset 0 0 60px rgba(255,59,48,.35)}}
@keyframes bgDrift{to{transform:translateY(-296px)}}
@keyframes bgSweep{0%{transform:translateX(-60%)}100%{transform:translateX(160%)}}
@keyframes gdFloat{0%,100%{transform:translateY(0)}50%{transform:translateY(-7px)}}
@keyframes gdShadow{0%,100%{transform:scaleX(1);opacity:.55}50%{transform:scaleX(.86);opacity:.35}}
@keyframes gdBlink{0%,45%,51%,100%{transform:scaleY(1)}48%{transform:scaleY(.08)}}
@keyframes gdPupil{0%,100%{transform:translateX(-2.5px)}50%{transform:translateX(2.5px)}}
@keyframes gdScan{0%{transform:translateY(0);opacity:0}10%{opacity:.9}90%{opacity:.9}100%{transform:translateY(38px);opacity:0}}
@keyframes gdPulse{0%,100%{opacity:.5}50%{opacity:1}}
@keyframes gdShine{0%,55%{transform:translateX(-260px)}85%,100%{transform:translateX(260px)}}
@keyframes gdRing{to{stroke-dashoffset:-400}}
@keyframes gdTalk{0%,100%{transform:scaleY(.6)}50%{transform:scaleY(1)}}
@keyframes gdRise{0%{transform:translateY(0);opacity:0}15%{opacity:.75}80%{opacity:.4}100%{transform:translateY(-150px);opacity:0}}
@media (prefers-reduced-motion: reduce){.gd-float,.gd-shadow,.gd-blink,.gd-pupil,.gd-scan,.gd-pulse,.gd-shine,.gd-ring,.gd-ring2,.gd-talk,.gd-rise,.gd-rays,.gd-flicker,.gd-flare,.gd-alarm,.bg-drift,.bg-sweep{animation:none}}
'''

def eye_path(x1,x2,cx,ry):
    return f"M{x1} 121 Q{cx} {121-ry*1.9:.1f} {x2} 121 Q{cx} {121+ry*1.3:.1f} {x1} 121 Z"

def robot(width, height, eye, eyeL=None, eyeR=None, mouth_glow="1", rays="0", brow=None, hot="0", label="ETIS guardian robot in a pharaonic nemes headdress"):
    E = eye
    # stripes for nemes
    stripes = ''.join(f'<rect x="0" y="{y}" width="300" height="7" fill="url(#gdGold)"/>' for y in range(0, 300, 14))
    return f'''<svg width="{width}" height="{height}" viewBox="0 0 300 380" role="img" aria-label="{label}" style="overflow: visible">
<defs>
<linearGradient id="gdGold" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#FFF1B8"/><stop offset=".22" stop-color="#E8C455"/><stop offset=".5" stop-color="#B8891F"/><stop offset=".72" stop-color="#F2D36B"/><stop offset="1" stop-color="#7A5410"/></linearGradient>
<linearGradient id="gdGoldV" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#FFF3C4"/><stop offset=".35" stop-color="#E2B945"/><stop offset=".7" stop-color="#A8781A"/><stop offset="1" stop-color="#5E3F0A"/></linearGradient>
<linearGradient id="gdLapis" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#3E63C9"/><stop offset=".5" stop-color="#1F3A8A"/><stop offset="1" stop-color="#0B1640"/></linearGradient>
<linearGradient id="gdCyl" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="#000" stop-opacity=".62"/><stop offset=".2" stop-color="#000" stop-opacity=".12"/><stop offset=".42" stop-color="#fff" stop-opacity=".16"/><stop offset=".6" stop-color="#000" stop-opacity="0"/><stop offset=".85" stop-color="#000" stop-opacity=".3"/><stop offset="1" stop-color="#000" stop-opacity=".7"/></linearGradient>
<linearGradient id="gdTopShade" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#fff" stop-opacity=".18"/><stop offset=".55" stop-color="#000" stop-opacity="0"/><stop offset="1" stop-color="#000" stop-opacity=".45"/></linearGradient>
<radialGradient id="gdFace" cx="38%" cy="28%" r="80%"><stop offset="0" stop-color="#FFFDF4"/><stop offset=".45" stop-color="#EBDDB8"/><stop offset=".8" stop-color="#C8B07A"/><stop offset="1" stop-color="#8E7540"/></radialGradient>
<linearGradient id="gdGlass" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#25345E"/><stop offset=".5" stop-color="#070C22"/><stop offset="1" stop-color="#121D45"/></linearGradient>
<linearGradient id="gdMetal" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="#0A1030"/><stop offset=".45" stop-color="#3A4874"/><stop offset=".55" stop-color="#4C5C8C"/><stop offset="1" stop-color="#0A1030"/></linearGradient>
<linearGradient id="gdShineBand" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="#fff" stop-opacity="0"/><stop offset=".5" stop-color="#fff" stop-opacity=".55"/><stop offset="1" stop-color="#fff" stop-opacity="0"/></linearGradient>
<pattern id="gdStripes" width="300" height="14" patternUnits="userSpaceOnUse"><rect width="300" height="14" fill="url(#gdLapis)"/><rect y="0" width="300" height="6" fill="#D9B24A"/><rect y="0" width="300" height="1.6" fill="#FFF0B0" opacity=".8"/><rect y="5" width="300" height="1" fill="#5E3F0A" opacity=".7"/></pattern>
<filter id="gdGlow" x="-80%" y="-80%" width="260%" height="260%"><feGaussianBlur stdDeviation="4" result="b"/><feMerge><feMergeNode in="b"/><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter>
<filter id="gdSoft" x="-20%" y="-20%" width="140%" height="150%"><feDropShadow dx="0" dy="6" stdDeviation="6" flood-color="#000" flood-opacity=".55"/></filter>
<filter id="gdBlur"><feGaussianBlur stdDeviation="6"/></filter>
<filter id="gdBlur2"><feGaussianBlur stdDeviation="1.6"/></filter>
<radialGradient id="gdRayFade" cx="150" cy="122" r="210" gradientUnits="userSpaceOnUse"><stop offset="0" stop-color="#fff"/><stop offset=".35" stop-color="#fff" stop-opacity=".6"/><stop offset="1" stop-color="#fff" stop-opacity="0"/></radialGradient>
<mask id="gdRayMask" maskUnits="userSpaceOnUse" x="-150" y="-150" width="600" height="600"><rect x="-150" y="-150" width="600" height="600" fill="url(#gdRayFade)"/></mask>
<linearGradient id="gdFlare" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="#fff" stop-opacity="0"/><stop offset=".5" stop-color="#fff"/><stop offset="1" stop-color="#fff" stop-opacity="0"/></linearGradient>
<clipPath id="gdHeadClip"><path d="M84 116 Q84 38 150 32 Q216 38 216 116 L246 262 Q228 274 204 268 L198 176 L102 176 L96 268 Q72 274 54 262 Z"/></clipPath>
<clipPath id="gdVisorClip"><rect x="106" y="100" width="88" height="40" rx="18"/></clipPath>
</defs>

<!-- danger rays (HIGH only) -->
<g opacity="{rays}" mask="url(#gdRayMask)"><g class="gd-rays"><path d="M150 122 L389.0 100.4 L389.0 143.6 Z M150 122 L374.7 206.3 L356.0 245.1 Z M150 122 L315.9 295.4 L282.2 322.3 Z M150 122 L224.2 350.2 L182.2 359.8 Z M150 122 L117.8 359.8 L75.8 350.2 Z M150 122 L17.8 322.3 L-15.9 295.4 Z M150 122 L-56.0 245.1 L-74.7 206.3 Z M150 122 L-89.0 143.6 L-89.0 100.4 Z M150 122 L-74.7 37.7 L-56.0 -1.1 Z M150 122 L-15.9 -51.4 L17.8 -78.3 Z M150 122 L75.8 -106.2 L117.8 -115.8 Z M150 122 L182.2 -115.8 L224.2 -106.2 Z M150 122 L282.2 -78.3 L315.9 -51.4 Z M150 122 L356.0 -1.1 L374.7 37.7 Z" fill="{E}" opacity=".5"/></g><circle class="gd-pulse" cx="150" cy="122" r="120" fill="{E}" opacity=".25" filter="url(#gdBlur)"/></g>

<!-- hologram base -->
<ellipse class="gd-shadow" cx="150" cy="366" rx="104" ry="13" fill="#000" opacity=".55" filter="url(#gdBlur)"/>
<ellipse cx="150" cy="360" rx="118" ry="17" fill="none" stroke="{E}" stroke-width="1.6" stroke-dasharray="4 10" opacity=".55" class="gd-ring"/>
<ellipse cx="150" cy="360" rx="96" ry="12" fill="none" stroke="#D4AF37" stroke-width="1.2" stroke-dasharray="22 8 2 8" opacity=".6" class="gd-ring2"/>

<!-- rising glyph particles -->
<g stroke="{E}" fill="none" stroke-width="2.4" stroke-linecap="round" filter="url(#gdGlow)">
<use class="gd-rise" href="#hg-ankhkey" x="30" y="240" width="22" height="22"/>
<use class="gd-rise d2" href="#hg-eye" x="246" y="220" width="24" height="24"/>
<use class="gd-rise d3" href="#hg-shield" x="258" y="290" width="20" height="20"/>
</g>

<g class="gd-float">
<!-- torso -->
<g filter="url(#gdSoft)">
<path d="M66 372 L78 290 Q150 262 222 290 L234 372 Z" fill="url(#gdLapis)"/>
<path d="M66 372 L78 290 Q150 262 222 290 L234 372 Z" fill="url(#gdCyl)"/>
<path d="M78 290 Q150 262 222 290" fill="none" stroke="url(#gdGold)" stroke-width="3"/>
<path d="M120 300 L116 372 M180 300 L184 372" stroke="#0A1338" stroke-width="2" opacity=".7"/>
<!-- shoulders -->
<ellipse cx="74" cy="290" rx="34" ry="20" fill="url(#gdGoldV)"/><ellipse cx="74" cy="290" rx="24" ry="12" fill="url(#gdLapis)"/><ellipse cx="68" cy="284" rx="14" ry="4" fill="#fff" opacity=".25"/>
<ellipse cx="226" cy="290" rx="34" ry="20" fill="url(#gdGoldV)"/><ellipse cx="226" cy="290" rx="24" ry="12" fill="url(#gdLapis)"/><ellipse cx="220" cy="284" rx="14" ry="4" fill="#fff" opacity=".25"/>
</g>

<!-- chest ankh core -->
<circle cx="150" cy="330" r="22" fill="#060B24" stroke="url(#gdGold)" stroke-width="3"/>
<circle class="gd-pulse" cx="150" cy="330" r="16" fill="{E}" opacity=".35" filter="url(#gdGlow)"/>
<g class="gd-pulse" stroke="{E}" stroke-width="3.2" fill="none" stroke-linecap="round" filter="url(#gdGlow)"><ellipse cx="150" cy="321" rx="5" ry="6.5"/><path d="M150 327.5 V344 M141 331 H159"/></g>

<!-- back of nemes + lappets (striped, cylindrical shading) -->
<g filter="url(#gdSoft)">
<g clip-path="url(#gdHeadClip)">
<rect x="40" y="20" width="220" height="260" fill="url(#gdStripes)"/>
<rect x="40" y="20" width="220" height="260" fill="url(#gdCyl)"/>
<rect x="40" y="20" width="220" height="260" fill="url(#gdTopShade)"/>
<rect class="gd-shine" x="100" y="20" width="60" height="260" fill="url(#gdShineBand)" transform="skewX(-18)"/>
</g>
<path d="M84 116 Q84 38 150 32 Q216 38 216 116 L246 262 Q228 274 204 268 L198 176 L102 176 L96 268 Q72 274 54 262 Z" fill="none" stroke="#5E3F0A" stroke-width="1.5" opacity=".8"/>
</g>

<!-- neck: mechanical -->
<rect x="128" y="186" width="44" height="66" rx="8" fill="url(#gdMetal)"/>
<path d="M128 204 H172 M128 216 H172 M128 228 H172" stroke="url(#gdGold)" stroke-width="2.4"/>
<path d="M136 190 V250 M164 190 V250" stroke="#000" stroke-width="1.4" opacity=".5"/>

<!-- front lappets hanging over the chest -->
<g filter="url(#gdSoft)">
<path d="M102 176 L92 280 Q104 290 122 282 L124 184 Z" fill="url(#gdStripes)"/>
<path d="M102 176 L92 280 Q104 290 122 282 L124 184 Z" fill="url(#gdCyl)"/>
<path d="M198 176 L208 280 Q196 290 178 282 L176 184 Z" fill="url(#gdStripes)"/>
<path d="M198 176 L208 280 Q196 290 178 282 L176 184 Z" fill="url(#gdCyl)"/>
</g>

<!-- usekh broad collar: bead rows -->
<g fill="none" stroke-linecap="round" filter="url(#gdSoft)">
<path d="M98 246 A52 32 0 0 0 202 246" stroke="url(#gdGold)" stroke-width="7"/>
<path d="M90 248 A60 40 0 0 0 210 248" stroke="#2FA4A0" stroke-width="7" stroke-dasharray=".1 8.2"/>
<path d="M84 250 A66 48 0 0 0 216 250" stroke="url(#gdGold)" stroke-width="4"/>
<path d="M78 252 A72 55 0 0 0 222 252" stroke="#1F3A8A" stroke-width="7" stroke-dasharray=".1 8.2"/>
<path d="M73 254 A77 61 0 0 0 227 254" stroke="#B4532A" stroke-width="6" stroke-dasharray=".1 7.6"/>
<path d="M68 256 A82 67 0 0 0 232 256" stroke="url(#gdGold)" stroke-width="4"/>
</g>

<!-- false beard: braided -->
<g filter="url(#gdSoft)">
<rect x="141" y="190" width="18" height="44" rx="6" fill="url(#gdGold)"/>
<path d="M141 198 Q150 202 159 198 M141 206 Q150 210 159 206 M141 214 Q150 218 159 214 M141 222 Q150 226 159 222" stroke="#5E3F0A" stroke-width="1.4" fill="none"/>
<rect x="143" y="191" width="3" height="40" rx="1.5" fill="#fff" opacity=".35"/>
</g>

<!-- ear discs -->
<g filter="url(#gdSoft)">
<circle cx="99" cy="126" r="14" fill="url(#gdGold)"/><circle cx="99" cy="126" r="8" fill="url(#gdLapis)"/><circle cx="99" cy="126" r="3" fill="{E}" class="gd-pulse"/>
<circle cx="201" cy="126" r="14" fill="url(#gdGold)"/><circle cx="201" cy="126" r="8" fill="url(#gdLapis)"/><circle cx="201" cy="126" r="3" fill="{E}" class="gd-pulse"/>
</g>

<!-- face plate (ceramic) -->
<g filter="url(#gdSoft)">
<path d="M104 92 Q104 74 122 72 L178 72 Q196 74 196 92 L194 152 Q192 188 150 196 Q108 188 106 152 Z" fill="url(#gdFace)"/>
<path d="M104 92 Q104 74 122 72 L178 72 Q196 74 196 92 L194 152 Q192 188 150 196 Q108 188 106 152 Z" fill="none" stroke="#7A5E2A" stroke-width="1.2" opacity=".6"/>
<path d="M190 96 L188 154 Q186 180 160 192" fill="none" stroke="{E}" stroke-width="2" opacity=".35" filter="url(#gdBlur2)"/>
<ellipse cx="128" cy="84" rx="20" ry="6" fill="#fff" opacity=".6" filter="url(#gdBlur2)"/>
<!-- panel seams + cheek vents -->
<path d="M114 144 Q118 168 140 182 M186 144 Q182 168 160 182" fill="none" stroke="#8E7540" stroke-width="1" opacity=".7"/>
<path d="M118 150 H128 M117 155 H128 M118 160 H128 M172 150 H182 M172 155 H183 M172 160 H182" stroke="#5E4A22" stroke-width="1.6" stroke-linecap="round"/>
<circle cx="112" cy="94" r="1.6" fill="#8E7540"/><circle cx="188" cy="94" r="1.6" fill="#8E7540"/>
</g>

<!-- visor glass with Eye-of-Horus eyes -->
<rect x="106" y="100" width="88" height="40" rx="18" fill="url(#gdGlass)" stroke="url(#gdGold)" stroke-width="2.4"/>
<g clip-path="url(#gdVisorClip)">
<rect class="gd-scan" x="106" y="100" width="88" height="2" fill="{E}" opacity=".8" filter="url(#gdBlur2)"/>
<path d="M112 104 L150 104 L136 112 L110 112 Z" fill="#fff" opacity=".12"/>
</g>
<path d="{brow or 'M114 111 Q128 104 141 110 M159 110 Q172 104 186 111'}" stroke="url(#gdGold)" stroke-width="2.6" fill="none" stroke-linecap="round"/>
<g class="gd-blink">
<g filter="url(#gdGlow)">
<path d="{eyeL or eye_path(114,142,128,6)}" fill="{E}"/>
<path d="{eyeR or eye_path(158,186,172,6)}" fill="{E}"/>
</g>
<g class="gd-pupil"><circle cx="128" cy="120" r="3.2" fill="#020617"/><circle cx="172" cy="120" r="3.2" fill="#020617"/><circle cx="129.2" cy="118.8" r="1" fill="#fff"/><circle cx="173.2" cy="118.8" r="1" fill="#fff"/></g>
<g opacity="{hot}" class="gd-flicker"><ellipse cx="128" cy="121" rx="7" ry="2.2" fill="#FFE9D6" filter="url(#gdBlur2)"/><ellipse cx="172" cy="121" rx="7" ry="2.2" fill="#FFE9D6" filter="url(#gdBlur2)"/></g>
</g>
<g opacity="{hot}"><g class="gd-flare"><rect x="40" y="120" width="120" height="2.4" fill="url(#gdFlare)" filter="url(#gdBlur2)"/><rect x="140" y="120" width="120" height="2.4" fill="url(#gdFlare)" filter="url(#gdBlur2)"/><rect x="40" y="119" width="220" height="4" fill="{E}" opacity=".5" mask="url(#gdRayMask)" filter="url(#gdBlur2)"/></g></g>
<!-- kohl wings and Horus tear-marks -->
<path d="M114 121 L107 125 M186 121 L193 125" stroke="#0A0F2A" stroke-width="2.6" stroke-linecap="round"/>
<path d="M124 140 Q121 150 114 152 M176 140 Q179 150 186 152" stroke="#0A0F2A" stroke-width="2.6" fill="none" stroke-linecap="round"/>

<!-- mouth LED grille -->
<rect x="130" y="162" width="40" height="13" rx="6.5" fill="#070C22" stroke="url(#gdGold)" stroke-width="1.4"/>
<g fill="{E}" filter="url(#gdGlow)" opacity="{mouth_glow}">
<rect class="gd-talk" x="137" y="165" width="3" height="7" rx="1.5"/><rect class="gd-talk" x="143" y="164" width="3" height="9" rx="1.5" style="animation-delay:.2s"/><rect class="gd-talk" x="149" y="163.5" width="3" height="10" rx="1.5" style="animation-delay:.4s"/><rect class="gd-talk" x="155" y="164" width="3" height="9" rx="1.5" style="animation-delay:.6s"/><rect class="gd-talk" x="161" y="165" width="3" height="7" rx="1.5" style="animation-delay:.8s"/>
</g>

<!-- gold brow band across the nemes -->
<g filter="url(#gdSoft)">
<path d="M92 82 Q150 50 208 82 L206 94 Q150 64 94 94 Z" fill="url(#gdGold)"/>
<path d="M98 86 Q150 60 202 86" stroke="#1F3A8A" stroke-width="2.4" fill="none"/>
<path d="M96 80 Q150 52 204 80" stroke="#FFF3C4" stroke-width="1" fill="none" opacity=".8"/>
</g>

<!-- uraeus cobra with glowing gem -->
<g filter="url(#gdSoft)">
<path d="M150 70 Q132 60 136 40 Q140 24 150 22 Q160 24 164 40 Q168 60 150 70 Z" fill="url(#gdGold)" stroke="#5E3F0A" stroke-width="1"/>
<path d="M150 64 Q140 56 142 42 Q145 32 150 30 Q155 32 158 42 Q160 56 150 64 Z" fill="url(#gdLapis)"/>
<path d="M150 22 Q146 14 150 9 Q154 14 150 22 Z" fill="url(#gdGoldV)"/>
<circle cx="150" cy="46" r="8" fill="{E}" class="gd-pulse" filter="url(#gdGlow)"/>
<circle cx="147.5" cy="43.5" r="2.4" fill="#fff" opacity=".85"/>
</g>
</g>
</svg>'''


def cream_wall():
    cells=[("hg-eye",30,18),("hg-ankhkey",30,92),("hg-scarab",30,166),("hg-lock",30,240),("hg-djed",140,55),("hg-feather",140,129),("hg-shield",140,203),("hg-was",140,277)]
    uses=''.join(f'<use href="#{c}" x="{x+1.2}" y="{y+1.2}" width="44" height="44" stroke="#FFFFFF" stroke-width="2.6" fill="none" stroke-linecap="round" stroke-linejoin="round" opacity=".9"/><use href="#{c}" x="{x}" y="{y}" width="44" height="44" stroke="#9C7A22" stroke-width="2" fill="none" stroke-linecap="round" stroke-linejoin="round"/>' for c,x,y in cells)
    return f'''<div aria-hidden="true" style="position: absolute; inset: 0; overflow: hidden; pointer-events: none">
<svg style="position: absolute; left: 0; top: 0; width: 100%; height: 100%" preserveAspectRatio="none">
<defs>
<pattern id="creamWall" width="220" height="296" patternUnits="userSpaceOnUse">
<path d="M4 0 V296 M8 0 V296 M114 0 V296 M118 0 V296" stroke="#B8962E" stroke-width="1"/>
<path d="M8 74 H114 M8 148 H114 M8 222 H114" stroke="#B8962E" stroke-width=".6" opacity=".6"/>
{uses}
</pattern>
</defs>
<g class="bg-drift"><rect x="0" y="0" width="100%" height="4000" fill="url(#creamWall)" opacity=".16"/></g>
</svg>
<div class="bg-sweep" style="position: absolute; top: -20%; bottom: -20%; left: 0; width: 45%; background: linear-gradient(100deg, rgba(255,250,230,0) 0%, rgba(255,236,170,.55) 50%, rgba(255,250,230,0) 100%); transform: translateX(-60%)"></div>
</div>'''
