# Egyptian redesign of the ETIS console (December 2026)

Approved by the owner on 3 December 2026 (design canvas "ETIS Egyptian redesign") and built
into `etis-frontend` on 18 December 2026.

## What changed

- **Palette** (`src/theme/tokens.ts`): papyrus cream `#F5EDDC`, lapis `#0E1A3A` / `#1F3A8A`,
  gold `#D4AF37`, terracotta `#B4532A` for HIGH, teal `#2FA4A0` for the guardian's calm eyes.
  Every text pair was measured with the WCAG 2.x formula; the lowest is 5.41:1 (light,
  `incomplete` on `surface2`). The axe audit (`npm run test:a11y`) passes in both languages
  and themes.
- **Fonts**: Marcellus for Latin headings, Cairo for Arabic and body text, IBM Plex Mono for
  data. All three are bundled from `@fontsource/*` (OFL-1.1); the console makes no request to
  Google Fonts or any CDN.
- **Header** (`ConsoleHeader.tsx`): gold cartouche logo, gold subtitle, gold active-tab bar and
  a gold/lapis zig-zag border.
- **Guardian** (`GuardianSvg.tsx`, `EtisBot.tsx`, `GuardianPanel.tsx`): the pharaonic robot —
  striped nemes, uraeus gem, Eye-of-Horus visor, usekh collar, braided beard, ankh core and a
  hologram base. It floats, blinks, scans, and its eyes, gem, ankh and rings take the state
  colour. **danger (HIGH)**: red angry eyes with a flickering white-hot core, an eye flare,
  rotating danger rays and a red alarm pulse around the panel. Ids are unique per instance
  (`useId`).
- **Backgrounds** (`HieroglyphWall.tsx`): a carved wall of security hieroglyphs — Eye of Horus
  (monitoring), ankh-key (encryption), scarab shield (protection), cartouche lock (access
  control), djed (integrity), maat feather (verification), shield (defence), was sceptre
  (authority). The page wall drifts slowly with a gold light sweep; the guardian panel uses the
  dark carved version. Decorative only: `aria-hidden`, no pointer events.
- **Motion**: all CSS (`src/design/motion.css`). Everything stops under
  `prefers-reduced-motion: reduce` and `?motion=reduced`.

No API, backend, model, threshold or test expectation changed.

## Files here

- `egyptian-console.html`, `egyptian-guardian-states.html`: the approved canvas artboards
  (design source; they need the canvas runtime to render).
- `guardian_svg_source.py`: the generator the guardian SVG was drawn with.
- `screenshots/`: the live Scan page (Arabic; idle and HIGH; light and dark) rendered with the
  a11y fixtures; the HIGH result is an invented response.
