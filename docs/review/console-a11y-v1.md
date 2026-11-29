# Console accessibility review

Across nine console routes, axe reported **45 failing node occurrences before the fixes and zero after**. Both runs covered 64 rendered states in Chromium. The baseline commit `8968e84` adds the audit to the console from `8322d21`. The fixed build is `3848b76`.

## Results by page

Each cell shows the before and after counts for one language and theme. A node that fails a rule counts once per snapshot. Seven pages also have a second snapshot after opening a detail or submitting a form, so an issue visible in both states counts twice.

| Route | States exercised | EN light | EN dark | AR light | AR dark |
| --- | --- | ---: | ---: | ---: | ---: |
| `/scan` | Form and text verdict | 2 → 0 | 1 → 0 | 1 → 0 | 1 → 0 |
| `/threats` | Populated feed | 0 → 0 | 0 → 0 | 0 → 0 | 0 → 0 |
| `/stats` | Populated statistics | 0 → 0 | 0 → 0 | 0 → 0 | 0 → 0 |
| `/incidents` | Incident list and detail | 0 → 0 | 0 → 0 | 0 → 0 | 0 → 0 |
| `/files` | File scans and finding detail | 1 → 0 | 1 → 0 | 1 → 0 | 1 → 0 |
| `/network` | Imports and finding detail | 2 → 0 | 2 → 0 | 2 → 0 | 2 → 0 |
| `/devices` | Device list and risk detail | 1 → 0 | 1 → 0 | 1 → 0 | 1 → 0 |
| `/indicators` | Community review and lookup result | 2 → 0 | 2 → 0 | 2 → 0 | 2 → 0 |
| `/attack` | Coverage and selected technique | 4 → 0 | 4 → 0 | 4 → 0 | 4 → 0 |
| **Total** | | **12 → 0** | **11 → 0** | **11 → 0** | **11 → 0** |

## Findings and verification

| Finding | Before | After | Change |
| --- | ---: | ---: | --- |
| Heading levels skipped (`heading-order`) | 36 | 0 | Scan surfaces and engine results have headings. Tactics, indicator sections, network help, findings and their subsections use levels that reflect their position on the page. |
| Visible button text missing from its accessible name (`label-content-name-mismatch`) | 8 | 0 | ATT&CK technique buttons derive their names from the visible ID, count and technique name. A localized description explains the finding count. |
| Insufficient text contrast (`color-contrast`) | 1 | 0 | The light-theme sender helper text measured 2.67∶1 on white. It now uses the theme’s secondary text color while the sender field is disabled. |

Keyboard checks ran separately from the axe counts. In all four language and theme combinations, the first Tab reached the skip link, Enter moved focus to the page panel, and the direction-appropriate arrow key followed by Enter opened Threat Feed from Live Analysis. Tab then moved into the selected panel. The navigation landmark and active tab both have localized names.

The incident, file scan, network import and device tables originally handled clicks on rows. Each now exposes a native detail button identified by its record. The browser test reached each button using Tab from the page panel, checked visible keyboard focus and opened the matching detail using Enter.

## Reproduce

From `etis-frontend` in either the baseline or fixed checkout, run the following commands.

```powershell
npm.cmd ci
npm.cmd exec -- playwright install chromium --only-shell
npm.cmd run build
npm.cmd run test:a11y
```

The runner serves the production build on loopback. It uses Playwright 1.65.1, axe-core 4.14.1 through `@axe-core/playwright` 4.14.1, and Chromium 159.0.8154.6. Each context uses a 1366 × 900 viewport, reduced motion and system fonts. The runner verifies the selected language, text direction and theme, waits for the populated view, and runs axe’s default rules over the full document. Every API response comes from an invented fixture. An unexpected API request or page error fails the run. Cross-origin requests are blocked.

The route matrix follows the console navigation, including Devices. The separate design preview is outside the console. These measurements cover the listed Chromium states. Screen-reader usability and other browser engines require separate testing.
