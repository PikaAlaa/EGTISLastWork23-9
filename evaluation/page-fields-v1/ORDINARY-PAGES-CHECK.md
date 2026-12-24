# Ordinary pages check (gate 2)

This finds out whether the automatic warnings bother people on honest sites. It takes about 30 minutes.

1. Start ETIS with `.\Start-ETIS.ps1`, without `-NoRefresh`, so that the phishing lists are current.
2. Load the extension, pair it, and turn **Automatic protection** on ([SETUP.md](../../SETUP.md), "Browser extension").
3. Open at least 50 ordinary pages that ask for details: login, shop checkout, bank and government pages you already
   trust. **Never open a suspicious link for this check.**
4. On each page, click once into the password, card or code field. **Type nothing.** Open about 20 pages a minute at
   most.
5. Count what appears. Write down only the totals, not the site names.

| What appeared | Count |
| --- | --- |
| Nothing | |
| Grey note "ETIS does not know this site" | |
| Grey note "ETIS could not check this page" | |
| Orange caution | |
| Red strong warning | |
| **Pages opened** | |

The check passes with **no red warning and at most 1 orange caution**. If more than a few pages say "could not check",
fix that first and start again: those pages were not tested.
