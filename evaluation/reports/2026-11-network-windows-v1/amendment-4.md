# network.windows v1 — amendment 4 (23 December 2026)

**Status: approved by the owner on 23 December 2026**, before the measurement was run again.

Dated pre-result amendment under `selection_rule.md` §4.10. It amends one frozen input (§4.11 item 5), not the rule,
which keeps SHA-256 `16cd3669f84b151754f2118db3e5dc82db4253ca74040868684242f3c70e8c78`.

**Before any measurement result.** The measurement of 23 December (§4.13) started once and stopped with
`InvalidScanInputError: invalid_url` inside rule N4. It wrote no file and printed no count, alert or finding. What was
seen afterwards, without running any rule on the logs: the kind and number of the names that cause the error, and the
first and last time of each log. The development half of the public samples was also measured (no rule alerted).

## Reason

N4 scores `https://<query name>/`. DNS names may contain underscores (service names such as `_ldap._tcp`), and the log
reader keeps them on purpose, but the URL parser refuses them because they cannot be web hosts. The refusal was not
handled, so one such name stopped the whole measurement and would stop any import. 3 of the 563 distinct names in the
owner's log are affected.

## Exact change

`backend/app/engines/network_windows/engine.py`, in `load_url_scorer`: a name the URL parser refuses is not scored (the
score is "not a number", which is never at or above the threshold and falls in no score bin).

```diff
+        from app.core.exceptions import InvalidScanInputError
...
-            result = url_model.score_url(url)
+            try:
+                result = url_model.score_url(url)
+            except InvalidScanInputError:   # a DNS name that is not a web host (`_service.example`): not scored, no alert
+                return float('nan')
```

| File | SHA-256 (LF) before | after |
| --- | --- | --- |
| `backend/app/engines/network_windows/engine.py` | `e80dbe68824ddb94919f439ed142b33c9fe0b2eb26489542c00b77d867d45726` | `e658042002d80cc66ad94b231e03cca1d8111895d7b3c6386bd7b696682fa2b9` |

The change can only remove a crash: every name that could be scored before gets the same score. N4 cannot alert on a
name with an underscore; this is a stated limitation. The other rules still read those names.

## Stated before the measurement

The firewall log starts on 19 December, so the UTC days covered by both logs (§4.3) are expected to be 2, not about 9.
The limit of gate 1 is then 0: a rule with any false alarm on those days does not ship. The rule is not changed for this.

## Unchanged

The rule text, units, gates, constants, lists, popular list, URL model and threshold, expected detections, and the
export of 23 December, which is measured once with the corrected code.
