"""Owner-PC benign measurement for network.windows v1 (design network-windows-v1 §4.3-§4.5, §4.8, §4.11; step 8).

Reads the owner's exported DNS-Client EVTX and optional Sysmon EVTX, `pfirewall*` and snapshot files from a folder
OUTSIDE the repository as one import, runs every candidate rule (N1, N3-N9) and frozen list
candidate (`feodo_tracker`) exactly as frozen, groups alerts into Findings (§6.1), and writes,
under ignored `evaluation/local-results/network-windows-v1/`:

- `aggregates.pending.json` — counts per rule and per list, per numbered device-day, per
  source and EventID/action, coverage, N4 score distribution bins and popular-query share.
  Contains NO log file names or hashes, NO domain, IP, port, process name, user or computer
  name, pseudonym reference, timestamp or record number.
- `review.html` — per-rule and per-list local summary and up to 10 evenly spaced examples
  for the owner (local only, never committed, §4.5).
- `labels.json` — template the owner fills in, one label per alerting rule and list (with
  optional split by finding number and `security_product_confirmed` for blocklist items).
- `findings.local.json` — per-rule and per-list finding metadata used by `--apply-labels`
  to produce `aggregates.labelled.json` in the exact `--benign` input schema of
  `evaluation/network_gates.py`.

Stdout carries counts only. Nothing is fetched or resolved over the network.

Usage: python evaluation/network_benign_measure.py --logs <folder outside the repository>
       python evaluation/network_benign_measure.py --apply-labels
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
import hashlib
import html
import json
import os
from pathlib import Path
import sys
from typing import Any, Callable, Iterable

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "backend") not in sys.path:
    sys.path.insert(0, str(ROOT / "backend"))

OUT = ROOT / "evaluation" / "local-results" / "network-windows-v1"
REPORT_DIR = ROOT / "evaluation" / "reports" / "2026-11-network-windows-v1"
FREEZE_PATH = REPORT_DIR / "FREEZE.json"
POPULAR_PATH = ROOT / "data" / "raw" / "tranco_final_approved.csv"

LABELS = ("benign_explained", "unexplained", "suspected_malicious")
CORPUS = "one owner PC, one user's habits"
MIN_DEVICE_DAYS = 14
MAX_EXAMPLES = 10
MAX_VALUE = 1000
BLOCKLIST_ITEMS = frozenset({"N1", "feodo_tracker"})

RULE_TITLES = {
    "N1": "Known-bad IP destination (offline blocklist match)",
    "N3": "Phishing indicator-store domain lookup",
    "N4": "Frozen phishing URL model domain high score",
    "N5": "DGA-like domain query or NXDOMAIN burst",
    "N6": "Periodic outbound connection or DNS beaconing",
    "N7": "Outbound connection on unusual remote port",
    "N8": "DNS tunnelling signs on one registered domain",
    "N9": "Rare first-seen destination after 24h baseline",
}
LIST_TITLES = {
    "feodo_tracker": "abuse.ch Feodo Tracker IP blocklist",
}
N4_BINS = (
    ("0.0_to_0.2", 0.0, 0.2),
    ("0.2_to_0.4", 0.2, 0.4),
    ("0.4_to_0.6", 0.4, 0.6),
    ("0.6_to_0.8", 0.6, 0.8),
    ("0.8_to_threshold", 0.8, 0.9870690448552604),
    ("at_or_above_threshold", 0.9870690448552604, 1.000001),
)


def _moment(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)


def base_severity(alert) -> str:
    """Base severity of an alert without combination escalation (design §4.6 gate 3, §6.2)."""
    from app.engines.network_windows.engine import severity
    return severity(alert, ())


def is_medium_or_higher(sev: str) -> bool:
    return sev in ("medium", "high")


# Device-days (§4.3) ------------------------------------------------------------------------

def device_days(result) -> list[date]:
    """UTC calendar days lying wholly inside the covered span of every source present in the import."""
    spans: dict[str, tuple[datetime, datetime]] = {}
    for record in [*getattr(result, "dns", ()), *getattr(result, "connections", ())]:
        source = getattr(record, "source", None)
        when = getattr(record, "time", None)
        if not source or not when:
            continue
        # Sysmon 3 and 22 come from the same Sysmon source file span if present.
        norm_source = "sysmon" if source in ("sysmon3", "sysmon22") else source
        moment = _moment(when)
        first, last = spans.get(norm_source, (moment, moment))
        spans[norm_source] = (min(first, moment), max(last, moment))
    if not spans:
        return []
    start = max(first for first, _ in spans.values())
    end = min(last for _, last in spans.values())
    day = start.date() if start.time() == datetime.min.time() else start.date() + timedelta(days=1)
    days: list[date] = []
    while datetime.combine(day + timedelta(days=1), datetime.min.time(), tzinfo=timezone.utc) <= end:
        days.append(day)
        day += timedelta(days=1)
    return days


# Findings (§6.1) ---------------------------------------------------------------------------

@dataclass
class Finding:
    rule: str
    device_ref: str | None
    dest_type: str
    dest: str = field(repr=False)
    hour: str = ""
    first: str = ""
    last: str = ""
    reasons: set[str] = field(default_factory=set)
    events: int = 0
    details: dict[str, Any] = field(default_factory=dict)
    ips: set[str] = field(default_factory=set, repr=False)
    process_guids: set[str] = field(default_factory=set, repr=False)
    sources: set[str] = field(default_factory=set)
    base_severity: str = "low"

    @property
    def start(self) -> str:
        return self.first

    @property
    def lists(self) -> tuple[str, ...]:
        raw = self.details.get("lists") or ()
        return tuple(sorted(set(raw)))


def group_findings(alerts: Iterable) -> list[Finding]:
    """One Finding per (detection, device_ref, dest_type, dest, fixed UTC hour of first event) (§6.1)."""
    groups: dict[tuple, Finding] = {}
    for item in sorted(alerts, key=lambda a: (a.first, a.detection, getattr(a, "dest_type", ""), getattr(a, "dest", ""))):
        hour = getattr(item, "hour", None) or item.first[:13]
        dest_type = getattr(item, "dest_type", "domain")
        dest = getattr(item, "dest", "")
        key = (item.detection, getattr(item, "device_ref", None), dest_type, dest, hour)
        finding = groups.get(key)
        if finding is None:
            finding = groups[key] = Finding(
                rule=item.detection,
                device_ref=getattr(item, "device_ref", None),
                dest_type=dest_type,
                dest=dest,
                hour=hour,
                first=item.first,
                last=getattr(item, "last", item.first),
                reasons=set(getattr(item, "reasons", ())),
                events=int(getattr(item, "events", 1)),
                details=dict(getattr(item, "details", {})),
                ips=set(getattr(item, "ips", ())),
                process_guids=set(getattr(item, "process_guids", ())),
                sources=set(getattr(item, "sources", ())),
            )
        else:
            finding.first = min(finding.first, item.first)
            finding.last = max(finding.last, getattr(item, "last", item.first))
            finding.reasons.update(getattr(item, "reasons", ()))
            finding.events += int(getattr(item, "events", 1))
            finding.ips.update(getattr(item, "ips", ()))
            finding.process_guids.update(getattr(item, "process_guids", ()))
            finding.sources.update(getattr(item, "sources", ()))
            for k, v in getattr(item, "details", {}).items():
                if k == "lists":
                    finding.details["lists"] = sorted(set(finding.details.get("lists", ())) | set(v))
                else:
                    finding.details[k] = v
        finding.base_severity = base_severity(
            type("_AlertProxy", (), {"detection": finding.rule, "reasons": finding.reasons})()
        )
    return sorted(groups.values(), key=lambda f: (f.first, f.rule, f.dest_type))


def by_rule(findings: list[Finding]) -> dict[str, list[Finding]]:
    """Findings per rule in time order; finding numbers are 1-based positions in these lists."""
    rules: dict[str, list[Finding]] = defaultdict(list)
    for finding in sorted(findings, key=lambda f: (f.first, f.rule)):
        rules[finding.rule].append(finding)
    return dict(sorted(rules.items()))


def by_list(findings: list[Finding]) -> dict[str, list[Finding]]:
    """N1 Findings per blocklist name in time order; 1-based positions match review.html."""
    lists: dict[str, list[Finding]] = defaultdict(list)
    for finding in sorted(findings, key=lambda f: (f.first, f.rule)):
        if finding.rule == "N1":
            for list_name in finding.lists:
                lists[list_name].append(finding)
    return dict(sorted(lists.items()))


def example_indices(count: int, limit: int = MAX_EXAMPLES) -> list[int]:
    """All indices when count <= limit, else `limit` spread evenly, first and last included (§4.5)."""
    if count <= limit:
        return list(range(count))
    return [int(i * (count - 1) / (limit - 1) + 0.5) for i in range(limit)]


# Committed aggregates (§4.4, §4.8) ---------------------------------------------------------

def _item_aggregate_entry(items: list[Finding], day_numbers: dict[date, int]) -> dict[str, Any]:
    on = [f for f in items if _moment(f.first).date() in day_numbers]
    on_mh = [f for f in on if is_medium_or_higher(f.base_severity)]
    sev_counts = Counter(f.base_severity for f in items)
    return {
        "base_severities": dict(sorted(sev_counts.items())),
        "findings": len(items),
        "on_device_days": {
            "findings": len(on),
            "medium_or_higher": len(on_mh),
            "labels": {"pending": len(on)},
            "medium_or_higher_labels": {"pending": len(on_mh)},
        },
        "outside_device_days": len(items) - len(on),
        "labels": {"pending": len(items)},
    }


def _n4_and_popular_stats(
    result,
    url_score: Callable[[str], float] | None,
    popular_rank: Callable[[str], int | None] | None,
) -> tuple[dict[str, int], dict[str, Any]]:
    from app.engines.network_windows.detections import POPULAR_TOP, query_events, split_name

    queries = query_events(getattr(result, "dns", []))
    scorable = 0
    popular_queries = 0
    distinct_names: dict[str, float] = {}
    bins = {label: 0 for label, _, _ in N4_BINS}

    for record in queries:
        split = split_name(record.query_name)
        if not split:
            continue
        scorable += 1
        parent = split[0]
        if popular_rank is not None:
            rank = popular_rank(parent)
            if rank is not None and rank <= POPULAR_TOP:
                popular_queries += 1
        if url_score is not None and record.query_name not in distinct_names:
            distinct_names[record.query_name] = float(url_score(f"https://{record.query_name}/"))

    for score in distinct_names.values():
        for label, lo, hi in N4_BINS:
            if lo <= score < hi:
                bins[label] += 1
                break

    popular_summary = {
        "scorable_dns_queries": scorable,
        "popular_dns_queries": popular_queries,
        "popular_share": round(popular_queries / scorable, 6) if scorable else 0.0,
    }
    return bins, popular_summary


def aggregates(
    result,
    days: list[date],
    findings: list[Finding],
    *,
    not_run: dict[str, str] | None = None,
    url_score: Callable[[str], float] | None = None,
    popular_rank: Callable[[str], int | None] | None = None,
) -> dict[str, Any]:
    """Build privacy-preserving aggregates containing zero domains, IPs, ports, names, hashes or timestamps."""
    from app.engines.network_windows.devices import coverage_report

    cov = coverage_report(result)
    day_numbers = {day: index for index, day in enumerate(days, start=1)}

    per_source: Counter[str] = Counter()
    per_day_events: Counter[int] = Counter()
    for record in [*getattr(result, "dns", ()), *getattr(result, "connections", ())]:
        per_source[record.source] += 1
        d = _moment(record.time).date()
        if d in day_numbers:
            per_day_events[day_numbers[d]] += 1

    per_day_findings: Counter[int] = Counter()
    per_day_mh_findings: Counter[int] = Counter()
    for finding in findings:
        d = _moment(finding.first).date()
        if d in day_numbers:
            idx = day_numbers[d]
            per_day_findings[idx] += 1
            if is_medium_or_higher(finding.base_severity):
                per_day_mh_findings[idx] += 1

    rules_agg = {
        rule: _item_aggregate_entry(items, day_numbers)
        for rule, items in by_rule(findings).items()
    }
    lists_agg = {
        list_name: _item_aggregate_entry(items, day_numbers)
        for list_name, items in by_list(findings).items()
    }

    n4_bins, popular_summary = _n4_and_popular_stats(result, url_score, popular_rank)

    # Strip start/end timestamps from source coverage so zero timestamps ever enter aggregates.
    sanitized_sources = {
        s: {"records": int(info.get("records", 0)), "hours": float(info.get("hours", 0.0))}
        if info.get("records", 0)
        else {"records": 0}
        for s, info in cov["sources"].items()
    }

    return {
        "corpus": CORPUS,
        "counting_unit": "grouped Finding per rule, device_ref, destination and fixed UTC hour (design 6.1)",
        "device_days": len(days),
        "meets_minimum_14": len(days) >= MIN_DEVICE_DAYS,
        "files": len(getattr(result, "files", ())),
        "events": len(getattr(result, "dns", ())) + len(getattr(result, "connections", ())),
        "dns_events": len(getattr(result, "dns", ())),
        "connection_events": len(getattr(result, "connections", ())),
        "events_per_source": dict(sorted(per_source.items())),
        "events_per_source_event_id": cov["events"],
        "skipped_per_source_reason": cov["skipped"],
        "per_device_day": [
            {
                "device_day": n,
                "events": per_day_events[n],
                "findings": per_day_findings[n],
                "medium_or_higher_findings": per_day_mh_findings[n],
            }
            for n in range(1, len(days) + 1)
        ],
        "coverage": {
            "sources": sanitized_sources,
            "import_hours": cov["import_hours"],
            "baseline": cov["baseline"],
            "detections": cov["detections"],
            "not_visible": cov["not_visible"],
            "not_run": dict(sorted((not_run or {}).items())),
            "firewall_time_basis": cov["firewall_time_basis"],
        },
        "n4_score_bins": n4_bins,
        "popular_dns": popular_summary,
        "rules": rules_agg,
        "lists": lists_agg,
    }


# Labels (§4.5) -----------------------------------------------------------------------------

def label_template(findings: list[Finding]) -> dict[str, Any]:
    rules_tpl: dict[str, Any] = {}
    for rule, items in by_rule(findings).items():
        entry: dict[str, Any] = {"findings": len(items), "label": None}
        if rule in BLOCKLIST_ITEMS:
            entry["security_product_confirmed"] = 0
        rules_tpl[rule] = entry

    lists_tpl: dict[str, Any] = {}
    for list_name, items in by_list(findings).items():
        lists_tpl[list_name] = {
            "findings": len(items),
            "label": None,
            "security_product_confirmed": 0,
        }

    return {
        "allowed_labels": list(LABELS),
        "how": (
            'Give each alerting rule and list one label, or split it: '
            '{"groups": [{"findings": [1, 2], "label": "..."}, ...]} using the 1-based finding '
            "numbers shown in review.html; cover every finding exactly once. For N1 and lists, "
            "set security_product_confirmed to the number of suspected_malicious findings also "
            "flagged locally by the installed security product (design §4.5)."
        ),
        "rules": rules_tpl,
        "lists": lists_tpl,
    }


def _serialise_items(items: list[Finding], dayset: set[date]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for idx, f in enumerate(items, start=1):
        on_day = _moment(f.first).date() in dayset
        out.append(
            {
                "number": idx,
                "first": f.first,
                "events": f.events,
                "base_severity": f.base_severity,
                "on_device_day": on_day,
                "medium_or_higher": is_medium_or_higher(f.base_severity),
            }
        )
    return out


def serialise_findings(findings: list[Finding], days: list[date]) -> dict[str, Any]:
    dayset = set(days)
    return {
        "rules": {rule: _serialise_items(items, dayset) for rule, items in by_rule(findings).items()},
        "lists": {name: _serialise_items(items, dayset) for name, items in by_list(findings).items()},
    }


def _apply_item_labels(
    item_id: str,
    stored_items: list[dict[str, Any]],
    entry: dict[str, Any] | None,
    *,
    is_blocklist: bool,
) -> dict[str, Any]:
    if not entry or not isinstance(entry, dict):
        raise ValueError(f"labels_missing_item:{item_id}")

    total = len(stored_items)
    groups = entry.get("groups") or [{"findings": list(range(1, total + 1)), "label": entry.get("label")}]
    label_by_number: dict[int, str] = {}
    seen: list[int] = []
    for group in groups:
        if not isinstance(group, dict) or group.get("label") not in LABELS:
            raise ValueError(f"labels_invalid_label:{item_id}")
        numbers = group.get("findings") or []
        if not isinstance(numbers, list) or not numbers:
            raise ValueError(f"labels_split_incomplete:{item_id}")
        for num in numbers:
            if not isinstance(num, int) or isinstance(num, bool):
                raise ValueError(f"labels_split_incomplete:{item_id}")
            seen.append(num)
            label_by_number[num] = group["label"]

    if sorted(seen) != list(range(1, total + 1)):
        raise ValueError(f"labels_split_incomplete:{item_id}")

    all_counts: Counter[str] = Counter()
    on_counts: Counter[str] = Counter()
    on_mh_counts: Counter[str] = Counter()

    for item in stored_items:
        num = int(item["number"])
        lbl = label_by_number[num]
        all_counts[lbl] += 1
        if item.get("on_device_day"):
            on_counts[lbl] += 1
            if item.get("medium_or_higher"):
                on_mh_counts[lbl] += 1

    out: dict[str, Any] = {
        "labels": dict(all_counts),
        "on_device_days": {
            "labels": dict(on_counts),
            "medium_or_higher_labels": dict(on_mh_counts),
        },
    }
    if is_blocklist:
        confirmed = entry.get("security_product_confirmed", 0)
        if (
            not isinstance(confirmed, int)
            or isinstance(confirmed, bool)
            or not (0 <= confirmed <= all_counts.get("suspected_malicious", 0))
        ):
            raise ValueError(f"labels_invalid_confirmed:{item_id}")
        out["security_product_confirmed"] = confirmed
    elif "security_product_confirmed" in entry:
        raise ValueError(f"labels_unexpected_confirmed:{item_id}")

    return out


def apply_labels(stored: dict[str, Any], labels: dict[str, Any]) -> dict[str, dict[str, dict[str, Any]]]:
    """Validate and apply labels for every alerting rule and list; returns per-item label breakdowns."""
    if "rules" not in stored and all(isinstance(v, list) for v in stored.values()):
        stored_rules = stored
        stored_lists: dict[str, list[dict[str, Any]]] = {}
    else:
        stored_rules = stored.get("rules") or {}
        stored_lists = stored.get("lists") or {}

    given_rules = labels.get("rules") or {}
    given_lists = labels.get("lists") or {}

    rules_out: dict[str, dict[str, Any]] = {}
    for rule, items in stored_rules.items():
        rules_out[rule] = _apply_item_labels(
            rule,
            items,
            given_rules.get(rule),
            is_blocklist=(rule in BLOCKLIST_ITEMS),
        )

    lists_out: dict[str, dict[str, Any]] = {}
    for list_name, items in stored_lists.items():
        lists_out[list_name] = _apply_item_labels(
            list_name,
            items,
            given_lists.get(list_name),
            is_blocklist=True,
        )

    return {"rules": rules_out, "lists": lists_out}


# Local review page (§4.5) ------------------------------------------------------------------

def _short(value: Any) -> str:
    text = "" if value is None else str(value)
    return text if len(text) <= MAX_VALUE else text[:MAX_VALUE] + " …"


def _matching_records(finding: Finding, result) -> tuple[list[dict[str, Any]], Counter[str]]:
    """Find up to 3 matching records and count process image names for local owner review."""
    from app.engines.network_windows.detections import split_name

    matched: list[dict[str, Any]] = []
    processes: Counter[str] = Counter()

    for r in getattr(result, "dns", ()):
        if r.time[:13] != finding.hour and not (finding.first <= r.time <= finding.last):
            continue
        split = split_name(r.query_name)
        reg_dom = split[0] if split else r.query_name
        ip_hit = finding.dest_type == "ip" and finding.dest in getattr(r, "answers", ())
        dom_hit = finding.dest_type == "domain" and (finding.dest == reg_dom or finding.dest == r.query_name)
        if ip_hit or dom_hit:
            if getattr(r, "image_name", None):
                processes[r.image_name] += 1
            if len(matched) < 3:
                matched.append(
                    {
                        "source": r.source,
                        "time": r.time,
                        "event_id": r.event_id,
                        "query_name": r.query_name,
                        "query_type": r.query_type,
                        "status": r.status,
                        "answers": ", ".join(r.answers),
                        "image_name": r.image_name,
                    }
                )

    for r in getattr(result, "connections", ()):
        if r.time[:13] != finding.hour and not (finding.first <= r.time <= finding.last):
            continue
        ip_hit = finding.dest_type == "ip" and r.remote_ip == finding.dest
        dom_hit = finding.dest_type == "domain" and r.remote_name == finding.dest
        if ip_hit or dom_hit:
            if getattr(r, "image_name", None):
                processes[r.image_name] += 1
            if len(matched) < 3:
                matched.append(
                    {
                        "source": r.source,
                        "time": r.time,
                        "direction": r.direction,
                        "action": r.action,
                        "protocol": r.protocol,
                        "remote_ip": r.remote_ip,
                        "remote_port": r.remote_port,
                        "image_name": r.image_name,
                    }
                )

    return matched, processes


def _render_item_section(
    item_id: str,
    title: str,
    items: list[Finding],
    result,
    dayset: set[date],
) -> str:
    esc = html.escape
    on = sum(1 for f in items if _moment(f.first).date() in dayset)
    days_with = len({_moment(f.first).date() for f in items} & dayset)
    dest_counter = Counter(f.dest for f in items if f.dest)
    proc_counter: Counter[str] = Counter()
    records_by_pos: dict[int, list[dict[str, Any]]] = {}

    for pos, f in enumerate(items):
        recs, procs = _matching_records(f, result)
        records_by_pos[pos] = recs
        proc_counter.update(procs)

    parts = [
        f'<section class="rule"><h2>{esc(item_id)} — {esc(title)}</h2>',
        f"<p>Findings: {len(items)} ({on} on device-days, {len(items) - on} outside); "
        f"device-days with findings: {days_with}.</p>",
    ]

    top_dests = "<br>".join(f"{n}× {esc(_short(d))}" for d, n in dest_counter.most_common(5)) or "none"
    top_procs = "<br>".join(f"{n}× {esc(_short(p))}" for p, n in proc_counter.most_common(5)) or "none"
    parts.append(
        "<details><summary>Most frequent destinations and processes</summary>"
        f"<table><tr><th>Destinations</th><td>{top_dests}</td></tr>"
        f"<tr><th>Processes</th><td>{top_procs}</td></tr></table></details>"
    )

    listing = "".join(
        f"<tr><td>{n}</td><td>{esc(f.first)}</td><td>{esc(f.base_severity)}</td>"
        f"<td>{esc(f.dest_type)}:{esc(_short(f.dest))}</td><td>{f.events}</td></tr>"
        for n, f in enumerate(items, start=1)
    )
    parts.append(
        "<details><summary>All findings (number, first event UTC, base severity, destination, events)</summary>"
        f"<table>{listing}</table></details>"
    )

    for pos in example_indices(len(items)):
        f = items[pos]
        parts.append(
            f'<div class="example"><h3>Finding {pos + 1} — {esc(f.first)} UTC, '
            f'base severity {esc(f.base_severity)}, {f.events} event(s)</h3>'
        )
        summary_facts = {
            "dest_type": f.dest_type,
            "destination": _short(f.dest),
            "reasons": sorted(f.reasons),
            "details": f.details,
        }
        parts.append(f"<p>Facts: {esc(json.dumps(summary_facts, ensure_ascii=False))}</p>")
        for rec in records_by_pos.get(pos, ())[:3]:
            cells = "".join(
                f"<tr><th>{esc(str(k))}</th><td>{esc(_short(v))}</td></tr>"
                for k, v in rec.items()
                if v not in (None, "")
            )
            parts.append(f"<table>{cells}</table>")
        parts.append("</div>")

    parts.append("</section>")
    return "\n".join(parts)


def review_html(findings: list[Finding], result, days: list[date]) -> str:
    """Render local-only HTML review page with per-rule and per-list summaries and up to 10 examples."""
    esc = html.escape
    dayset = set(days)
    parts = [
        '<!doctype html><meta charset="utf-8"><title>network.windows v1 owner review</title>',
        "<style>body{font:14px system-ui,sans-serif;margin:16px;max-width:1100px;color:#111;background:#fff}"
        "table{border-collapse:collapse;margin:6px 0}td,th{border:1px solid #ccc;padding:3px 6px;"
        "vertical-align:top;text-align:left;font-family:ui-monospace,monospace;font-size:12px;"
        "white-space:pre-wrap;word-break:break-all}.rule{border-top:3px solid #333;margin-top:28px}"
        ".example{margin:10px 0 18px}</style>",
        "<h1>network.windows v1 — owner review (local only, never commit or share)</h1>",
        f"<p>{esc(CORPUS)}. Device-days: {len(days)}. Give one label per alerting rule and list in "
        "<code>labels.json</code> (benign_explained, unexplained, suspected_malicious), or split by finding number.</p>",
    ]
    for rule, items in by_rule(findings).items():
        parts.append(_render_item_section(rule, RULE_TITLES.get(rule, rule), items, result, dayset))
    for list_name, items in by_list(findings).items():
        parts.append(_render_item_section(f"list:{list_name}", LIST_TITLES.get(list_name, list_name), items, result, dayset))
    return "\n".join(parts)


# Frozen inputs & command line --------------------------------------------------------------

def check_logs_dir(path: Path) -> Path:
    path = Path(path).resolve()
    if not path.is_dir():
        raise SystemExit("logs_dir_not_found")
    if path == ROOT or ROOT in path.parents:
        raise SystemExit("logs_dir_inside_repository")
    return path


def _load_env_key() -> None:
    from app.engines.host.pseudonyms import KEY_ENV
    if os.getenv(KEY_ENV):
        return
    env = ROOT / ".env"
    if env.is_file():
        for line in env.read_text(encoding="utf-8").splitlines():
            name, sep, value = line.partition("=")
            if sep and name.strip() == KEY_ENV:
                os.environ[KEY_ENV] = value.strip()


def verify_popular_list(popular_path: Path = POPULAR_PATH, freeze_path: Path = FREEZE_PATH) -> Path:
    """Verify the local Tranco popular list matches FREEZE.json before running any rule (§4.11.4)."""
    if not freeze_path.is_file():
        raise SystemExit("freeze_missing")
    freeze = json.loads(freeze_path.read_text(encoding="utf-8"))
    expected_sha = str(freeze["popular_list"]["sha256"]).lower()
    expected_bytes = int(freeze["popular_list"]["bytes"])
    if not popular_path.is_file():
        raise SystemExit("popular_list_missing")
    raw = popular_path.read_bytes()
    if len(raw) != expected_bytes or hashlib.sha256(raw).hexdigest() != expected_sha:
        raise SystemExit("popular_list_mismatch")
    return popular_path


def _sha256_lf(path: Path) -> str:
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def verify_frozen_inputs(freeze_path: Path = FREEZE_PATH, root: Path = ROOT, lock_path: Path | None = None) -> dict:
    """§4.11.5: code and inputs must be at their FREEZE.json hashes (following dated amendments) before any rule runs."""
    if not freeze_path.is_file():
        raise SystemExit("freeze_missing")
    freeze = json.loads(freeze_path.read_text(encoding="utf-8"))
    current = {name: entry["sha256_lf"] for name, entry in freeze["inputs"].items()}
    for amendment in freeze.get("amendments") or []:
        for name, entry in (amendment.get("inputs") or {}).items():
            if current.get(name) != entry.get("previous_sha256_lf"):
                raise SystemExit("freeze_amendment_chain_broken")
            current[name] = entry["sha256_lf"]
    for name, digest in sorted(current.items()):
        path = root / name
        if not path.is_file() or _sha256_lf(path) != digest:
            raise SystemExit(f"frozen_input_mismatch:{name}")
    lock = lock_path or root / "data" / "network-blocklists-lock.json"
    if not lock.is_file() or hashlib.sha256(lock.read_bytes()).hexdigest() != freeze["blocklist_lock"]["sha256"]:
        raise SystemExit("blocklist_lock_mismatch")
    return freeze


def load_indicator_hashes() -> frozenset[str] | None:
    """N3 input as the engine gets it: the configured ETIS indicator store, read only. None when unavailable."""
    try:
        from app.core.database import SessionLocal
        from app.engines.network_windows.store import indicator_domain_hashes
        with SessionLocal() as db:
            return indicator_domain_hashes(db)
    except Exception:  # noqa: BLE001 - any failure means N3 is reported not_run, never silently empty
        return None


def discover_log_files(logs: Path) -> dict[str, list[Path]]:
    """Classify exported files in `logs` (design §1.3).

    EVTX whose name contains "sysmon" -> Sysmon reader; other EVTX -> DNS Client reader; files named
    pfirewall* -> firewall reader; *.jsonl -> connection snapshots. Anything else is ignored. A file
    given to the wrong reader is not parsed silently: its records appear in `skipped_per_source_reason`
    as `other_channel`.
    """
    found: dict[str, list[Path]] = {"dns_evtx": [], "sysmon_evtx": [], "firewall_logs": [], "snapshots": []}
    for p in sorted(logs.iterdir()):
        if not p.is_file():
            continue
        suffix, name = p.suffix.lower(), p.name.lower()
        if suffix == ".evtx":
            found["sysmon_evtx" if "sysmon" in name else "dns_evtx"].append(p)
        elif name.startswith("pfirewall"):
            found["firewall_logs"].append(p)
        elif suffix == ".jsonl":
            found["snapshots"].append(p)
    if not found["dns_evtx"]:
        raise SystemExit("no_evtx_files")
    return found


def measure(
    logs: Path,
    *,
    device_name: str | None = None,
    popular_path: Path | None = None,
    freeze_path: Path | None = None,
    lock_path: Path | None = None,
    indicator_domain_hashes: frozenset[str] | None | str = "store",
) -> dict[str, Any]:
    _load_env_key()
    from app.engines.host.pseudonyms import Pseudonymizer, load_key
    from app.engines.network_windows import blocklists, detections, devices, engine, readers

    frozen = verify_frozen_inputs(lock_path=lock_path)
    scorer = engine.load_url_scorer()
    if scorer is None:
        raise SystemExit("url_model_unavailable")
    pin = frozen["url_model"]
    if scorer.candidate_id != pin["candidate"] or scorer.threshold != pin["threshold"]:
        raise SystemExit("url_model_pin_mismatch")
    verified_popular = verify_popular_list(popular_path or POPULAR_PATH, freeze_path or FREEZE_PATH)
    popular_rank = engine.load_popular(verified_popular)
    if popular_rank is None:
        raise SystemExit("popular_list_missing")

    lists = blocklists.load(lock_path or blocklists.LOCK, ROOT)
    if lists.errors:
        raise SystemExit("blocklist_verify_failed")

    if indicator_domain_hashes == "store":
        indicator_domain_hashes = load_indicator_hashes()

    read = readers.read_import(**discover_log_files(logs))
    evtx_computers = {r.computer for r in [*read.dns, *read.connections] if r.computer}
    fallback_device = (
        device_name
        or (next(iter(evtx_computers)) if len(evtx_computers) == 1 else None)
        or devices.default_device_name()
        or "local-pc"
    )
    pseudo = Pseudonymizer(load_key())
    devices.pseudonymise(read, pseudo, device_name=fallback_device)

    det = detections.run(
        read,
        ip_lists=lists.lookup if lists.lists else None,
        indicator_domain_hashes=indicator_domain_hashes,
        url_score=scorer.score,
        url_threshold=scorer.threshold,
        popular_rank=popular_rank,
    )
    findings = group_findings(det.alerts)
    days = device_days(read)
    agg = aggregates(
        read,
        days,
        findings,
        not_run=det.not_run,
        url_score=scorer.score,
        popular_rank=popular_rank,
    )
    agg["indicator_store_hashes"] = None if indicator_domain_hashes is None else len(indicator_domain_hashes)

    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "aggregates.pending.json").write_text(json.dumps(agg, indent=1) + "\n", encoding="utf-8")
    (OUT / "findings.local.json").write_text(
        json.dumps(serialise_findings(findings, days), indent=1) + "\n",
        encoding="utf-8",
    )
    (OUT / "review.html").write_text(review_html(findings, read, days), encoding="utf-8")
    labels_file = OUT / "labels.json"
    if not labels_file.exists():
        labels_file.write_text(json.dumps(label_template(findings), indent=1) + "\n", encoding="utf-8")
    return agg


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--logs", type=Path)
    parser.add_argument("--apply-labels", action="store_true")
    args = parser.parse_args(argv)

    if args.apply_labels:
        stored = json.loads((OUT / "findings.local.json").read_text(encoding="utf-8"))
        labels = json.loads((OUT / "labels.json").read_text(encoding="utf-8"))
        applied = apply_labels(stored, labels)
        agg = json.loads((OUT / "aggregates.pending.json").read_text(encoding="utf-8"))

        for rule, updates in applied["rules"].items():
            agg["rules"][rule]["labels"] = updates["labels"]
            agg["rules"][rule]["on_device_days"]["labels"] = updates["on_device_days"]["labels"]
            agg["rules"][rule]["on_device_days"]["medium_or_higher_labels"] = updates["on_device_days"]["medium_or_higher_labels"]
            if "security_product_confirmed" in updates:
                agg["rules"][rule]["security_product_confirmed"] = updates["security_product_confirmed"]

        for list_name, updates in applied["lists"].items():
            agg["lists"][list_name]["labels"] = updates["labels"]
            agg["lists"][list_name]["on_device_days"]["labels"] = updates["on_device_days"]["labels"]
            agg["lists"][list_name]["on_device_days"]["medium_or_higher_labels"] = updates["on_device_days"]["medium_or_higher_labels"]
            agg["lists"][list_name]["security_product_confirmed"] = updates["security_product_confirmed"]

        (OUT / "aggregates.labelled.json").write_text(json.dumps(agg, indent=1) + "\n", encoding="utf-8")
        print(
            json.dumps(
                {
                    "labelled_rules": len(applied["rules"]),
                    "labelled_lists": len(applied["lists"]),
                }
            )
        )
        return 0

    if not args.logs:
        parser.error("--logs is required")
    agg = measure(check_logs_dir(args.logs))
    print(
        json.dumps(
            {
                "files": agg["files"],
                "events": agg["events"],
                "device_days": agg["device_days"],
                "rules_with_findings": len(agg["rules"]),
                "lists_with_findings": len(agg["lists"]),
                "findings": sum(r["findings"] for r in agg["rules"].values()),
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
