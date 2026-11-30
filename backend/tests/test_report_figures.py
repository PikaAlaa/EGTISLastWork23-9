"""Unit tests for evaluation/report_figures.py with small invented fixtures and committed aggregates."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import socket
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation import report_figures  # noqa: E402


def _write_invented_fixtures(reports_root: Path, *, include_host_net_validation: bool = False) -> None:
    """Create small INVENTED aggregate JSON fixtures matching the committed aggregate schemas."""
    v4_dir = reports_root / "2026-10-v4"
    v4_dir.mkdir(parents=True, exist_ok=True)
    (v4_dir / "url_v4_deployment_completion.json").write_text(
        json.dumps(
            {
                "deployment": {
                    "candidate_id": "invented_cand_01",
                    "threshold": 0.95,
                },
                "before_after": {
                    "before": {
                        "phreshphish_test": {
                            "tp": 10,
                            "phishing_n": 100,
                            "recall": 0.10,
                            "total_fp": 2,
                            "benign_n": 200,
                            "total_fpr": 0.01,
                            "non_model_fp": 2,
                            "model_added_fp": 0,
                            "model_added_fpr": 0.0,
                            "runtime_abstentions": 1,
                        },
                        "etis_grouped_validation": {
                            "tp": 5,
                            "phishing_n": 50,
                            "recall": 0.10,
                            "total_fp": 1,
                            "benign_n": 100,
                            "total_fpr": 0.01,
                            "non_model_fp": 1,
                            "model_added_fp": 0,
                            "model_added_fpr": 0.0,
                            "runtime_abstentions": 0,
                        },
                    },
                    "after": {
                        "phreshphish_test": {
                            "tp": 40,
                            "phishing_n": 100,
                            "recall": 0.40,
                            "total_fp": 3,
                            "benign_n": 200,
                            "total_fpr": 0.015,
                            "non_model_fp": 2,
                            "model_added_fp": 1,
                            "model_added_fpr": 0.005,
                            "runtime_abstentions": 1,
                        },
                        "etis_grouped_validation": {
                            "tp": 12,
                            "phishing_n": 50,
                            "recall": 0.24,
                            "total_fp": 2,
                            "benign_n": 100,
                            "total_fpr": 0.02,
                            "non_model_fp": 1,
                            "model_added_fp": 1,
                            "model_added_fpr": 0.01,
                            "runtime_abstentions": 0,
                        },
                    },
                },
                "checks": {
                    "pytest_passed": 100,
                    "pytest_failed": 0,
                    "query_invariance_40": 40,
                    "replays": {
                        "detection_passed": 10,
                        "detection_total": 10,
                        "robustness_passed": 5,
                        "robustness_total": 5,
                        "followup_passed": 8,
                        "followup_total": 8,
                    },
                    "host_probes": {"hosts": 17, "medium_or_high": 0},
                    "query_path_low": 20,
                    "query_path_raw_alerts": 0,
                    "scanner_matches": 50,
                    "scanner_mismatches": 0,
                },
            }
        ),
        encoding="utf-8",
    )
    (v4_dir / "summary.json").write_text(
        json.dumps(
            {
                "pattern_acceptance": {
                    "cohorts": {
                        "phreshphish_test": {
                            "benign_flag_counts": {
                                "ip_address_host": 0,
                                "userinfo_in_url": 0,
                                "non_standard_port": 0,
                                "punycode_domain": 3,
                                "no_https": 12,
                                "suspicious_path_keyword": 25,
                                "long_url": 8,
                                "many_subdomains": 9,
                            }
                        },
                        "etis_grouped_validation": {
                            "benign_flag_counts": {
                                "ip_address_host": 0,
                                "userinfo_in_url": 0,
                                "non_standard_port": 0,
                                "punycode_domain": 1,
                                "no_https": 0,
                                "suspicious_path_keyword": 0,
                                "long_url": 0,
                                "many_subdomains": 0,
                            }
                        },
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    mal_dir = reports_root / "2026-11-malware-v1"
    mal_dir.mkdir(parents=True, exist_ok=True)

    def _cand(name: str, tpr: float, fpr: float) -> dict:
        return {
            "family": name,
            "candidate": name,
            "threshold": 0.98,
            "gate_1_validation_fpr_at_most_0.2pct": fpr <= 0.002,
            "gate_2_validation_tpr_at_least_70pct": tpr >= 0.70,
            "calibration": {"pooled": {"benign": 1000, "malicious": 1000, "false_positives": 1, "true_positives": int(tpr * 1000), "fpr": 0.001, "tpr": tpr}},
            "validation": {
                "pooled": {
                    "benign": 1000,
                    "malicious": 1000,
                    "false_positives": int(fpr * 1000),
                    "true_positives": int(tpr * 1000),
                    "fpr": fpr,
                    "tpr": tpr,
                    "roc_auc": 0.99,
                    "pr_auc": 0.99,
                    "tpr_at_1pct_fpr": min(1.0, tpr + 0.1),
                },
                "per_type": {
                    pe: {
                        "benign": 300,
                        "malicious": 300,
                        "false_positives": 1,
                        "true_positives": int(tpr * 300),
                        "fpr": fpr,
                        "tpr": tpr,
                        "roc_auc": 0.99,
                        "pr_auc": 0.99,
                        "tpr_at_1pct_fpr": min(1.0, tpr + 0.1),
                    }
                    for pe in ("Win32", "Win64", "Dot_Net")
                },
                "per_week": {
                    wk: {
                        "benign": 250,
                        "malicious": 250,
                        "false_positives": 1,
                        "true_positives": int(tpr * 250),
                        "fpr": fpr,
                        "tpr": tpr,
                    }
                    for wk in ("49", "50", "51", "52")
                },
                "top20_family_recall": {
                    "invented_fam_a": {"malicious": 100, "detected": int(tpr * 100), "recall": tpr},
                    "invented_fam_b": {"malicious": 80, "detected": int(tpr * 80), "recall": tpr},
                },
            },
        }

    (mal_dir / "validation_report.json").write_text(
        json.dumps(
            {
                "rows": {
                    "train": {"total": 10000, "malicious": 5000},
                    "calibration": {"total": 2000, "malicious": 1000},
                    "validation": {"total": 2000, "malicious": 1000},
                },
                "training_rows": {
                    "L1_and_L2": {"rows": 5000, "labels": {"0": 2500, "1": 2500}},
                    "LR": {"rows": 1250, "labels": {"0": 625, "1": 625}},
                },
                "candidates": {
                    "LR": _cand("LR_C0.01", 0.40, 0.001),
                    "L1": _cand("L1", 0.84, 0.001),
                    "L2": _cand("L2_128_0.1", 0.86, 0.001),
                },
                "validation_families": {
                    "top20": [
                        {"family": "invented_fam_a", "malicious": 100},
                        {"family": "invented_fam_b", "malicious": 80},
                    ]
                },
            }
        ),
        encoding="utf-8",
    )

    if include_host_net_validation:
        host_dir = reports_root / "2026-11-host-v1"
        host_dir.mkdir(parents=True, exist_ok=True)
        (host_dir / "validation_report.json").write_text(
            json.dumps(
                {
                    "rules": {
                        "H1": {"detected_samples": 4, "expected_samples": 5, "benign_alerts_per_day": 0.0},
                    }
                }
            ),
            encoding="utf-8",
        )
        net_dir = reports_root / "2026-11-network-windows-v1"
        net_dir.mkdir(parents=True, exist_ok=True)
        (net_dir / "validation_report.json").write_text(
            json.dumps(
                {
                    "rules": {
                        "N1": {"positive_tests_passed": 3, "negative_tests_passed": 3, "benign_alerts_per_day": 0.0},
                    }
                }
            ),
            encoding="utf-8",
        )


def test_report_figures_with_invented_fixtures_is_deterministic_and_offline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Block all network socket resolution/connections to prove offline operation.
    def _deny_net(*args, **kwargs):
        raise AssertionError("Network access is forbidden in report_figures")

    monkeypatch.setattr(socket, "create_connection", _deny_net)
    monkeypatch.setattr(socket, "getaddrinfo", _deny_net)

    reports_root = tmp_path / "reports"
    out_dir_1 = tmp_path / "out1"
    out_dir_2 = tmp_path / "out2"
    _write_invented_fixtures(reports_root, include_host_net_validation=False)

    manifest_1 = report_figures.build_report_figures(reports_root=reports_root, output_dir=out_dir_1)
    manifest_2 = report_figures.build_report_figures(reports_root=reports_root, output_dir=out_dir_2)

    assert len(manifest_1["charts"]) == 6
    assert len(manifest_1["skipped"]) == 4  # host manifest, host val, net manifest, net val

    # Every file in out_dir_1 and out_dir_2 must be byte-for-byte identical.
    files_1 = sorted(p.name for p in out_dir_1.iterdir())
    files_2 = sorted(p.name for p in out_dir_2.iterdir())
    assert files_1 == files_2
    for fname in files_1:
        if fname == "manifest.json":
            continue
        b1 = (out_dir_1 / fname).read_bytes()
        b2 = (out_dir_2 / fname).read_bytes()
        assert hashlib.sha256(b1).hexdigest() == hashlib.sha256(b2).hexdigest(), f"Non-deterministic output: {fname}"
        if fname.endswith(".png"):
            assert b1.startswith(b"\x89PNG\r\n\x1a\n") and b"IEND" in b1
        elif fname.endswith(".svg"):
            text = b1.decode("utf-8")
            assert text.startswith("<svg ") and text.strip().endswith("</svg>")


def test_every_table_lists_source_file_and_field_underneath(tmp_path: Path) -> None:
    reports_root = tmp_path / "reports"
    out_dir = tmp_path / "out"
    _write_invented_fixtures(reports_root, include_host_net_validation=True)

    manifest = report_figures.build_report_figures(reports_root=reports_root, output_dir=out_dir)
    assert len(manifest["charts"]) == 8  # includes host_v1_validation_metrics and network_v1_validation_metrics

    md_text = (out_dir / "report_tables.md").read_text(encoding="utf-8")
    table_sections = [sec for sec in md_text.split("### Table ") if sec.strip() and not sec.lstrip().startswith("# ")]
    assert len(table_sections) == 10

    for sec in table_sections:
        title_line = sec.splitlines()[0].strip()
        assert "**Source file and field of every number in this table:**" in sec, (
            f"Table {title_line!r} is missing its source file and field block"
        )
        source_block = sec.split("**Source file and field of every number in this table:**", 1)[1]
        source_bullets = [
            line for line in source_block.splitlines() if line.startswith("- `") and " — source: `" in line
        ]
        assert source_bullets, f"Table {title_line!r} has zero source-field bullets"
        for bullet in source_bullets:
            assert "evaluation/reports/" in bullet and "` :: `" in bullet


def test_report_figures_runs_on_committed_repository_aggregates(tmp_path: Path) -> None:
    out_dir = tmp_path / "repo_figures"
    manifest = report_figures.build_report_figures(output_dir=out_dir)
    assert (out_dir / "report_tables.md").is_file()
    assert len(manifest["charts"]) == 6
    # Host and network post-measurement validation_report.json are not yet committed and must be reported as skipped.
    skipped_text = "\n".join(manifest["skipped"])
    assert "2026-11-host-v1/validation_report.json" in skipped_text
    assert "2026-11-network-windows-v1/validation_report.json" in skipped_text


# Review additions: every table number traces to its source field; missing files are skipped. -------

import re  # noqa: E402

SOURCES = (
    "2026-10-v4/url_v4_deployment_completion.json",
    "2026-10-v4/summary.json",
    "2026-11-malware-v1/validation_report.json",
    "2026-11-host-v1/technique_manifest.json",
    "2026-11-host-v1/validation_report.json",
    "2026-11-network-windows-v1/expected_detections.json",
    "2026-11-network-windows-v1/validation_report.json",
)
_NUMBER = r"-?\d[\d,]*(?:\.\d+)?%?"
_NUMERIC_CELL = re.compile(rf"^{_NUMBER}(?: / {_NUMBER})*$")
_BULLET = re.compile(r"^- `(?P<label>[^`]+)` = `(?P<rendered>[^`]+)` — source: `(?P<file>[^`]+)` :: `(?P<field>[^`]+)`$")


def _write_all_invented_sources(reports_root: Path) -> None:
    """All seven sources, with invented counts (the two manifests use the committed counts schema)."""
    _write_invented_fixtures(reports_root, include_host_net_validation=True)
    (reports_root / "2026-11-host-v1" / "technique_manifest.json").write_text(json.dumps({"counts": {
        "paths": 31, "samples": 30, "duplicate_paths": 1, "labelled": 27, "excluded_undetermined": 3,
        "development": 14, "labelled_development": 13, "report": 16, "labelled_report": 14}}), encoding="utf-8")
    (reports_root / "2026-11-network-windows-v1" / "expected_detections.json").write_text(json.dumps({"counts": {
        "samples": 30, "labelled": 27, "development": 14, "report": 16,
        "rules_with_expected_development_files": 0, "samples_with_network_techniques_not_mapped": 2}}),
        encoding="utf-8")


def _tables(md_text: str) -> list[tuple[str, list[list[str]], list[dict]]]:
    out = []
    for section in md_text.split("### Table ")[1:]:
        title = section.splitlines()[0].strip()
        body, _, sources = section.partition("**Source file and field of every number in this table:**")
        rows = [[c.strip() for c in line.strip().strip("|").split("|")] for line in body.splitlines()
                if line.startswith("| ")][1:]  # drop the header row; the separator row is filtered below
        rows = [r for r in rows if not all(set(c) <= {"-"} for c in r)]
        bullets = []
        for line in sources.splitlines():
            if line.startswith("- `"):
                match = _BULLET.match(line)
                assert match, f"{title}: unparseable source line {line!r}"
                bullets.append(match.groupdict())
        out.append((title, rows, bullets))
    return out


def _field(data, path: str):
    for part in path.split("."):
        data = data[part]
    return data


def _matches(rendered: str, value: float) -> bool:
    """The rendered text is the source value, formatted (thousands separators, percent, rounding)."""
    text = rendered.replace(",", "")
    scale = 100.0 if text.endswith("%") else 1.0
    text = text.rstrip("%")
    decimals = len(text.split(".", 1)[1]) if "." in text else 0
    return abs(float(text) - float(value) * scale) <= 0.5 * 10 ** -decimals + 1e-12


def test_every_table_number_equals_its_source_field(tmp_path: Path) -> None:
    reports_root, out_dir = tmp_path / "reports", tmp_path / "out"
    _write_all_invented_sources(reports_root)
    report_figures.build_report_figures(reports_root=reports_root, output_dir=out_dir)
    tables = _tables((out_dir / "report_tables.md").read_text(encoding="utf-8"))
    assert len(tables) == 12
    for title, rows, bullets in tables:
        assert bullets, title
        for bullet in bullets:
            assert bullet["file"].startswith("evaluation/reports/"), title
            source = json.loads((reports_root / bullet["file"].removeprefix("evaluation/reports/")).read_text(
                encoding="utf-8"))
            value = _field(source, bullet["field"])
            assert _matches(bullet["rendered"], value), f"{title}: {bullet} != {value!r}"
        # Every number in the table body is one of its sourced values, each used exactly once, in order.
        cells = [n for row in rows for cell in row if _NUMERIC_CELL.match(cell) for n in cell.split(" / ")]
        assert cells == [b["rendered"] for b in bullets], title


def test_every_table_number_equals_its_source_field_on_committed_aggregates(tmp_path: Path) -> None:
    out_dir = tmp_path / "out"
    report_figures.build_report_figures(output_dir=out_dir)
    tables = _tables((out_dir / "report_tables.md").read_text(encoding="utf-8"))
    assert tables
    for title, rows, bullets in tables:
        for bullet in bullets:
            source = json.loads((ROOT / bullet["file"]).read_text(encoding="utf-8"))
            assert _matches(bullet["rendered"], _field(source, bullet["field"])), f"{title}: {bullet}"
        cells = [n for row in rows for cell in row if _NUMERIC_CELL.match(cell) for n in cell.split(" / ")]
        assert cells == [b["rendered"] for b in bullets], title


@pytest.mark.parametrize("missing", SOURCES)
def test_each_missing_source_is_skipped_and_the_rest_still_render(tmp_path: Path, missing: str) -> None:
    reports_root, out_dir = tmp_path / "reports", tmp_path / "out"
    _write_all_invented_sources(reports_root)
    full = report_figures.build_report_figures(reports_root=reports_root, output_dir=tmp_path / "full")
    full_tables = len(_tables((tmp_path / "full" / "report_tables.md").read_text(encoding="utf-8")))
    (reports_root / missing).unlink()
    manifest = report_figures.build_report_figures(reports_root=reports_root, output_dir=out_dir)
    md_text = (out_dir / "report_tables.md").read_text(encoding="utf-8")
    assert [m for m in manifest["skipped"] if f"evaluation/reports/{missing}" in m], manifest["skipped"]
    assert len(manifest["skipped"]) == len(full["skipped"]) + 1
    assert f"source: `evaluation/reports/{missing}`" not in md_text
    assert 0 < len(_tables(md_text)) < full_tables
    assert all((out_dir / Path(c["svg"]).name).is_file() for c in manifest["charts"])


def test_all_sources_missing_gives_an_empty_report_not_an_error(tmp_path: Path) -> None:
    manifest = report_figures.build_report_figures(reports_root=tmp_path / "empty", output_dir=tmp_path / "out")
    assert manifest["charts"] == [] and len(manifest["skipped"]) == len(SOURCES)
    assert "### Table" not in (tmp_path / "out" / "report_tables.md").read_text(encoding="utf-8")


def test_a_present_file_missing_a_field_fails_loudly(tmp_path: Path) -> None:
    reports_root = tmp_path / "reports"
    _write_all_invented_sources(reports_root)
    path = reports_root / "2026-11-host-v1" / "technique_manifest.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    del data["counts"]["labelled"]
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(KeyError, match="counts.labelled"):
        report_figures.build_report_figures(reports_root=reports_root, output_dir=tmp_path / "out")


def test_manifest_does_not_record_an_absolute_local_path(tmp_path: Path) -> None:
    manifest = report_figures.build_report_figures(reports_root=tmp_path / "empty", output_dir=tmp_path / "out")
    written = json.loads((tmp_path / "out" / "manifest.json").read_text(encoding="utf-8"))
    for recorded in (manifest["output_dir"], written["output_dir"]):
        assert not Path(recorded).is_absolute() and str(tmp_path) not in recorded
