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
