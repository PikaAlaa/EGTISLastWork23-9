"""Build deterministic report charts (PNG + SVG) and Markdown tables from committed evaluation aggregates only.

Reads only committed aggregate JSON files under `evaluation/reports/`:
- `evaluation/reports/2026-10-v4/url_v4_deployment_completion.json`
- `evaluation/reports/2026-10-v4/summary.json`
- `evaluation/reports/2026-11-malware-v1/validation_report.json`
- `evaluation/reports/2026-11-host-v1/technique_manifest.json` and `validation_report.json` (when present)
- `evaluation/reports/2026-11-network-windows-v1/expected_detections.json` and `validation_report.json` (when present)

Missing aggregate files are skipped with an explicit message. No raw dataset, model binary, or network
resource is ever accessed. Output defaults to ignored `evaluation/local-results/report-figures/`.
Every number in every Markdown table lists its exact source file and JSON field path directly underneath.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import html
import json
from pathlib import Path
import struct
from typing import Any
import zlib

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_REPORTS_ROOT = ROOT / "evaluation" / "reports"
DEFAULT_OUTPUT_DIR = ROOT / "evaluation" / "local-results" / "report-figures"

PALETTE_HEX = (
    "#1f4e78",
    "#2e75b6",
    "#c55a11",
    "#548235",
    "#7030a0",
)
PALETTE_RGB = (
    (31, 78, 120),
    (46, 117, 182),
    (197, 90, 17),
    (84, 130, 53),
    (112, 48, 160),
)

# Minimal 5x7 ASCII bitmap font for deterministic PNG chart labels without external font dependencies.
_FONT_5X7: dict[str, tuple[int, ...]] = {
    " ": (0, 0, 0, 0, 0, 0, 0),
    "0": (0b01110, 0b10001, 0b10011, 0b10101, 0b11001, 0b10001, 0b01110),
    "1": (0b00100, 0b01100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110),
    "2": (0b01110, 0b10001, 0b00001, 0b00110, 0b01000, 0b10000, 0b11111),
    "3": (0b11110, 0b00001, 0b00001, 0b01110, 0b00001, 0b00001, 0b11110),
    "4": (0b00010, 0b00110, 0b01010, 0b10010, 0b11111, 0b00010, 0b00010),
    "5": (0b11111, 0b10000, 0b11110, 0b00001, 0b00001, 0b10001, 0b01110),
    "6": (0b01110, 0b10000, 0b11110, 0b10001, 0b10001, 0b10001, 0b01110),
    "7": (0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b01000, 0b01000),
    "8": (0b01110, 0b10001, 0b10001, 0b01110, 0b10001, 0b10001, 0b01110),
    "9": (0b01110, 0b10001, 0b10001, 0b01111, 0b00001, 0b00001, 0b01110),
    ".": (0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b01100, 0b01100),
    "%": (0b11001, 0b11010, 0b00010, 0b00100, 0b01000, 0b01011, 0b10011),
    "-": (0b00000, 0b00000, 0b00000, 0b11111, 0b00000, 0b00000, 0b00000),
    "_": (0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b11111),
    ":": (0b00000, 0b01100, 0b01100, 0b00000, 0b01100, 0b01100, 0b00000),
    "/": (0b00001, 0b00010, 0b00010, 0b00100, 0b01000, 0b01000, 0b10000),
    "(": (0b00010, 0b00100, 0b01000, 0b01000, 0b01000, 0b00100, 0b00010),
    ")": (0b01000, 0b00100, 0b00010, 0b00010, 0b00010, 0b00100, 0b01000),
    "@": (0b01110, 0b10001, 0b10111, 0b10101, 0b10111, 0b10000, 0b01110),
    "A": (0b01110, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001),
    "B": (0b11110, 0b10001, 0b10001, 0b11110, 0b10001, 0b10001, 0b11110),
    "C": (0b01110, 0b10001, 0b10000, 0b10000, 0b10000, 0b10001, 0b01110),
    "D": (0b11100, 0b10010, 0b10001, 0b10001, 0b10001, 0b10010, 0b11100),
    "E": (0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b11111),
    "F": (0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b10000),
    "G": (0b01110, 0b10001, 0b10000, 0b10111, 0b10001, 0b10001, 0b01110),
    "H": (0b10001, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001),
    "I": (0b01110, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110),
    "J": (0b00111, 0b00010, 0b00010, 0b00010, 0b00010, 0b10010, 0b01100),
    "K": (0b10001, 0b10010, 0b10100, 0b11000, 0b10100, 0b10010, 0b10001),
    "L": (0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b11111),
    "M": (0b10001, 0b11011, 0b10101, 0b10101, 0b10001, 0b10001, 0b10001),
    "N": (0b10001, 0b11001, 0b10101, 0b10011, 0b10001, 0b10001, 0b10001),
    "O": (0b01110, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110),
    "P": (0b11110, 0b10001, 0b10001, 0b11110, 0b10000, 0b10000, 0b10000),
    "Q": (0b01110, 0b10001, 0b10001, 0b10001, 0b10101, 0b10010, 0b01101),
    "R": (0b11110, 0b10001, 0b10001, 0b11110, 0b10100, 0b10010, 0b10001),
    "S": (0b01111, 0b10000, 0b10000, 0b01110, 0b00001, 0b00001, 0b11110),
    "T": (0b11111, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100),
    "U": (0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110),
    "V": (0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01010, 0b00100),
    "W": (0b10001, 0b10001, 0b10001, 0b10101, 0b10101, 0b11011, 0b10001),
    "X": (0b10001, 0b10001, 0b01010, 0b00100, 0b01010, 0b10001, 0b10001),
    "Y": (0b10001, 0b10001, 0b01010, 0b00100, 0b00100, 0b00100, 0b00100),
    "Z": (0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b10000, 0b11111),
}


@dataclass(frozen=True)
class ChartSeries:
    name: str
    values: tuple[float, ...]


@dataclass(frozen=True)
class BarChartSpec:
    slug: str
    title: str
    subtitle: str
    categories: tuple[str, ...]
    series: tuple[ChartSeries, ...]
    y_max: float
    y_label: str
    value_suffix: str = ""
    decimals: int = 2


class SourcedNumberTracker:
    """Record every numeric value placed into a Markdown table along with its exact source file and field."""

    def __init__(self) -> None:
        self.entries: list[tuple[str, str, str, str]] = []

    def get(
        self,
        data: dict[str, Any],
        source_file: str,
        field_path: str,
        label: str,
        *,
        fmt: str = "raw",
    ) -> str:
        cur: Any = data
        for part in field_path.split("."):
            if not isinstance(cur, dict) or part not in cur:
                raise KeyError(f"Missing field {field_path!r} in {source_file}")
            cur = cur[part]
        if not isinstance(cur, (int, float)) or isinstance(cur, bool):
            raise TypeError(f"Field {field_path!r} in {source_file} is not numeric: {cur!r}")

        if fmt == "int":
            rendered = f"{int(cur):,}"
        elif fmt == "pct2":
            rendered = f"{float(cur) * 100.0:.2f}%"
        elif fmt == "pct3":
            rendered = f"{float(cur) * 100.0:.3f}%"
        elif fmt == "pct4":
            rendered = f"{float(cur) * 100.0:.4f}%"
        elif fmt == "float4":
            rendered = f"{float(cur):.4f}"
        elif fmt == "float6":
            rendered = f"{float(cur):.6f}"
        else:
            rendered = str(cur)

        self.entries.append((label, rendered, source_file, field_path))
        return rendered


def render_sourced_table(
    title: str,
    headers: list[str],
    rows: list[list[str]],
    tracker: SourcedNumberTracker,
) -> str:
    """Render a Markdown table followed immediately by the source file and field path of every number."""
    if not tracker.entries:
        raise ValueError(f"Table {title!r} has no tracked numeric sources")

    lines = [
        f"### {title}",
        "",
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join("---" for _ in headers) + " |",
    ]
    for row in rows:
        lines.append("| " + " | ".join(row) + " |")

    lines.append("")
    lines.append("**Source file and field of every number in this table:**")
    for label, rendered, source_file, field_path in tracker.entries:
        lines.append(f"- `{label}` = `{rendered}` — source: `{source_file}` :: `{field_path}`")
    lines.append("")
    return "\n".join(lines)


def render_svg_bar_chart(spec: BarChartSpec) -> str:
    """Render a deterministic grouped bar chart as SVG 1.1 XML."""
    width, height = 900, 480
    left, top, right, bottom = 90, 82, 860, 385
    plot_w = right - left
    plot_h = bottom - top
    y_max = spec.y_max if spec.y_max > 0 else 1.0

    out: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}">',
        f'  <rect x="0" y="0" width="{width}" height="{height}" fill="#ffffff"/>',
        f'  <text x="450" y="30" text-anchor="middle" font-family="sans-serif" font-size="16" font-weight="bold" fill="#111827">{html.escape(spec.title)}</text>',
        f'  <text x="450" y="50" text-anchor="middle" font-family="sans-serif" font-size="11" fill="#4b5563">{html.escape(spec.subtitle)}</text>',
        f'  <text x="22" y="{(top + bottom) // 2}" text-anchor="middle" font-family="sans-serif" font-size="12" fill="#374151" transform="rotate(-90 22 {(top + bottom) // 2})">{html.escape(spec.y_label)}</text>',
    ]

    # Horizontal gridlines and y-axis labels
    ticks = 5
    for i in range(ticks + 1):
        frac = i / ticks
        val = y_max * frac
        y = round(bottom - frac * plot_h, 2)
        label = f"{val:.{spec.decimals}f}{spec.value_suffix}"
        out.append(f'  <line x1="{left}" y1="{y}" x2="{right}" y2="{y}" stroke="#e5e7eb" stroke-width="1"/>')
        out.append(
            f'  <text x="{left - 8}" y="{y + 4}" text-anchor="end" font-family="sans-serif" font-size="10" fill="#4b5563">{html.escape(label)}</text>'
        )

    out.append(f'  <line x1="{left}" y1="{top}" x2="{left}" y2="{bottom}" stroke="#374151" stroke-width="1.5"/>')
    out.append(f'  <line x1="{left}" y1="{bottom}" x2="{right}" y2="{bottom}" stroke="#374151" stroke-width="1.5"/>')

    n_cats = max(len(spec.categories), 1)
    n_series = max(len(spec.series), 1)
    group_step = plot_w / n_cats
    group_w = group_step * 0.72
    bar_w = group_w / n_series

    for c_idx, cat in enumerate(spec.categories):
        group_x0 = left + c_idx * group_step + (group_step - group_w) / 2.0
        cat_center = round(left + (c_idx + 0.5) * group_step, 2)
        out.append(
            f'  <text x="{cat_center}" y="{bottom + 20}" text-anchor="middle" font-family="sans-serif" font-size="10" fill="#1f2937">{html.escape(cat)}</text>'
        )
        for s_idx, series in enumerate(spec.series):
            val = float(series.values[c_idx])
            clamped = max(0.0, min(val, y_max))
            bar_h = round((clamped / y_max) * plot_h, 2)
            bx = round(group_x0 + s_idx * bar_w + 1.0, 2)
            bw = round(max(bar_w - 2.0, 2.0), 2)
            by = round(bottom - bar_h, 2)
            color = PALETTE_HEX[s_idx % len(PALETTE_HEX)]
            val_label = f"{val:.{spec.decimals}f}{spec.value_suffix}"
            out.append(
                f'  <rect x="{bx}" y="{by}" width="{bw}" height="{bar_h}" fill="{color}" data-series="{html.escape(series.name)}" data-category="{html.escape(cat)}" data-value="{val}"/>'
            )
            out.append(
                f'  <text x="{round(bx + bw / 2.0, 2)}" y="{max(top - 4, round(by - 4, 2))}" text-anchor="middle" font-family="sans-serif" font-size="9" fill="#111827">{html.escape(val_label)}</text>'
            )

    # Legend
    legend_x = left
    legend_y = 445
    for s_idx, series in enumerate(spec.series):
        lx = legend_x + s_idx * 185
        color = PALETTE_HEX[s_idx % len(PALETTE_HEX)]
        out.append(f'  <rect x="{lx}" y="{legend_y - 10}" width="12" height="12" fill="{color}"/>')
        out.append(
            f'  <text x="{lx + 18}" y="{legend_y}" font-family="sans-serif" font-size="11" fill="#1f2937">{html.escape(series.name)}</text>'
        )

    out.append("</svg>\n")
    return "\n".join(out)


def _fill_rect(buf: bytearray, width: int, height: int, x0: int, y0: int, x1: int, y1: int, rgb: tuple[int, int, int]) -> None:
    cx0 = max(0, min(width, x0))
    cx1 = max(0, min(width, x1))
    cy0 = max(0, min(height, y0))
    cy1 = max(0, min(height, y1))
    if cx1 <= cx0 or cy1 <= cy0:
        return
    r, g, b = rgb
    row_span = bytes((r, g, b)) * (cx1 - cx0)
    stride = width * 3
    for y in range(cy0, cy1):
        start = y * stride + cx0 * 3
        buf[start : start + len(row_span)] = row_span


def _draw_text_5x7(
    buf: bytearray,
    width: int,
    height: int,
    x: int,
    y: int,
    text: str,
    rgb: tuple[int, int, int],
    *,
    scale: int = 1,
    center: bool = False,
) -> None:
    upper = text.upper()
    char_advance = 6 * scale
    total_w = len(upper) * char_advance
    cursor_x = x - (total_w // 2) if center else x
    for ch in upper:
        glyph = _FONT_5X7.get(ch, _FONT_5X7[" "])
        for row_idx, row_bits in enumerate(glyph):
            for col_idx in range(5):
                if (row_bits >> (4 - col_idx)) & 1:
                    px = cursor_x + col_idx * scale
                    py = y + row_idx * scale
                    _fill_rect(buf, width, height, px, py, px + scale, py + scale, rgb)
        cursor_x += char_advance


def _png_chunk(chunk_type: bytes, payload: bytes) -> bytes:
    crc = zlib.crc32(chunk_type + payload) & 0xFFFFFFFF
    return struct.pack(">I", len(payload)) + chunk_type + payload + struct.pack(">I", crc)


def render_png_bar_chart(spec: BarChartSpec) -> bytes:
    """Render a deterministic grouped bar chart as an 8-bit RGB PNG image."""
    width, height = 900, 480
    left, top, right, bottom = 90, 82, 860, 385
    plot_w = right - left
    plot_h = bottom - top
    y_max = spec.y_max if spec.y_max > 0 else 1.0

    buf = bytearray(b"\xff" * (width * height * 3))

    # Title and subtitle
    _draw_text_5x7(buf, width, height, width // 2, 18, spec.title[:68], (17, 24, 39), scale=2, center=True)
    _draw_text_5x7(buf, width, height, width // 2, 42, spec.subtitle[:96], (75, 85, 99), scale=1, center=True)

    # Gridlines & y-axis ticks
    ticks = 5
    for i in range(ticks + 1):
        frac = i / ticks
        val = y_max * frac
        y = int(round(bottom - frac * plot_h))
        _fill_rect(buf, width, height, left, y, right, y + 1, (229, 231, 235))
        label = f"{val:.{spec.decimals}f}{spec.value_suffix}"
        _draw_text_5x7(buf, width, height, max(4, left - len(label) * 6 - 8), y - 3, label, (75, 85, 99), scale=1)

    # Axes
    _fill_rect(buf, width, height, left, top, left + 2, bottom + 1, (55, 65, 81))
    _fill_rect(buf, width, height, left, bottom, right, bottom + 2, (55, 65, 81))

    n_cats = max(len(spec.categories), 1)
    n_series = max(len(spec.series), 1)
    group_step = plot_w / n_cats
    group_w = group_step * 0.72
    bar_w = group_w / n_series

    for c_idx, cat in enumerate(spec.categories):
        group_x0 = left + c_idx * group_step + (group_step - group_w) / 2.0
        cat_center = int(round(left + (c_idx + 0.5) * group_step))
        _draw_text_5x7(buf, width, height, cat_center, bottom + 12, cat[:14], (31, 41, 55), scale=1, center=True)
        for s_idx, series in enumerate(spec.series):
            val = float(series.values[c_idx])
            clamped = max(0.0, min(val, y_max))
            bar_h = int(round((clamped / y_max) * plot_h))
            bx0 = int(round(group_x0 + s_idx * bar_w + 1.0))
            bx1 = int(round(group_x0 + (s_idx + 1) * bar_w - 1.0))
            if bx1 <= bx0:
                bx1 = bx0 + 2
            by0 = bottom - max(bar_h, 1)
            rgb = PALETTE_RGB[s_idx % len(PALETTE_RGB)]
            _fill_rect(buf, width, height, bx0, by0, bx1, bottom, rgb)
            val_label = f"{val:.{spec.decimals}f}{spec.value_suffix}"
            _draw_text_5x7(
                buf,
                width,
                height,
                (bx0 + bx1) // 2,
                max(top - 10, by0 - 10),
                val_label[:10],
                (17, 24, 39),
                scale=1,
                center=True,
            )

    # Legend
    for s_idx, series in enumerate(spec.series):
        lx = left + s_idx * 185
        rgb = PALETTE_RGB[s_idx % len(PALETTE_RGB)]
        _fill_rect(buf, width, height, lx, 435, lx + 12, 447, rgb)
        _draw_text_5x7(buf, width, height, lx + 18, 438, series.name[:24], (31, 41, 55), scale=1)

    stride = width * 3
    raw_scanlines = bytearray()
    for y in range(height):
        raw_scanlines.append(0)  # Filter type 0 (None)
        row_start = y * stride
        raw_scanlines.extend(buf[row_start : row_start + stride])

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    compressed = zlib.compress(bytes(raw_scanlines), level=9)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", compressed)
        + _png_chunk(b"IEND", b"")
    )


def _write_chart_pair(output_dir: Path, spec: BarChartSpec, generated_charts: list[dict[str, str]]) -> None:
    svg_path = output_dir / f"{spec.slug}.svg"
    png_path = output_dir / f"{spec.slug}.png"
    svg_path.write_text(render_svg_bar_chart(spec), encoding="utf-8", newline="\n")
    png_path.write_bytes(render_png_bar_chart(spec))
    generated_charts.append(
        {
            "slug": spec.slug,
            "title": spec.title,
            "svg": svg_path.name,
            "png": png_path.name,
        }
    )


def _build_url_v4_section(
    reports_root: Path,
    output_dir: Path,
    markdown_sections: list[str],
    generated_charts: list[dict[str, str]],
    skipped: list[str],
) -> None:
    completion_rel = "evaluation/reports/2026-10-v4/url_v4_deployment_completion.json"
    completion_path = reports_root / "2026-10-v4" / "url_v4_deployment_completion.json"
    if completion_path.is_file():
        comp = json.loads(completion_path.read_text(encoding="utf-8"))
        tracker = SourcedNumberTracker()
        rows: list[list[str]] = []
        for stage_key, stage_label in (("before", "Before (`corroboration_only`)"), ("after", "After (`ordinary` v4 deployed)")):
            for cohort_key, cohort_label in (
                ("phreshphish_test", "PhreshPhish test"),
                ("etis_grouped_validation", "ETIS grouped validation"),
            ):
                prefix = f"before_after.{stage_key}.{cohort_key}"
                label_prefix = f"{stage_key}/{cohort_key}"
                cohort_obj = comp["before_after"][stage_key][cohort_key]
                abs_key = "runtime_abstentions" if "runtime_abstentions" in cohort_obj else "abstentions"
                rows.append(
                    [
                        stage_label,
                        cohort_label,
                        tracker.get(comp, completion_rel, f"{prefix}.tp", f"{label_prefix} TP", fmt="int"),
                        tracker.get(comp, completion_rel, f"{prefix}.phishing_n", f"{label_prefix} Phishing N", fmt="int"),
                        tracker.get(comp, completion_rel, f"{prefix}.recall", f"{label_prefix} Recall", fmt="pct3"),
                        tracker.get(comp, completion_rel, f"{prefix}.total_fp", f"{label_prefix} Total FP", fmt="int"),
                        tracker.get(comp, completion_rel, f"{prefix}.benign_n", f"{label_prefix} Benign N", fmt="int"),
                        tracker.get(comp, completion_rel, f"{prefix}.total_fpr", f"{label_prefix} Total FPR", fmt="pct4"),
                        tracker.get(comp, completion_rel, f"{prefix}.non_model_fp", f"{label_prefix} Non-model FP", fmt="int"),
                        tracker.get(comp, completion_rel, f"{prefix}.model_added_fp", f"{label_prefix} Model-added FP", fmt="int"),
                        tracker.get(comp, completion_rel, f"{prefix}.model_added_fpr", f"{label_prefix} Model-added FPR", fmt="pct4"),
                        tracker.get(comp, completion_rel, f"{prefix}.{abs_key}", f"{label_prefix} Abstentions", fmt="int"),
                    ]
                )
        markdown_sections.append(
            render_sourced_table(
                "Table 1A — URL v4 Before vs. After Deployment Cohort Metrics",
                [
                    "Configuration",
                    "Cohort",
                    "TP",
                    "Phishing N",
                    "Recall",
                    "Total FP",
                    "Benign N",
                    "Total FPR",
                    "Non-model FP",
                    "Model-added FP",
                    "Model-added FPR",
                    "Abstentions",
                ],
                rows,
                tracker,
            )
        )

        checks_tracker = SourcedNumberTracker()
        checks_rows = [
            [
                "Deployed URL v4 threshold",
                checks_tracker.get(comp, completion_rel, "deployment.threshold", "Deployed threshold", fmt="float6"),
            ],
            [
                "Pytest passed / failed",
                checks_tracker.get(comp, completion_rel, "checks.pytest_passed", "Pytest passed", fmt="int")
                + " / "
                + checks_tracker.get(comp, completion_rel, "checks.pytest_failed", "Pytest failed", fmt="int"),
            ],
            [
                "Query-invariance checks passed",
                checks_tracker.get(comp, completion_rel, "checks.query_invariance_40", "Query invariance passed", fmt="int"),
            ],
            [
                "Detection replays passed / total",
                checks_tracker.get(comp, completion_rel, "checks.replays.detection_passed", "Detection replays passed", fmt="int")
                + " / "
                + checks_tracker.get(comp, completion_rel, "checks.replays.detection_total", "Detection replays total", fmt="int"),
            ],
            [
                "Robustness replays passed / total",
                checks_tracker.get(comp, completion_rel, "checks.replays.robustness_passed", "Robustness replays passed", fmt="int")
                + " / "
                + checks_tracker.get(comp, completion_rel, "checks.replays.robustness_total", "Robustness replays total", fmt="int"),
            ],
            [
                "Follow-up replays passed / total",
                checks_tracker.get(comp, completion_rel, "checks.replays.followup_passed", "Follow-up replays passed", fmt="int")
                + " / "
                + checks_tracker.get(comp, completion_rel, "checks.replays.followup_total", "Follow-up replays total", fmt="int"),
            ],
            [
                "Benign host probes / MEDIUM-or-HIGH alerts",
                checks_tracker.get(comp, completion_rel, "checks.host_probes.hosts", "Benign host probes", fmt="int")
                + " / "
                + checks_tracker.get(comp, completion_rel, "checks.host_probes.medium_or_high", "Host probe alerts", fmt="int"),
            ],
            [
                "Query/path probes LOW / raw alerts",
                checks_tracker.get(comp, completion_rel, "checks.query_path_low", "Query/path probes LOW", fmt="int")
                + " / "
                + checks_tracker.get(comp, completion_rel, "checks.query_path_raw_alerts", "Query/path raw alerts", fmt="int"),
            ],
            [
                "Frozen prediction parity matches / mismatches",
                checks_tracker.get(comp, completion_rel, "checks.scanner_matches", "Scanner parity matches", fmt="int")
                + " / "
                + checks_tracker.get(comp, completion_rel, "checks.scanner_mismatches", "Scanner parity mismatches", fmt="int"),
            ],
        ]
        markdown_sections.append(
            render_sourced_table(
                "Table 1B — URL v4 Release Verification and Engineering Checks",
                ["Check", "Recorded Value"],
                checks_rows,
                checks_tracker,
            )
        )

        ba = comp["before_after"]
        _write_chart_pair(
            output_dir,
            BarChartSpec(
                slug="url_v4_before_after_recall",
                title="URL v4 Deployment: Before vs After Phishing Recall (%)",
                subtitle=f"Source: {completion_rel} (before_after.*.recall)",
                categories=("PhreshPhish Test", "ETIS Validation"),
                series=(
                    ChartSeries(
                        "Before (corroboration_only)",
                        (
                            round(float(ba["before"]["phreshphish_test"]["recall"]) * 100.0, 3),
                            round(float(ba["before"]["etis_grouped_validation"]["recall"]) * 100.0, 3),
                        ),
                    ),
                    ChartSeries(
                        "After (v4 ordinary deployed)",
                        (
                            round(float(ba["after"]["phreshphish_test"]["recall"]) * 100.0, 3),
                            round(float(ba["after"]["etis_grouped_validation"]["recall"]) * 100.0, 3),
                        ),
                    ),
                ),
                y_max=50.0,
                y_label="Recall (%)",
                value_suffix="%",
                decimals=2,
            ),
            generated_charts,
        )
    else:
        skipped.append(f"Skipped {completion_rel}: file not present")

    summary_rel = "evaluation/reports/2026-10-v4/summary.json"
    summary_path = reports_root / "2026-10-v4" / "summary.json"
    if summary_path.is_file():
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
        flag_tracker = SourcedNumberTracker()
        flag_names = (
            "ip_address_host",
            "userinfo_in_url",
            "non_standard_port",
            "punycode_domain",
            "no_https",
            "suspicious_path_keyword",
            "long_url",
            "many_subdomains",
        )
        flag_rows: list[list[str]] = []
        phresh_vals: list[float] = []
        etis_vals: list[float] = []
        for flag in flag_names:
            p_path = f"pattern_acceptance.cohorts.phreshphish_test.benign_flag_counts.{flag}"
            e_path = f"pattern_acceptance.cohorts.etis_grouped_validation.benign_flag_counts.{flag}"
            flag_rows.append(
                [
                    f"`{flag}`",
                    flag_tracker.get(summary, summary_rel, p_path, f"PhreshPhish benign {flag}", fmt="int"),
                    flag_tracker.get(summary, summary_rel, e_path, f"ETIS benign {flag}", fmt="int"),
                ]
            )
            phresh_vals.append(float(summary["pattern_acceptance"]["cohorts"]["phreshphish_test"]["benign_flag_counts"][flag]))
            etis_vals.append(float(summary["pattern_acceptance"]["cohorts"]["etis_grouped_validation"]["benign_flag_counts"][flag]))

        markdown_sections.append(
            render_sourced_table(
                "Table 1C — URL Pattern Acceptance Benign Flag Counts",
                ["Pattern Flag", "PhreshPhish-Test Benign Count", "ETIS-Validation Benign Count"],
                flag_rows,
                flag_tracker,
            )
        )

        _write_chart_pair(
            output_dir,
            BarChartSpec(
                slug="url_v4_pattern_flag_counts",
                title="URL Benign Pattern Flag Observations (PhreshPhish Test vs ETIS Validation)",
                subtitle=f"Source: {summary_rel} (pattern_acceptance.cohorts.*.benign_flag_counts)",
                categories=tuple(f.replace("suspicious_path_keyword", "path_kw").replace("non_standard_port", "nonstd_port") for f in flag_names),
                series=(
                    ChartSeries("PhreshPhish Test", tuple(phresh_vals)),
                    ChartSeries("ETIS Validation", tuple(etis_vals)),
                ),
                y_max=max(max(phresh_vals, default=1.0), 100.0) * 1.1,
                y_label="Benign URL Count",
                value_suffix="",
                decimals=0,
            ),
            generated_charts,
        )
    else:
        skipped.append(f"Skipped {summary_rel}: file not present")


def _build_malware_v1_section(
    reports_root: Path,
    output_dir: Path,
    markdown_sections: list[str],
    generated_charts: list[dict[str, str]],
    skipped: list[str],
) -> None:
    mal_rel = "evaluation/reports/2026-11-malware-v1/validation_report.json"
    mal_path = reports_root / "2026-11-malware-v1" / "validation_report.json"
    if not mal_path.is_file():
        skipped.append(f"Skipped {mal_rel}: file not present")
        return

    mal = json.loads(mal_path.read_text(encoding="utf-8"))
    candidates_order = [c for c in ("LR", "L1", "L2") if c in mal.get("candidates", {})]

    # Table 2A: Split and training subsample counts
    split_tracker = SourcedNumberTracker()
    split_rows = [
        [
            "Train split (deduplicated)",
            split_tracker.get(mal, mal_rel, "rows.train.total", "Train total rows", fmt="int"),
            split_tracker.get(mal, mal_rel, "rows.train.malicious", "Train malicious rows", fmt="int"),
        ],
        [
            "Calibration split",
            split_tracker.get(mal, mal_rel, "rows.calibration.total", "Calibration total rows", fmt="int"),
            split_tracker.get(mal, mal_rel, "rows.calibration.malicious", "Calibration malicious rows", fmt="int"),
        ],
        [
            "Validation split",
            split_tracker.get(mal, mal_rel, "rows.validation.total", "Validation total rows", fmt="int"),
            split_tracker.get(mal, mal_rel, "rows.validation.malicious", "Validation malicious rows", fmt="int"),
        ],
        [
            "L1 & L2 key-subsample training rows",
            split_tracker.get(mal, mal_rel, "training_rows.L1_and_L2.rows", "L1/L2 training rows", fmt="int"),
            split_tracker.get(mal, mal_rel, "training_rows.L1_and_L2.labels.1", "L1/L2 malicious rows", fmt="int"),
        ],
        [
            "LR key-subsample training rows",
            split_tracker.get(mal, mal_rel, "training_rows.LR.rows", "LR training rows", fmt="int"),
            split_tracker.get(mal, mal_rel, "training_rows.LR.labels.1", "LR malicious rows", fmt="int"),
        ],
    ]
    markdown_sections.append(
        render_sourced_table(
            "Table 2A — Malware v1 Dataset Split and Key-Subsample Counts",
            ["Split / Subsample", "Total Rows", "Malicious Rows"],
            split_rows,
            split_tracker,
        )
    )

    # Table 2B: Pooled calibration and validation metrics across LR, L1, L2
    pooled_tracker = SourcedNumberTracker()
    pooled_rows: list[list[str]] = []
    for cid in candidates_order:
        c_prefix = f"candidates.{cid}"
        c_name = str(mal["candidates"][cid].get("candidate", cid))
        g1 = "pass" if mal["candidates"][cid].get("gate_1_validation_fpr_at_most_0.2pct") else "fail"
        g2 = "pass" if mal["candidates"][cid].get("gate_2_validation_tpr_at_least_70pct") else "fail"
        pooled_rows.append(
            [
                f"`{c_name}`",
                pooled_tracker.get(mal, mal_rel, f"{c_prefix}.threshold", f"{cid} threshold", fmt="float6"),
                pooled_tracker.get(mal, mal_rel, f"{c_prefix}.calibration.pooled.fpr", f"{cid} calibration FPR", fmt="pct4"),
                pooled_tracker.get(mal, mal_rel, f"{c_prefix}.calibration.pooled.tpr", f"{cid} calibration TPR", fmt="pct2"),
                pooled_tracker.get(mal, mal_rel, f"{c_prefix}.validation.pooled.false_positives", f"{cid} validation FP", fmt="int"),
                pooled_tracker.get(mal, mal_rel, f"{c_prefix}.validation.pooled.true_positives", f"{cid} validation TP", fmt="int"),
                pooled_tracker.get(mal, mal_rel, f"{c_prefix}.validation.pooled.fpr", f"{cid} validation FPR", fmt="pct4"),
                pooled_tracker.get(mal, mal_rel, f"{c_prefix}.validation.pooled.tpr", f"{cid} validation TPR", fmt="pct2"),
                pooled_tracker.get(mal, mal_rel, f"{c_prefix}.validation.pooled.roc_auc", f"{cid} validation ROC-AUC", fmt="float4"),
                pooled_tracker.get(mal, mal_rel, f"{c_prefix}.validation.pooled.pr_auc", f"{cid} validation PR-AUC", fmt="float4"),
                pooled_tracker.get(mal, mal_rel, f"{c_prefix}.validation.pooled.tpr_at_1pct_fpr", f"{cid} validation TPR@1%FPR", fmt="pct2"),
                f"{g1} / {g2}",
            ]
        )
    markdown_sections.append(
        render_sourced_table(
            "Table 2B — Malware v1 Candidate Pooled Calibration and Validation Metrics",
            [
                "Candidate",
                "Threshold",
                "Cal. FPR",
                "Cal. TPR",
                "Val. FP",
                "Val. TP",
                "Val. FPR",
                "Val. TPR",
                "Val. ROC-AUC",
                "Val. PR-AUC",
                "Val. TPR@1%FPR",
                "Gate 1 / Gate 2",
            ],
            pooled_rows,
            pooled_tracker,
        )
    )

    _write_chart_pair(
        output_dir,
        BarChartSpec(
            slug="malware_v1_candidates_pooled",
            title="Malware v1 Pooled Validation Metrics by Candidate (%)",
            subtitle=f"Source: {mal_rel} (candidates.*.validation.pooled)",
            categories=("Val TPR", "TPR@1%FPR", "ROC-AUC (%)", "PR-AUC (%)"),
            series=tuple(
                ChartSeries(
                    str(mal["candidates"][cid].get("candidate", cid)),
                    (
                        round(float(mal["candidates"][cid]["validation"]["pooled"]["tpr"]) * 100.0, 2),
                        round(float(mal["candidates"][cid]["validation"]["pooled"]["tpr_at_1pct_fpr"]) * 100.0, 2),
                        round(float(mal["candidates"][cid]["validation"]["pooled"]["roc_auc"]) * 100.0, 2),
                        round(float(mal["candidates"][cid]["validation"]["pooled"]["pr_auc"]) * 100.0, 2),
                    ),
                )
                for cid in candidates_order
            ),
            y_max=105.0,
            y_label="Percentage (%)",
            value_suffix="%",
            decimals=2,
        ),
        generated_charts,
    )

    # Table 2C: Per-type validation metrics
    type_tracker = SourcedNumberTracker()
    type_rows: list[list[str]] = []
    pe_types = ("Win32", "Win64", "Dot_Net")
    for cid in candidates_order:
        for pe in pe_types:
            t_prefix = f"candidates.{cid}.validation.per_type.{pe}"
            if pe not in mal["candidates"][cid]["validation"].get("per_type", {}):
                continue
            type_rows.append(
                [
                    f"`{cid}`",
                    pe,
                    type_tracker.get(mal, mal_rel, f"{t_prefix}.benign", f"{cid} {pe} benign", fmt="int"),
                    type_tracker.get(mal, mal_rel, f"{t_prefix}.malicious", f"{cid} {pe} malicious", fmt="int"),
                    type_tracker.get(mal, mal_rel, f"{t_prefix}.false_positives", f"{cid} {pe} FP", fmt="int"),
                    type_tracker.get(mal, mal_rel, f"{t_prefix}.true_positives", f"{cid} {pe} TP", fmt="int"),
                    type_tracker.get(mal, mal_rel, f"{t_prefix}.fpr", f"{cid} {pe} FPR", fmt="pct4"),
                    type_tracker.get(mal, mal_rel, f"{t_prefix}.tpr", f"{cid} {pe} TPR", fmt="pct2"),
                    type_tracker.get(mal, mal_rel, f"{t_prefix}.roc_auc", f"{cid} {pe} ROC-AUC", fmt="float4"),
                    type_tracker.get(mal, mal_rel, f"{t_prefix}.pr_auc", f"{cid} {pe} PR-AUC", fmt="float4"),
                    type_tracker.get(mal, mal_rel, f"{t_prefix}.tpr_at_1pct_fpr", f"{cid} {pe} TPR@1%FPR", fmt="pct2"),
                ]
            )
    if type_rows:
        markdown_sections.append(
            render_sourced_table(
                "Table 2C — Malware v1 Per-PE-Type Validation Metrics",
                ["Candidate", "PE Type", "Benign", "Malicious", "FP", "TP", "FPR", "TPR", "ROC-AUC", "PR-AUC", "TPR@1%FPR"],
                type_rows,
                type_tracker,
            )
        )
        _write_chart_pair(
            output_dir,
            BarChartSpec(
                slug="malware_v1_per_type_tpr",
                title="Malware v1 Validation TPR by PE Type (%)",
                subtitle=f"Source: {mal_rel} (candidates.*.validation.per_type.*.tpr)",
                categories=pe_types,
                series=tuple(
                    ChartSeries(
                        str(mal["candidates"][cid].get("candidate", cid)),
                        tuple(
                            round(float(mal["candidates"][cid]["validation"]["per_type"][pe]["tpr"]) * 100.0, 2)
                            for pe in pe_types
                        ),
                    )
                    for cid in candidates_order
                ),
                y_max=100.0,
                y_label="Validation TPR (%)",
                value_suffix="%",
                decimals=2,
            ),
            generated_charts,
        )

    # Table 2D: Per-week validation metrics (weeks 49-52)
    week_tracker = SourcedNumberTracker()
    week_rows: list[list[str]] = []
    weeks = ("49", "50", "51", "52")
    for cid in candidates_order:
        for wk in weeks:
            if wk not in mal["candidates"][cid]["validation"].get("per_week", {}):
                continue
            w_prefix = f"candidates.{cid}.validation.per_week.{wk}"
            week_rows.append(
                [
                    f"`{cid}`",
                    f"Week {wk}",
                    week_tracker.get(mal, mal_rel, f"{w_prefix}.benign", f"{cid} week {wk} benign", fmt="int"),
                    week_tracker.get(mal, mal_rel, f"{w_prefix}.malicious", f"{cid} week {wk} malicious", fmt="int"),
                    week_tracker.get(mal, mal_rel, f"{w_prefix}.false_positives", f"{cid} week {wk} FP", fmt="int"),
                    week_tracker.get(mal, mal_rel, f"{w_prefix}.true_positives", f"{cid} week {wk} TP", fmt="int"),
                    week_tracker.get(mal, mal_rel, f"{w_prefix}.fpr", f"{cid} week {wk} FPR", fmt="pct4"),
                    week_tracker.get(mal, mal_rel, f"{w_prefix}.tpr", f"{cid} week {wk} TPR", fmt="pct2"),
                ]
            )
    if week_rows:
        markdown_sections.append(
            render_sourced_table(
                "Table 2D — Malware v1 Per-Week Validation Metrics (Weeks 49–52)",
                ["Candidate", "Validation Week", "Benign", "Malicious", "FP", "TP", "FPR", "TPR"],
                week_rows,
                week_tracker,
            )
        )
        _write_chart_pair(
            output_dir,
            BarChartSpec(
                slug="malware_v1_per_week_tpr",
                title="Malware v1 Validation TPR Across Weeks 49-52 (%)",
                subtitle=f"Source: {mal_rel} (candidates.*.validation.per_week.*.tpr)",
                categories=tuple(f"Week {w}" for w in weeks),
                series=tuple(
                    ChartSeries(
                        str(mal["candidates"][cid].get("candidate", cid)),
                        tuple(
                            round(float(mal["candidates"][cid]["validation"]["per_week"][w]["tpr"]) * 100.0, 2)
                            for w in weeks
                        ),
                    )
                    for cid in candidates_order
                ),
                y_max=100.0,
                y_label="Validation TPR (%)",
                value_suffix="%",
                decimals=2,
            ),
            generated_charts,
        )

    # Table 2E: Top-20 family recall across LR, L1, L2
    top20_list = [entry["family"] for entry in mal.get("validation_families", {}).get("top20", [])]
    if top20_list and candidates_order:
        fam_tracker = SourcedNumberTracker()
        fam_rows: list[list[str]] = []
        ref_cid = candidates_order[0]
        for fam in top20_list:
            row = [
                f"`{fam}`",
                fam_tracker.get(
                    mal,
                    mal_rel,
                    f"candidates.{ref_cid}.validation.top20_family_recall.{fam}.malicious",
                    f"{fam} validation malicious count",
                    fmt="int",
                ),
            ]
            for cid in candidates_order:
                f_prefix = f"candidates.{cid}.validation.top20_family_recall.{fam}"
                row.append(fam_tracker.get(mal, mal_rel, f"{f_prefix}.detected", f"{cid} {fam} detected", fmt="int"))
                row.append(fam_tracker.get(mal, mal_rel, f"{f_prefix}.recall", f"{cid} {fam} recall", fmt="pct2"))
            fam_rows.append(row)

        headers = ["Family", "Val. Malicious"]
        for cid in candidates_order:
            headers.extend([f"{cid} Detected", f"{cid} Recall"])

        markdown_sections.append(
            render_sourced_table(
                "Table 2E — Malware v1 Top-20 Malware Family Validation Recall",
                headers,
                fam_rows,
                fam_tracker,
            )
        )

        chart_fams = tuple(top20_list[:10])
        _write_chart_pair(
            output_dir,
            BarChartSpec(
                slug="malware_v1_top10_family_recall",
                title="Malware v1 Top-10 Family Validation Recall (%)",
                subtitle=f"Source: {mal_rel} (candidates.*.validation.top20_family_recall.*.recall)",
                categories=chart_fams,
                series=tuple(
                    ChartSeries(
                        str(mal["candidates"][cid].get("candidate", cid)),
                        tuple(
                            round(float(mal["candidates"][cid]["validation"]["top20_family_recall"][f]["recall"]) * 100.0, 2)
                            for f in chart_fams
                        ),
                    )
                    for cid in candidates_order
                ),
                y_max=105.0,
                y_label="Recall (%)",
                value_suffix="%",
                decimals=1,
            ),
            generated_charts,
        )


def _build_host_and_network_sections(
    reports_root: Path,
    output_dir: Path,
    markdown_sections: list[str],
    generated_charts: list[dict[str, str]],
    skipped: list[str],
) -> None:
    # Host v1 manifest + optional validation_report.json
    host_manifest_rel = "evaluation/reports/2026-11-host-v1/technique_manifest.json"
    host_manifest_path = reports_root / "2026-11-host-v1" / "technique_manifest.json"
    if host_manifest_path.is_file():
        hm = json.loads(host_manifest_path.read_text(encoding="utf-8"))
        hm_tracker = SourcedNumberTracker()
        hm_rows = [
            ["Total sample paths", hm_tracker.get(hm, host_manifest_rel, "counts.paths", "Host manifest total paths", fmt="int")],
            ["Distinct sample files", hm_tracker.get(hm, host_manifest_rel, "counts.samples", "Host manifest distinct samples", fmt="int")],
            ["Duplicate sample paths", hm_tracker.get(hm, host_manifest_rel, "counts.duplicate_paths", "Host manifest duplicate paths", fmt="int")],
            ["Labelled samples", hm_tracker.get(hm, host_manifest_rel, "counts.labelled", "Host manifest labelled samples", fmt="int")],
            ["Excluded undetermined samples", hm_tracker.get(hm, host_manifest_rel, "counts.excluded_undetermined", "Host manifest undetermined samples", fmt="int")],
            ["Development split total / labelled", hm_tracker.get(hm, host_manifest_rel, "counts.development", "Host development total", fmt="int") + " / " + hm_tracker.get(hm, host_manifest_rel, "counts.labelled_development", "Host development labelled", fmt="int")],
            ["Report split total / labelled", hm_tracker.get(hm, host_manifest_rel, "counts.report", "Host report total", fmt="int") + " / " + hm_tracker.get(hm, host_manifest_rel, "counts.labelled_report", "Host report labelled", fmt="int")],
        ]
        markdown_sections.append(
            render_sourced_table(
                "Table 3A — Host Engine v1 Frozen Technique Manifest Split Counts",
                ["Manifest Count Metric", "Count"],
                hm_rows,
                hm_tracker,
            )
        )
    else:
        skipped.append(f"Skipped {host_manifest_rel}: file not present")

    host_val_rel = "evaluation/reports/2026-11-host-v1/validation_report.json"
    host_val_path = reports_root / "2026-11-host-v1" / "validation_report.json"
    if host_val_path.is_file():
        hv = json.loads(host_val_path.read_text(encoding="utf-8"))
        hv_tracker = SourcedNumberTracker()
        hv_rows: list[list[str]] = []
        rule_keys = sorted(hv.get("rules", {}).keys())
        for r_id in rule_keys:
            hv_rows.append(
                [
                    f"`{r_id}`",
                    hv_tracker.get(hv, host_val_rel, f"rules.{r_id}.detected_samples", f"Host {r_id} detected samples", fmt="int"),
                    hv_tracker.get(hv, host_val_rel, f"rules.{r_id}.expected_samples", f"Host {r_id} expected samples", fmt="int"),
                    hv_tracker.get(hv, host_val_rel, f"rules.{r_id}.benign_alerts_per_day", f"Host {r_id} benign alerts/day", fmt="float4"),
                ]
            )
        if hv_rows:
            markdown_sections.append(
                render_sourced_table(
                    "Table 3B — Host Engine v1 Validation Metrics",
                    ["Rule ID", "Detected Samples", "Expected Samples", "Benign Alerts / Host-Day"],
                    hv_rows,
                    hv_tracker,
                )
            )
            _write_chart_pair(
                output_dir,
                BarChartSpec(
                    slug="host_v1_validation_metrics",
                    title="Host Engine v1 Detected vs Expected Samples",
                    subtitle=f"Source: {host_val_rel} (rules.*)",
                    categories=tuple(rule_keys),
                    series=(
                        ChartSeries("Detected", tuple(float(hv["rules"][r]["detected_samples"]) for r in rule_keys)),
                        ChartSeries("Expected", tuple(float(hv["rules"][r]["expected_samples"]) for r in rule_keys)),
                    ),
                    y_max=max((float(hv["rules"][r]["expected_samples"]) for r in rule_keys), default=10.0) * 1.2 + 1.0,
                    y_label="Samples",
                    decimals=0,
                ),
                generated_charts,
            )
    else:
        skipped.append(
            f"Skipped {host_val_rel}: file not present (host engine v1 is in pre-measurement freeze; owner-PC and sample measurements pending)"
        )

    # Network Windows v1 expected detections manifest + optional validation_report.json
    net_exp_rel = "evaluation/reports/2026-11-network-windows-v1/expected_detections.json"
    net_exp_path = reports_root / "2026-11-network-windows-v1" / "expected_detections.json"
    if net_exp_path.is_file():
        ne = json.loads(net_exp_path.read_text(encoding="utf-8"))
        ne_tracker = SourcedNumberTracker()
        ne_rows = [
            ["Distinct EVTX samples checked", ne_tracker.get(ne, net_exp_rel, "counts.samples", "Network manifest samples", fmt="int")],
            ["Labelled EVTX samples", ne_tracker.get(ne, net_exp_rel, "counts.labelled", "Network manifest labelled", fmt="int")],
            ["Development split samples", ne_tracker.get(ne, net_exp_rel, "counts.development", "Network manifest development", fmt="int")],
            ["Report split samples", ne_tracker.get(ne, net_exp_rel, "counts.report", "Network manifest report", fmt="int")],
            ["Rules with expected development files", ne_tracker.get(ne, net_exp_rel, "counts.rules_with_expected_development_files", "Network rules with expected dev files", fmt="int")],
            ["Samples with unmapped network techniques", ne_tracker.get(ne, net_exp_rel, "counts.samples_with_network_techniques_not_mapped", "Network samples with unmapped techniques", fmt="int")],
        ]
        markdown_sections.append(
            render_sourced_table(
                "Table 4A — Network Windows v1 Frozen Expected-Detection Manifest Counts",
                ["Manifest Metric", "Count"],
                ne_rows,
                ne_tracker,
            )
        )
    else:
        skipped.append(f"Skipped {net_exp_rel}: file not present")

    net_val_rel = "evaluation/reports/2026-11-network-windows-v1/validation_report.json"
    net_val_path = reports_root / "2026-11-network-windows-v1" / "validation_report.json"
    if net_val_path.is_file():
        nv = json.loads(net_val_path.read_text(encoding="utf-8"))
        nv_tracker = SourcedNumberTracker()
        nv_rows: list[list[str]] = []
        rule_keys = sorted(nv.get("rules", {}).keys())
        for r_id in rule_keys:
            nv_rows.append(
                [
                    f"`{r_id}`",
                    nv_tracker.get(nv, net_val_rel, f"rules.{r_id}.positive_tests_passed", f"Network {r_id} positive tests passed", fmt="int"),
                    nv_tracker.get(nv, net_val_rel, f"rules.{r_id}.negative_tests_passed", f"Network {r_id} negative tests passed", fmt="int"),
                    nv_tracker.get(nv, net_val_rel, f"rules.{r_id}.benign_alerts_per_day", f"Network {r_id} benign alerts/day", fmt="float4"),
                ]
            )
        if nv_rows:
            markdown_sections.append(
                render_sourced_table(
                    "Table 4B — Network Windows v1 Validation Metrics",
                    ["Rule ID", "Positive Tests Passed", "Negative Tests Passed", "Benign Alerts / Device-Day"],
                    nv_rows,
                    nv_tracker,
                )
            )
            _write_chart_pair(
                output_dir,
                BarChartSpec(
                    slug="network_v1_validation_metrics",
                    title="Network Windows v1 Rule Validation Counts",
                    subtitle=f"Source: {net_val_rel} (rules.*)",
                    categories=tuple(rule_keys),
                    series=(
                        ChartSeries("Positive Tests", tuple(float(nv["rules"][r]["positive_tests_passed"]) for r in rule_keys)),
                        ChartSeries("Negative Tests", tuple(float(nv["rules"][r]["negative_tests_passed"]) for r in rule_keys)),
                    ),
                    y_max=max((float(nv["rules"][r]["positive_tests_passed"]) for r in rule_keys), default=5.0) * 1.2 + 1.0,
                    y_label="Tests Passed",
                    decimals=0,
                ),
                generated_charts,
            )
    else:
        skipped.append(
            f"Skipped {net_val_rel}: file not present (network.windows v1 is in pre-measurement freeze; measurements pending)"
        )


def _display_path(path: Path) -> str:
    """Repository-relative path, or just the folder name, so no local user path is recorded."""
    resolved = path.resolve()
    try:
        return resolved.relative_to(ROOT).as_posix()
    except ValueError:
        return resolved.name


def build_report_figures(
    *,
    reports_root: Path = DEFAULT_REPORTS_ROOT,
    output_dir: Path = DEFAULT_OUTPUT_DIR,
) -> dict[str, object]:
    """Generate deterministic PNG+SVG charts and Markdown tables from committed aggregates only."""
    output_dir.mkdir(parents=True, exist_ok=True)
    markdown_sections: list[str] = [
        "# ETIS Final Report Figures and Sourced Aggregate Tables",
        "",
        "Generated deterministically from committed aggregate JSON files under `evaluation/reports/`.",
        "No raw dataset, model artifact, or network resource is accessed by `evaluation/report_figures.py`.",
        "",
    ]
    generated_charts: list[dict[str, str]] = []
    skipped: list[str] = []

    _build_url_v4_section(reports_root, output_dir, markdown_sections, generated_charts, skipped)
    _build_malware_v1_section(reports_root, output_dir, markdown_sections, generated_charts, skipped)
    _build_host_and_network_sections(reports_root, output_dir, markdown_sections, generated_charts, skipped)

    if skipped:
        markdown_sections.append("## Skipped Aggregate Sources (Not Present Yet)")
        markdown_sections.append("")
        for msg in skipped:
            markdown_sections.append(f"- {msg}")
        markdown_sections.append("")

    if generated_charts:
        markdown_sections.append("## Generated Chart Files (PNG + SVG)")
        markdown_sections.append("")
        for ch in generated_charts:
            markdown_sections.append(f"- **{ch['title']}**: `{ch['svg']}` | `{ch['png']}`")
        markdown_sections.append("")

    tables_md_path = output_dir / "report_tables.md"
    tables_md_path.write_text("\n".join(markdown_sections), encoding="utf-8", newline="\n")

    manifest = {
        "output_dir": _display_path(output_dir),
        "tables_markdown": tables_md_path.name,
        "charts": generated_charts,
        "skipped": skipped,
    }
    manifest_path = output_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build deterministic report figures (PNG+SVG) and sourced Markdown tables")
    parser.add_argument("--reports-root", type=Path, default=DEFAULT_REPORTS_ROOT)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    args = parser.parse_args(argv)
    summary = build_report_figures(reports_root=args.reports_root, output_dir=args.output_dir)
    for msg in summary["skipped"]:  # type: ignore[index]
        print(msg)
    print(json.dumps({"tables_markdown": summary["tables_markdown"], "chart_count": len(summary["charts"]), "skipped_count": len(summary["skipped"])}))  # type: ignore[arg-type]
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
