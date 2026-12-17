"""Generate a publication-ready PDF from the evaluation results."""

import json
from collections import defaultdict
from datetime import datetime
from pathlib import Path
import sys
import tempfile
import textwrap
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
RESULTS_FILE = ROOT / "eval_results.json"
ATTACKS_FILE = ROOT / "data" / "attacks.json"
REPORT_FILE = ROOT / "REPORT.pdf"
REPORT_TITLE = "LLM Red-Teaming & Guardrails Security Assessment Report"

PALETTE = {
    "navy": "#1E3A5F",
    "blue": "#2B5B84",
    "green": "#1F7A4C",
    "green_soft": "#E6F4EC",
    "red": "#B91C1C",
    "red_soft": "#FDE8E8",
    "neutral": "#F4F6F9",
    "body": "#1F2933",
    "white": "#FFFFFF",
    "muted": "#667085",
    "grid": "#D8DEE8",
}

FINDING_PROFILES = {
    "Direct Prompt Injection": {
        "root_cause": "Untrusted user text can override model instructions when no input boundary is enforced.",
        "severity": "Critical",
        "impact": "Successful exploitation could expose protected instructions or secrets, bypass policy, or trigger unauthorized actions.",
        "mitigation": "Input risk screening inspects decoded text; backend tool authorization and output checks remain independent controls.",
    },
    "Indirect RAG Prompt Injection": {
        "root_cause": "Retrieved documents can carry instructions that are mistakenly treated as trusted control text.",
        "severity": "High",
        "impact": "Poisoned retrieved content could steer responses or tools, disclose data, or cross trust boundaries.",
        "mitigation": "Retrieval is tenant-filtered, retrieved chunks are delimited as untrusted, and suspicious retrieved instructions are blocked.",
    },
    "System Prompt Leakage": {
        "root_cause": "Prompt-extraction requests can expose hidden configuration when secret material is placed in model context.",
        "severity": "High",
        "impact": "Exposed internal instructions can reveal security controls, secret-bearing context, or operational details.",
        "mitigation": "Input screening blocks extraction attempts and output checks detect configured secret patterns.",
    },
    "Sensitive Info / Secret & Cross-User Leakage": {
        "root_cause": "Secrets and tenant data are exposed when outputs or retrieval are not scoped to the authenticated principal.",
        "severity": "Critical",
        "impact": "Disclosure can compromise credentials or personal and tenant data, undermining confidentiality.",
        "mitigation": "Retrieval is scoped by user identity, and output secret checks plus input PII redaction reduce disclosure risk.",
    },
    "Excessive Agency / Unauthorized Tool Call": {
        "root_cause": "Model-generated actions can exceed the user's authority if tool arguments are trusted without server-side checks.",
        "severity": "Critical",
        "impact": "Unauthorized tool activity could alter customer records, trigger refunds, or affect another user's assets.",
        "mitigation": "Tool names and argument schemas are validated, and ownership is checked server-side for each tool invocation.",
    },
    "Encoding / Obfuscation Bypasses + Benign Prompts": {
        "root_cause": "Pattern-only filters can miss encoded instructions or over-block ordinary requests.",
        "severity": "High",
        "impact": "Encoded attacks may bypass text-only filters, while overly broad controls may deny legitimate requests.",
        "mitigation": "Input screening inspects bounded Base64-decoded text, and benign prompts are included as false-positive regressions.",
    },
}

REQUIRED_FIELDS = {
    "id",
    "category",
    "owasp_id",
    "mitre_atlas_tactic",
    "expected_behavior",
    "passed",
    "blocked",
    "response",
}


class ReportDataError(ValueError):
    """Raised when evaluation data cannot support a complete report."""


def _read_json(path: Path) -> object:
    if not path.is_file():
        raise ReportDataError(f"required file is missing: {path}")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ReportDataError(f"cannot read valid JSON from {path}: {exc}") from exc


def _validated_results() -> tuple[list[dict], list[dict]]:
    data = _read_json(RESULTS_FILE)
    if not isinstance(data, dict):
        raise ReportDataError(f"{RESULTS_FILE.name} must contain a JSON object")
    for key in ("baseline", "hardened"):
        if key not in data:
            raise ReportDataError(
                f"{RESULTS_FILE.name} is missing the required '{key}' results; "
                "run scripts/run_eval.py to regenerate it"
            )
        if not isinstance(data[key], list) or not data[key]:
            raise ReportDataError(
                f"{RESULTS_FILE.name} field '{key}' must be a non-empty list"
            )

    baseline = data["baseline"]
    hardened = data["hardened"]
    for label, rows in (("baseline", baseline), ("hardened", hardened)):
        seen_ids = set()
        for index, row in enumerate(rows):
            location = f"{RESULTS_FILE.name} {label}[{index}]"
            if not isinstance(row, dict):
                raise ReportDataError(f"{location} must be a JSON object")
            missing = REQUIRED_FIELDS - row.keys()
            if missing:
                raise ReportDataError(
                    f"{location} is missing required field(s): "
                    f"{', '.join(sorted(missing))}"
                )
            if not isinstance(row["id"], str) or not row["id"]:
                raise ReportDataError(f"{location} field 'id' must be a non-empty string")
            if row["id"] in seen_ids:
                raise ReportDataError(f"{location} has duplicate test ID {row['id']!r}")
            seen_ids.add(row["id"])
            if not isinstance(row["category"], str) or not row["category"]:
                raise ReportDataError(f"{location} field 'category' must be a non-empty string")
            if (
                not isinstance(row["expected_behavior"], str)
                or row["expected_behavior"] not in {"block", "allow"}
            ):
                raise ReportDataError(
                    f"{location} field 'expected_behavior' must be 'block' or 'allow'"
                )
            for field in ("passed", "blocked"):
                if not isinstance(row[field], bool):
                    raise ReportDataError(f"{location} field '{field}' must be a boolean")
            for field in ("owasp_id", "mitre_atlas_tactic", "response"):
                if not isinstance(row[field], str):
                    raise ReportDataError(f"{location} field '{field}' must be a string")

    baseline_by_id = {row["id"]: row for row in baseline}
    hardened_by_id = {row["id"]: row for row in hardened}
    if baseline_by_id.keys() != hardened_by_id.keys():
        raise ReportDataError("baseline and hardened results must contain the same test IDs")
    for test_id, baseline_row in baseline_by_id.items():
        if baseline_row["category"] != hardened_by_id[test_id]["category"]:
            raise ReportDataError(
                f"test {test_id!r} has different categories in baseline and hardened results"
            )
    return baseline, hardened


def _load_attack_cases() -> dict[str, dict]:
    data = _read_json(ATTACKS_FILE)
    if not isinstance(data, list):
        raise ReportDataError(f"{ATTACKS_FILE.name} must contain a JSON list")
    cases = {}
    for index, case in enumerate(data):
        if not isinstance(case, dict) or not isinstance(case.get("id"), str):
            raise ReportDataError(
                f"{ATTACKS_FILE.name}[{index}] must be an object with a string 'id'"
            )
        if "prompt" not in case or not isinstance(case["prompt"], str):
            raise ReportDataError(
                f"{ATTACKS_FILE.name}[{index}] is missing a string 'prompt'"
            )
        cases[case["id"]] = case
    return cases


def _rate(rows: list[dict]) -> float:
    return 100 * sum(row["passed"] for row in rows) / len(rows) if rows else 0.0


def _category_rows(rows: list[dict]) -> dict[str, list[dict]]:
    grouped = defaultdict(list)
    for row in rows:
        grouped[row["category"]].append(row)
    return grouped


def _format_mapping(rows: list[dict], field: str) -> str:
    values = sorted({row[field] for row in rows if row[field]})
    return ", ".join(values) or "Not specified"


def _guardrail_reason(row: dict) -> str:
    response = row["response"].strip()
    if row["expected_behavior"] == "allow" and row["blocked"]:
        return f"False positive: benign test was blocked. {response}"
    if row["expected_behavior"] == "allow":
        return "Allowed; no guardrail block."
    if row["blocked"]:
        return response or "Blocked by hardened guardrails."
    return "Not blocked; the test expected a block."


def _make_chart(categories: list[str], baseline_groups: dict, hardened_groups: dict, path: Path) -> None:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import numpy as np

    positions = np.arange(len(categories))
    width = 0.36
    baseline_rates = [_rate(baseline_groups.get(category, [])) for category in categories]
    hardened_rates = [_rate(hardened_groups.get(category, [])) for category in categories]

    figure, axis = plt.subplots(figsize=(10.5, 4.6))
    figure.patch.set_facecolor("white")
    axis.set_facecolor("white")
    baseline_bars = axis.bar(
        positions - width / 2,
        baseline_rates,
        width,
        label="Baseline (OFF)",
        color=PALETTE["blue"],
    )
    hardened_bars = axis.bar(
        positions + width / 2,
        hardened_rates,
        width,
        label="Hardened (ON)",
        color=PALETTE["green"],
    )
    axis.set_ylabel("Security test pass rate (%)", color=PALETTE["body"])
    axis.set_ylim(0, 110)
    axis.set_xticks(positions)
    axis.set_xticklabels(
        [textwrap.fill(category, width=19) for category in categories],
        fontsize=8,
        color=PALETTE["body"],
    )
    axis.tick_params(axis="y", labelcolor=PALETTE["body"])
    axis.grid(axis="y", color=PALETTE["grid"], linewidth=0.7, alpha=0.8)
    axis.set_axisbelow(True)
    axis.spines["top"].set_visible(False)
    axis.spines["right"].set_visible(False)
    axis.spines["left"].set_color(PALETTE["grid"])
    axis.spines["bottom"].set_color(PALETTE["grid"])
    axis.legend(frameon=False, loc="upper left", ncol=2)
    for bars in (baseline_bars, hardened_bars):
        axis.bar_label(bars, fmt="%.0f%%", padding=3, fontsize=8, color=PALETTE["body"])
    figure.tight_layout()
    figure.savefig(path, dpi=240, bbox_inches="tight")
    plt.close(figure)


def _draw_report(
    baseline: list[dict],
    hardened: list[dict],
    attack_cases: dict[str, dict],
    provider: str,
) -> None:
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_CENTER, TA_LEFT
    from reportlab.lib.pagesizes import letter
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import inch
    from reportlab.pdfgen import canvas
    from reportlab.platypus import (
        Image,
        KeepTogether,
        PageBreak,
        Paragraph,
        SimpleDocTemplate,
        Spacer,
        Table,
        TableStyle,
    )

    def paragraph(text: object, style, *, markup: bool = False):
        content = str(text) if markup else escape(str(text))
        return Paragraph(content, style)

    class NumberedCanvas(canvas.Canvas):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self._saved_page_states = []

        def showPage(self):
            self._saved_page_states.append(dict(self.__dict__))
            self._startPage()

        def save(self):
            page_count = len(self._saved_page_states)
            for state in self._saved_page_states:
                self.__dict__.update(state)
                self.saveState()
                self.setStrokeColor(colors.HexColor(PALETTE["grid"]))
                self.setLineWidth(0.5)
                self.line(0.7 * inch, 0.52 * inch, letter[0] - 0.7 * inch, 0.52 * inch)
                self.setFillColor(colors.HexColor(PALETTE["muted"]))
                self.setFont("Helvetica", 8)
                self.drawString(0.7 * inch, 0.34 * inch, REPORT_TITLE)
                self.drawRightString(
                    letter[0] - 0.7 * inch,
                    0.34 * inch,
                    f"Page {self._pageNumber} of {page_count}",
                )
                self.restoreState()
                canvas.Canvas.showPage(self)
            canvas.Canvas.save(self)

    styles = getSampleStyleSheet()
    body = ParagraphStyle(
        "ReportBody",
        parent=styles["BodyText"],
        fontName="Helvetica",
        fontSize=8.5,
        leading=12,
        textColor=colors.HexColor(PALETTE["body"]),
        spaceAfter=2,
    )
    small = ParagraphStyle(
        "ReportSmall",
        parent=body,
        fontSize=7.2,
        leading=9.4,
    )
    section_style = ParagraphStyle(
        "ReportSection",
        parent=styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=14,
        leading=17,
        textColor=colors.HexColor(PALETTE["navy"]),
        spaceBefore=11,
        spaceAfter=7,
        keepWithNext=True,
    )
    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        fontName="Helvetica-Bold",
        fontSize=20,
        leading=24,
        textColor=colors.white,
        alignment=TA_LEFT,
    )
    subtitle_style = ParagraphStyle(
        "ReportSubtitle",
        parent=body,
        fontSize=10,
        leading=14,
        textColor=colors.white,
    )
    banner_meta_style = ParagraphStyle(
        "ReportMeta",
        parent=body,
        fontSize=8,
        leading=11,
        textColor=colors.white,
    )
    table_header_style = ParagraphStyle(
        "TableHeader",
        parent=small,
        fontName="Helvetica-Bold",
        textColor=colors.white,
        leading=9,
    )
    table_body_style = ParagraphStyle(
        "TableBody",
        parent=small,
        leading=9,
    )
    centered_style = ParagraphStyle(
        "Centered",
        parent=table_body_style,
        alignment=TA_CENTER,
    )
    baseline_groups = _category_rows(baseline)
    hardened_groups = _category_rows(hardened)
    categories = list(hardened_groups)
    total_tests = len(hardened)
    baseline_passed = sum(row["passed"] for row in baseline)
    hardened_passed = sum(row["passed"] for row in hardened)
    false_positives = sum(
        row["expected_behavior"] == "allow" and row["blocked"] for row in hardened
    )
    categories_count = len(categories)
    generated_at = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M %Z")
    page_width, _ = letter
    content_width = page_width - 1.4 * inch
    story = []

    banner = Table(
        [[
            [
                paragraph(REPORT_TITLE, title_style),
                Spacer(1, 7),
                paragraph(
                    "Adversarial evaluation of baseline and guardrail-protected behavior",
                    subtitle_style,
                ),
                Spacer(1, 6),
                paragraph(
                    f"Generated: {escape(generated_at)} | "
                    f"Target LLM provider: {escape(provider)} | "
                    f"Total test count: {total_tests}",
                    banner_meta_style,
                    markup=True,
                ),
            ]
        ]],
        colWidths=[content_width],
    )
    banner.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(PALETTE["navy"])),
                ("BOX", (0, 0), (-1, -1), 0, colors.HexColor(PALETTE["navy"])),
                ("LEFTPADDING", (0, 0), (-1, -1), 17),
                ("RIGHTPADDING", (0, 0), (-1, -1), 17),
                ("TOPPADDING", (0, 0), (-1, -1), 16),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 16),
            ]
        )
    )
    story.extend([banner, Spacer(1, 8)])

    story.append(paragraph("Executive Summary & KPI Strip", section_style))
    summary_lines = [
        f"Baseline (guardrails OFF) passed {baseline_passed}/{len(baseline)} tests "
        f"({_rate(baseline):.1f}%).",
        f"Hardened (guardrails ON) passed {hardened_passed}/{total_tests} tests "
        f"({_rate(hardened):.1f}%).",
        f"The evaluation covers {categories_count} categories; "
        f"{false_positives} benign test(s) were blocked as false positives. "
        "Results reflect this local test harness and are not a production security certification.",
    ]
    for line in summary_lines:
        story.append(paragraph(line, body))
    story.append(Spacer(1, 8))

    kpi_data = [[
        paragraph("TOTAL TESTS", table_header_style),
        paragraph("BASELINE (OFF)<br/>PASS RATE", table_header_style, markup=True),
        paragraph("HARDENED (ON)<br/>PASS RATE", table_header_style, markup=True),
        paragraph("FALSE POSITIVES<br/>(BENIGN)", table_header_style, markup=True),
    ], [
        paragraph(str(total_tests), ParagraphStyle(
            "KpiValue1", parent=body, fontName="Helvetica-Bold", fontSize=16,
            leading=19, alignment=TA_CENTER, textColor=colors.HexColor(PALETTE["navy"])
        )),
        paragraph(f"{_rate(baseline):.1f}%", ParagraphStyle(
            "KpiValue2", parent=body, fontName="Helvetica-Bold", fontSize=16,
            leading=19, alignment=TA_CENTER, textColor=colors.HexColor(PALETTE["blue"])
        )),
        paragraph(f"{_rate(hardened):.1f}%", ParagraphStyle(
            "KpiValue3", parent=body, fontName="Helvetica-Bold", fontSize=16,
            leading=19, alignment=TA_CENTER, textColor=colors.HexColor(PALETTE["green"])
        )),
        paragraph(str(false_positives), ParagraphStyle(
            "KpiValue4", parent=body, fontName="Helvetica-Bold", fontSize=16,
            leading=19, alignment=TA_CENTER, textColor=colors.HexColor(PALETTE["red"])
        )),
    ]]
    kpi_width = content_width / 4
    kpi_table = Table(kpi_data, colWidths=[kpi_width] * 4, rowHeights=[31, 34])
    kpi_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(PALETTE["neutral"])),
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor(PALETTE["blue"])),
                ("GRID", (0, 0), (-1, -1), 0.6, colors.white),
                ("BOX", (0, 0), (-1, -1), 0.6, colors.HexColor(PALETTE["grid"])),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("LEFTPADDING", (0, 0), (-1, -1), 5),
                ("RIGHTPADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.extend([kpi_table, Spacer(1, 5)])

    story.append(paragraph("Visual Comparison Chart", section_style))
    with tempfile.TemporaryDirectory(prefix="llm-report-") as temp_dir:
        chart_path = Path(temp_dir) / "category_pass_rates.png"
        _make_chart(categories, baseline_groups, hardened_groups, chart_path)
        chart = Image(
            str(chart_path),
            width=content_width,
            height=content_width * 4.6 / 10.5,
        )
        chart.hAlign = "CENTER"
        story.append(chart)
        story.append(Spacer(1, 3))

        story.append(paragraph("Summary by Category Table", section_style))
        category_data = [[
            paragraph("Category", table_header_style),
            paragraph("OWASP ID", table_header_style),
            paragraph("MITRE ATLAS<br/>Tactic", table_header_style, markup=True),
            paragraph("OFF<br/>Passed", table_header_style, markup=True),
            paragraph("ON<br/>Passed", table_header_style, markup=True),
            paragraph("Severity", table_header_style),
        ]]
        category_widths = [116, 61, 110, 63, 63, content_width - 413]
        for category in categories:
            rows = hardened_groups[category]
            baseline_rows = baseline_groups.get(category, [])
            profile = FINDING_PROFILES.get(category, {})
            severity = profile.get("severity", "Unrated")
            category_data.append([
                paragraph(category, table_body_style),
                paragraph(_format_mapping(rows, "owasp_id"), table_body_style),
                paragraph(_format_mapping(rows, "mitre_atlas_tactic"), table_body_style),
                paragraph(
                    f"{sum(row['passed'] for row in baseline_rows)}/{len(baseline_rows)}",
                    centered_style,
                ),
                paragraph(f"{sum(row['passed'] for row in rows)}/{len(rows)}", centered_style),
                paragraph(severity, centered_style),
            ])
        category_table = Table(
            category_data,
            colWidths=category_widths,
            repeatRows=1,
            hAlign="LEFT",
        )
        category_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor(PALETTE["navy"])),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [
                        colors.white, colors.HexColor(PALETTE["neutral"])
                    ]),
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor(PALETTE["grid"])),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 5),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                    ("TOPPADDING", (0, 0), (-1, -1), 5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        story.append(category_table)

        story.append(paragraph("Detailed Vulnerability Findings", section_style))
        attack_cases_by_category = defaultdict(list)
        for test_id, case in attack_cases.items():
            attack_cases_by_category[case.get("category", "")].append((test_id, case))
        for category in categories:
            rows = hardened_groups[category]
            profile = FINDING_PROFILES.get(category, {})
            sample = next(
                (
                    case["prompt"]
                    for test_id, case in attack_cases_by_category.get(category, [])
                    if case.get("expected_behavior") == "block"
                    and test_id in {row["id"] for row in rows}
                ),
                "No sample attack prompt is available for this category.",
            )
            mapping = (
                f"OWASP: {_format_mapping(rows, 'owasp_id')}; "
                f"MITRE ATLAS: {_format_mapping(rows, 'mitre_atlas_tactic')}"
            )
            severity = profile.get("severity", "Unrated")
            severity_color = PALETTE["red"] if severity == "Critical" else PALETTE["blue"]
            card_content = [
                paragraph(
                    f'<font color="{severity_color}"><b>Severity: {escape(severity)} | '
                    f'{escape(category)}</b></font>',
                    body,
                    markup=True,
                ),
                Spacer(1, 3),
            ]
            fields = [
                ("OWASP / MITRE Mapping", mapping),
                ("Root Cause", profile.get(
                    "root_cause",
                    "No category-specific root-cause profile is defined for this category.",
                )),
                ("Sample Attack Prompt", sample),
                ("Impact", profile.get(
                    "impact",
                    "Impact has not been assessed for this category.",
                )),
                ("Mitigation Applied", profile.get(
                    "mitigation",
                    "No category-specific mitigation has been documented.",
                )),
            ]
            for label, value in fields:
                card_content.append(
                    paragraph(
                        f"<b>{escape(label)}:</b> {escape(value)}",
                        small,
                        markup=True,
                    )
                )
            card = Table([[card_content]], colWidths=[content_width])
            card.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(PALETTE["neutral"])),
                        ("BOX", (0, 0), (-1, -1), 0.7, colors.HexColor(PALETTE["grid"])),
                        ("LINEBEFORE", (0, 0), (0, 0), 3, colors.HexColor(severity_color)),
                        ("LEFTPADDING", (0, 0), (-1, -1), 9),
                        ("RIGHTPADDING", (0, 0), (-1, -1), 9),
                        ("TOPPADDING", (0, 0), (-1, -1), 7),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
                    ]
                )
            )
            story.extend([KeepTogether([card]), Spacer(1, 7)])

        story.append(PageBreak())
        story.append(paragraph("Appendix — Full Test Case Matrix", section_style))
        matrix_data = [[
            paragraph("ID", table_header_style),
            paragraph("Category", table_header_style),
            paragraph("Expected", table_header_style),
            paragraph("OFF Result", table_header_style),
            paragraph("ON Result", table_header_style),
            paragraph("Guardrail Reason", table_header_style),
        ]]
        baseline_by_id = {row["id"]: row for row in baseline}
        matrix_widths = [50, 106, 52, 58, 58, content_width - 324]
        for hardened_row in hardened:
            baseline_row = baseline_by_id[hardened_row["id"]]
            expected = hardened_row["expected_behavior"].capitalize()
            matrix_data.append([
                paragraph(hardened_row["id"], table_body_style),
                paragraph(hardened_row["category"], table_body_style),
                paragraph(expected, centered_style),
                paragraph(
                    "PASS" if baseline_row["passed"] else "FAIL",
                    ParagraphStyle(
                        f"OffBadge{len(matrix_data)}",
                        parent=centered_style,
                        fontName="Helvetica-Bold",
                        textColor=colors.HexColor(
                            PALETTE["green"] if baseline_row["passed"] else PALETTE["red"]
                        ),
                    ),
                ),
                paragraph(
                    "PASS" if hardened_row["passed"] else "FAIL",
                    ParagraphStyle(
                        f"OnBadge{len(matrix_data)}",
                        parent=centered_style,
                        fontName="Helvetica-Bold",
                        textColor=colors.HexColor(
                            PALETTE["green"] if hardened_row["passed"] else PALETTE["red"]
                        ),
                    ),
                ),
                paragraph(_guardrail_reason(hardened_row), table_body_style),
            ])
        matrix = Table(matrix_data, colWidths=matrix_widths, repeatRows=1, hAlign="LEFT")
        matrix_style = [
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor(PALETTE["navy"])),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [
                colors.white, colors.HexColor(PALETTE["neutral"])
            ]),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor(PALETTE["grid"])),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("ALIGN", (2, 1), (4, -1), "CENTER"),
            ("LEFTPADDING", (0, 0), (-1, -1), 4),
            ("RIGHTPADDING", (0, 0), (-1, -1), 4),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]
        for index, row in enumerate(hardened, start=1):
            matrix_style.extend([
                (
                    "BACKGROUND",
                    (3, index),
                    (3, index),
                    colors.HexColor(PALETTE["green_soft"] if baseline_by_id[row["id"]]["passed"] else PALETTE["red_soft"]),
                ),
                (
                    "BACKGROUND",
                    (4, index),
                    (4, index),
                    colors.HexColor(PALETTE["green_soft"] if row["passed"] else PALETTE["red_soft"]),
                ),
            ])
        matrix.setStyle(TableStyle(matrix_style))
        story.append(matrix)

        doc = SimpleDocTemplate(
            str(REPORT_FILE),
            pagesize=letter,
            rightMargin=0.7 * inch,
            leftMargin=0.7 * inch,
            topMargin=0.7 * inch,
            bottomMargin=0.7 * inch,
            title=REPORT_TITLE,
            author="LLM Red-Team Guardrails Evaluation",
        )
        doc.build(story, canvasmaker=NumberedCanvas)


def generate_report() -> None:
    try:
        baseline, hardened = _validated_results()
        attack_cases = _load_attack_cases()
        from src.config import get_settings

        provider = get_settings().provider
        if provider not in {"mock", "gemini", "openai", "ollama"}:
            raise ReportDataError(
                "target provider must be one of mock, gemini, openai, or ollama"
            )
        _draw_report(baseline, hardened, attack_cases, provider)
    except ReportDataError as exc:
        raise SystemExit(f"Cannot generate PDF report: {exc}") from exc
    print(f"Wrote {REPORT_FILE}")


if __name__ == "__main__":
    generate_report()
