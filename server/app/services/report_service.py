"""Reporting service: 10 report types, permission scoping, safe CSV streaming, ReportLab PDF."""

from __future__ import annotations

import csv
from datetime import datetime, timedelta, timezone
import io
from typing import Any, Iterator
from pymongo import DESCENDING
from pymongo.database import Database
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.pdfgen import canvas
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.models.db import get_db
from app.security.validators import ValidationError, validate_choice
from app.services.incident_service import _scope_query_for_user

REPORT_TYPES: tuple[tuple[str, str], ...] = (
    ("daily", "Daily Summary (Last 24h)"),
    ("weekly", "Weekly Summary (Last 7 Days)"),
    ("monthly", "Monthly Summary (Last 30 Days)"),
    ("computer", "Computer-Wise Incidents"),
    ("lab", "Lab-Wise Incidents"),
    ("branch", "Branch-Wise Incidents"),
    ("section", "Section-Wise Incidents"),
    ("restricted_websites", "Restricted Websites"),
    ("resolved_vs_unresolved", "Resolved vs Unresolved Incidents"),
    ("faculty_notifications", "Faculty Notification Report"),
)
REPORT_TYPE_KEYS: frozenset[str] = frozenset(k for k, _ in REPORT_TYPES)


def sanitize_csv_cell(value: Any) -> str:
    """Neutralize spreadsheet formula injection (=, +, -, @, tab, CR)."""
    text = "" if value is None else str(value)
    if text and text[0] in {"=", "+", "-", "@", "\t", "\r"}:
        return "'" + text
    return text


def _parse_date_range(
    report_type: str,
    start_date: str = "",
    end_date: str = "",
) -> tuple[datetime, datetime]:
    now = datetime.now(timezone.utc)
    if start_date.strip() or end_date.strip():
        try:
            s_dt = (
                datetime.fromisoformat(start_date.strip() + "T00:00:00+00:00")
                if start_date.strip()
                else now - timedelta(days=30)
            )
            e_dt = (
                datetime.fromisoformat(end_date.strip() + "T23:59:59+00:00")
                if end_date.strip()
                else now
            )
            return s_dt, e_dt
        except ValueError as exc:
            raise ValidationError("Invalid date format. Use YYYY-MM-DD.") from exc

    days = 1 if report_type == "daily" else 7 if report_type == "weekly" else 30
    return now - timedelta(days=days), now


def generate_report_data(
    *,
    report_type: str,
    user: dict[str, Any],
    start_date: str = "",
    end_date: str = "",
    db: Database | None = None,
) -> dict[str, Any]:
    """Build scoped report headers, rows, and summary counts from real MongoDB data."""
    rtype = validate_choice(report_type, REPORT_TYPE_KEYS, "report_type")
    target_db = db if db is not None else get_db()
    s_dt, e_dt = _parse_date_range(rtype, start_date, end_date)

    scope_q = _scope_query_for_user(user, target_db)
    base_match: dict[str, Any] = {"created_at": {"$gte": s_dt, "$lte": e_dt}}
    if scope_q:
        base_match = {"$and": [base_match, scope_q]}

    title = dict(REPORT_TYPES)[rtype]
    headers: list[str] = []
    rows: list[list[Any]] = []
    summary: dict[str, Any] = {
        "total_incidents": target_db["incidents"].count_documents(base_match),
        "window_start": s_dt.strftime("%Y-%m-%d %H:%M UTC"),
        "window_end": e_dt.strftime("%Y-%m-%d %H:%M UTC"),
    }

    if rtype in {"daily", "weekly", "monthly"}:
        headers = ["Device", "Lab", "Branch/Sec", "Category", "Risk", "Status", "Assigned To", "Created (UTC)"]
        for inc in target_db["incidents"].find(base_match).sort("created_at", DESCENDING).limit(500):
            ts = inc.get("created_at")
            rows.append(
                [
                    inc.get("device_id", ""),
                    inc.get("lab_code", ""),
                    f"{inc.get('branch', '')}/{inc.get('section', '')}",
                    inc.get("category", ""),
                    inc.get("risk_score", 0),
                    inc.get("status", ""),
                    inc.get("assigned_to_name") or inc.get("assignment_source", ""),
                    ts.strftime("%Y-%m-%d %H:%M") if isinstance(ts, datetime) else "",
                ]
            )

    elif rtype in {"computer", "lab", "branch", "section"}:
        field_map = {
            "computer": "device_id",
            "lab": "lab_code",
            "branch": "branch",
            "section": "section",
        }
        group_field = field_map[rtype]
        headers = [rtype.capitalize(), "Incidents", "Avg Risk Score", "Max Risk Score"]
        pipeline = [
            {"$match": base_match},
            {
                "$group": {
                    "_id": f"${group_field}",
                    "count": {"$sum": 1},
                    "avg_risk": {"$avg": "$risk_score"},
                    "max_risk": {"$max": "$risk_score"},
                }
            },
            {"$sort": {"count": -1}},
        ]
        for r in target_db["incidents"].aggregate(pipeline):
            rows.append(
                [
                    r.get("_id") or "Unassigned",
                    int(r["count"]),
                    round(float(r.get("avg_risk") or 0), 1),
                    int(r.get("max_risk") or 0),
                ]
            )

    elif rtype == "restricted_websites":
        headers = ["Registrable Domain", "Samples", "Total Duration (s)"]
        act_q: dict[str, Any] = {
            "timestamp": {"$gte": s_dt, "$lte": e_dt},
            "registrable_domain": {"$ne": None},
        }
        if user.get("role") in {"faculty", "lab_admin"} and user.get("assigned_labs"):
            act_q["lab_code"] = {"$in": user["assigned_labs"]}
        pipeline = [
            {"$match": act_q},
            {
                "$group": {
                    "_id": "$registrable_domain",
                    "samples": {"$sum": 1},
                    "seconds": {"$sum": "$interval_seconds"},
                }
            },
            {"$sort": {"seconds": -1}},
            {"$limit": 100},
        ]
        for r in target_db["activity"].aggregate(pipeline):
            rows.append([r.get("_id") or "", int(r["samples"]), int(r["seconds"])])

    elif rtype == "resolved_vs_unresolved":
        headers = ["Status", "Incident Count"]
        pipeline = [
            {"$match": base_match},
            {"$group": {"_id": "$status", "count": {"$sum": 1}}},
            {"$sort": {"count": -1}},
        ]
        resolved_cnt = 0
        unresolved_cnt = 0
        for r in target_db["incidents"].aggregate(pipeline):
            st = str(r.get("_id") or "unknown")
            cnt = int(r["count"])
            if st in {"resolved", "false_positive"}:
                resolved_cnt += cnt
            else:
                unresolved_cnt += cnt
            rows.append([st, cnt])
        summary["resolved"] = resolved_cnt
        summary["unresolved"] = unresolved_cnt

    elif rtype == "faculty_notifications":
        headers = ["Recipient", "Incident ID", "Status", "Attempts", "Created (UTC)", "Error"]
        em_q: dict[str, Any] = {"created_at": {"$gte": s_dt, "$lte": e_dt}}
        if user.get("role") == "faculty":
            em_q["recipient"] = user.get("email", "")
        for em in target_db["email_logs"].find(em_q).sort("created_at", DESCENDING).limit(500):
            ts = em.get("created_at")
            rows.append(
                [
                    em.get("recipient", ""),
                    str(em.get("incident_id", "")),
                    em.get("status", ""),
                    int(em.get("attempts", 0)),
                    ts.strftime("%Y-%m-%d %H:%M") if isinstance(ts, datetime) else "",
                    em.get("error_summary") or "",
                ]
            )

    summary["row_count"] = len(rows)
    if rtype == "faculty_notifications":
        demo_q = {"created_at": {"$gte": s_dt, "$lte": e_dt}, "is_demo": True}
        summary["contains_demo_data"] = target_db["email_logs"].find_one(demo_q, {"_id": 1}) is not None
    else:
        demo_q = {"$and": [base_match, {"is_demo": True}]}
        summary["contains_demo_data"] = target_db["incidents"].find_one(demo_q, {"_id": 1}) is not None
    return {
        "report_type": rtype,
        "title": title,
        "headers": headers,
        "rows": rows,
        "summary": summary,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "generated_by": user.get("email", "unknown"),
    }


def stream_report_csv(report: dict[str, Any]) -> Iterator[str]:
    """Stream CSV rows while neutralizing formula-injection prefixes."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    if report.get("summary", {}).get("contains_demo_data"):
        writer.writerow(["Notice: Contains demo data (development/presentation only)"])
        yield buf.getvalue()
        buf.seek(0)
        buf.truncate(0)
    writer.writerow([sanitize_csv_cell(h) for h in report["headers"]])
    yield buf.getvalue()
    buf.seek(0)
    buf.truncate(0)

    for row in report["rows"]:
        writer.writerow([sanitize_csv_cell(cell) for cell in row])
        yield buf.getvalue()
        buf.seek(0)
        buf.truncate(0)


class _NumberedCanvas(canvas.Canvas):
    """ReportLab canvas subclass rendering 'Page X of Y' footers."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._saved_page_states: list[dict[str, Any]] = []

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        num_pages = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self._draw_page_number(num_pages)
            super().showPage()
        super().save()

    def _draw_page_number(self, page_count: int) -> None:
        self.setFont("Helvetica", 8)
        self.setFillColor(colors.grey)
        self.drawRightString(self._pagesize[0] - 36, 20, f"Page {self._pageNumber} of {page_count}")


def build_report_pdf(report: dict[str, Any]) -> bytes:
    """Render a structured ReportLab PDF with title, metadata, summary, table, and page numbers."""
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=landscape(A4), leftMargin=36, rightMargin=36, topMargin=36, bottomMargin=36)
    styles = getSampleStyleSheet()
    elements: list[Any] = [
        Paragraph(f"Smart Campus Shield AI &mdash; {report['title']}", styles["Title"]),
        Spacer(1, 6),
        Paragraph(
            f"Generated: {report['generated_at']} &nbsp;|&nbsp; Generated by: {report['generated_by']} "
            f"&nbsp;|&nbsp; Window: {report['summary']['window_start']} to {report['summary']['window_end']} "
            f"&nbsp;|&nbsp; Rows: {report['summary']['row_count']}"
            + (
                " &nbsp;|&nbsp; <b>Notice: Contains demo data</b>"
                if report.get("summary", {}).get("contains_demo_data")
                else ""
            ),
            styles["Normal"],
        ),
        Spacer(1, 12),
    ]

    table_data = [report["headers"]] + [[str(c) for c in row] for row in report["rows"]]
    if len(table_data) == 1:
        table_data.append(["No matching records for selected period"] + [""] * (len(report["headers"]) - 1))

    tbl = Table(table_data, repeatRows=1)
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1d4ed8")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
            ]
        )
    )
    elements.append(tbl)
    doc.build(elements, canvasmaker=_NumberedCanvas)
    return buf.getvalue()
