"""Reporting routes: HTML preview, streaming CSV export, and ReportLab PDF export."""

from __future__ import annotations

from flask import Blueprint, Response, g, render_template, request, stream_with_context

from app.security.decorators import permission_required
from app.security.validators import ValidationError
from app.services.audit_service import log_event
from app.services.report_service import (
    REPORT_TYPES,
    attach_ai_report_summary,
    build_report_pdf,
    generate_report_data,
    stream_report_csv,
)

reports_bp = Blueprint("reports", __name__)


@reports_bp.get("/reports")
@permission_required("reports.view")
def reports_index():
    """Render report selector, date filters, and live scoped preview."""
    rtype = request.args.get("type", "weekly")
    start_date = request.args.get("start_date", "")
    end_date = request.args.get("end_date", "")
    error = None
    report = None

    try:
        report = generate_report_data(
            report_type=rtype,
            user=g.current_user,
            start_date=start_date,
            end_date=end_date,
        )
        if request.args.get("ai", "1") != "0":
            attach_ai_report_summary(report)
    except ValidationError as exc:
        error = str(exc)
        rtype = "weekly"

    return render_template(
        "reports/index.html",
        report_types=REPORT_TYPES,
        selected_type=rtype,
        start_date=start_date,
        end_date=end_date,
        report=report,
        error=error,
    )


@reports_bp.get("/reports/export/csv")
@permission_required("reports.view")
def reports_export_csv():
    """Stream a formula-injection-safe CSV export."""
    rtype = request.args.get("type", "weekly")
    start_date = request.args.get("start_date", "")
    end_date = request.args.get("end_date", "")
    try:
        report = generate_report_data(
            report_type=rtype,
            user=g.current_user,
            start_date=start_date,
            end_date=end_date,
        )
        if request.args.get("ai", "1") != "0":
            attach_ai_report_summary(report)
    except ValidationError as exc:
        return render_template("error.html", status_code=400, message=str(exc)), 400

    log_event(
        actor_id=g.current_user.get("_id"),
        action="report_exported_csv",
        target=rtype,
        ip=request.remote_addr,
        outcome="success",
        details={"rows": report["summary"]["row_count"]},
    )
    filename = f"scs_report_{rtype}.csv"
    return Response(
        stream_with_context(stream_report_csv(report)),
        mimetype="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@reports_bp.get("/reports/export/pdf")
@permission_required("reports.view")
def reports_export_pdf():
    """Generate and return a ReportLab PDF export."""
    rtype = request.args.get("type", "weekly")
    start_date = request.args.get("start_date", "")
    end_date = request.args.get("end_date", "")
    try:
        report = generate_report_data(
            report_type=rtype,
            user=g.current_user,
            start_date=start_date,
            end_date=end_date,
        )
        if request.args.get("ai", "1") != "0":
            attach_ai_report_summary(report)
    except ValidationError as exc:
        return render_template("error.html", status_code=400, message=str(exc)), 400

    pdf_bytes = build_report_pdf(report)
    log_event(
        actor_id=g.current_user.get("_id"),
        action="report_exported_pdf",
        target=rtype,
        ip=request.remote_addr,
        outcome="success",
        details={"rows": report["summary"]["row_count"]},
    )
    filename = f"scs_report_{rtype}.pdf"
    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
