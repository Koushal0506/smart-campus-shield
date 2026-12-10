"""Timetable OCR upload, background status, preview, and draft-save routes."""

from __future__ import annotations

from datetime import datetime, timezone
from bson import ObjectId
from flask import Blueprint, current_app, g, redirect, render_template, request, send_file, url_for
from pymongo import DESCENDING

from app.extensions import limiter
from app.models.db import get_db
from app.security.decorators import permission_required
from app.security.validators import ValidationError, validate_choice
from app.services.audit_service import log_event
from app.services.device_service import get_allowed_branches_and_sections
from app.services.faculty_service import list_faculty, list_subjects
from app.services.lab_service import get_labs_for_user
from app.services.ocr_service import (
    detect_tesseract,
    enqueue_ocr_job,
    safe_upload_path,
    validate_and_save_upload,
)
from app.services.timetable_service import (
    DAY_NAMES,
    SESSION_TYPES,
    add_timetable_entry,
    create_timetable,
)

ocr_bp = Blueprint("ocr", __name__)


@ocr_bp.get("/timetables/ocr")
@permission_required("timetable.manage")
def ocr_upload_page():
    """Render timetable OCR upload form, Tesseract status, and recent OCR jobs."""
    branches, sections = get_allowed_branches_and_sections()
    tess = detect_tesseract(current_app.config.get("TESSERACT_CMD", ""))
    jobs = list(get_db()["ocr_jobs"].find({}).sort("created_at", DESCENDING).limit(20))
    return render_template(
        "timetables/ocr_upload.html",
        branches=branches,
        sections=sections,
        tess=tess,
        jobs=jobs,
        error=request.args.get("error"),
        message=request.args.get("message"),
    )


@ocr_bp.post("/timetables/ocr/upload")
@permission_required("timetable.manage")
@limiter.limit("10 per minute")
def ocr_upload_submit():
    """Validate uploaded timetable file, persist outside static/, and enqueue OCR."""
    branches, sections = get_allowed_branches_and_sections()
    try:
        branch = validate_choice(request.form.get("branch"), branches, "branch")
        section = validate_choice(request.form.get("section"), sections, "section")
    except ValidationError as exc:
        return redirect(url_for("ocr.ocr_upload_page", error=str(exc)))

    uploaded = request.files.get("timetable_file")
    if uploaded is None or not uploaded.filename:
        return redirect(url_for("ocr.ocr_upload_page", error="Please select a JPG, PNG, or PDF file."))

    raw_bytes = uploaded.read()
    try:
        saved = validate_and_save_upload(
            filename=uploaded.filename,
            mime_type=uploaded.mimetype or "",
            raw_bytes=raw_bytes,
            upload_dir=current_app.config["UPLOAD_FOLDER"],
            max_bytes=int(current_app.config.get("MAX_CONTENT_LENGTH", 10 * 1024 * 1024)),
            max_pdf_pages=int(current_app.config.get("OCR_MAX_PDF_PAGES", 5)),
        )
    except ValidationError as exc:
        return redirect(url_for("ocr.ocr_upload_page", error=str(exc)))

    now = datetime.now(timezone.utc)
    job_doc = {
        "branch": branch,
        "section": section,
        "original_filename": saved["original_filename"],
        "stored_filename": saved["stored_filename"],
        "mime_type": saved["mime_type"],
        "size_bytes": saved["size_bytes"],
        "status": "queued",
        "extracted_entries": [],
        "error": None,
        "uploaded_by": g.current_user.get("_id"),
        "created_at": now,
    }
    res = get_db()["ocr_jobs"].insert_one(job_doc)

    log_event(
        actor_id=g.current_user.get("_id"),
        action="timetable_ocr_uploaded",
        target=str(res.inserted_id),
        ip=request.remote_addr,
        outcome="success",
        details={"original_filename": saved["original_filename"], "size_bytes": saved["size_bytes"]},
    )

    enqueue_ocr_job(
        res.inserted_id,
        upload_dir=current_app.config["UPLOAD_FOLDER"],
        tesseract_cmd=current_app.config.get("TESSERACT_CMD", ""),
        timeout_seconds=int(current_app.config.get("OCR_TIMEOUT_SECONDS", 60)),
        max_pdf_pages=int(current_app.config.get("OCR_MAX_PDF_PAGES", 5)),
    )
    return redirect(url_for("ocr.ocr_review_page", job_id=str(res.inserted_id), message="OCR job queued."))


@ocr_bp.get("/timetables/ocr/<job_id>")
@permission_required("timetable.manage")
def ocr_review_page(job_id: str):
    """Display original file preview and editable extracted timetable entries."""
    if not ObjectId.is_valid(job_id):
        return render_template("error.html", status_code=404, message="OCR job not found."), 404
    job = get_db()["ocr_jobs"].find_one({"_id": ObjectId(job_id)})
    if job is None:
        return render_template("error.html", status_code=404, message="OCR job not found."), 404

    branches, sections = get_allowed_branches_and_sections()
    return render_template(
        "timetables/ocr_review.html",
        job=job,
        branches=branches,
        sections=sections,
        day_names=DAY_NAMES,
        subjects=list_subjects(),
        faculty_list=list_faculty(active_only=True),
        labs=get_labs_for_user(g.current_user),
        session_types=SESSION_TYPES,
        error=request.args.get("error"),
        message=request.args.get("message"),
    )


@ocr_bp.get("/timetables/ocr/<job_id>/file")
@permission_required("timetable.manage")
def ocr_preview_file(job_id: str):
    """Serve the original uploaded timetable file securely to authorized admins only."""
    if not ObjectId.is_valid(job_id):
        return render_template("error.html", status_code=404, message="File not found."), 404
    job = get_db()["ocr_jobs"].find_one({"_id": ObjectId(job_id)})
    if job is None:
        return render_template("error.html", status_code=404, message="File not found."), 404
    try:
        path = safe_upload_path(current_app.config["UPLOAD_FOLDER"], job["stored_filename"])
    except ValidationError:
        return render_template("error.html", status_code=404, message="File not found."), 404
    return send_file(path, mimetype=job["mime_type"], as_attachment=False)


@ocr_bp.post("/timetables/ocr/<job_id>/save-draft")
@permission_required("timetable.manage")
def ocr_save_draft(job_id: str):
    """Validate edited OCR entries via Phase 9 rules and save ONLY as a DRAFT timetable."""
    if not ObjectId.is_valid(job_id):
        return render_template("error.html", status_code=404, message="OCR job not found."), 404
    db = get_db()
    job = db["ocr_jobs"].find_one({"_id": ObjectId(job_id)})
    if job is None:
        return render_template("error.html", status_code=404, message="OCR job not found."), 404

    try:
        tt = create_timetable(
            branch=request.form.get("branch"),
            section=request.form.get("section"),
            academic_term=request.form.get("academic_term"),
            effective_from=request.form.get("effective_from"),
            effective_to=request.form.get("effective_to"),
            actor_user=g.current_user,
            ip_address=request.remote_addr,
            db=db,
        )
        # Persist audit reference to original uploaded file; status remains strictly 'draft'.
        db["timetables"].update_one(
            {"_id": tt["_id"]},
            {
                "$set": {
                    "source_ocr_job_id": job["_id"],
                    "original_filename": job["original_filename"],
                    "stored_filename": job["stored_filename"],
                }
            },
        )

        days = request.form.getlist("day_of_week")
        starts = request.form.getlist("start_time")
        ends = request.form.getlist("end_time")
        subjects = request.form.getlist("subject_code")
        faculties = request.form.getlist("faculty_id")
        types = request.form.getlist("session_type")
        labs = request.form.getlist("lab_code")

        for i in range(len(days)):
            add_timetable_entry(
                timetable_id=str(tt["_id"]),
                day_of_week=days[i],
                start_time=starts[i],
                end_time=ends[i],
                subject_code=subjects[i],
                faculty_id=faculties[i],
                session_type=types[i],
                lab_code=labs[i] if i < len(labs) else "",
                actor_user=g.current_user,
                ip_address=request.remote_addr,
                db=db,
            )
    except ValidationError as exc:
        return redirect(url_for("ocr.ocr_review_page", job_id=job_id, error=str(exc)))

    log_event(
        actor_id=g.current_user.get("_id"),
        action="timetable_ocr_draft_saved",
        target=str(tt["_id"]),
        ip=request.remote_addr,
        outcome="success",
        details={"ocr_job_id": job_id, "original_filename": job["original_filename"]},
    )
    return redirect(
        url_for(
            "timetables.timetable_grid",
            timetable_id=str(tt["_id"]),
            message="Saved as DRAFT from OCR. Review and manually approve when ready.",
        )
    )
