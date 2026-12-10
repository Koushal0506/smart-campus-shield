"""Phase 10 tests: upload security, OCR pipeline, fuzzy matching, missing Tesseract, draft-only save."""

from __future__ import annotations

import io
from PIL import Image
import pytest

from app.services.faculty_service import create_faculty, create_subject
from app.services.lab_service import create_lab
from app.services.ocr_service import (
    detect_tesseract,
    fuzzy_match_value,
    parse_ocr_lines_to_entries,
    preprocess_image_for_ocr,
    run_ocr_job,
    safe_upload_path,
    validate_and_save_upload,
)
from app.services.user_service import create_user
from app.security.validators import ValidationError

_PW = "Campus@Shield2026!"


def _login(client, email: str):
    return client.post("/login", data={"email": email, "password": _PW})


def _make_png_bytes() -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", (200, 100), color="white").save(buf, format="PNG")
    return buf.getvalue()


def test_upload_validation_rejects_bad_ext_spoofed_mime_oversize_and_traversal(tmp_path):
    """Reject invalid extensions, spoofed MIME/magic bytes, oversized files, and path traversal."""
    png_bytes = _make_png_bytes()

    with pytest.raises(ValidationError):
        validate_and_save_upload(
            filename="malware.exe", mime_type="application/octet-stream",
            raw_bytes=b"MZ...", upload_dir=tmp_path,
        )

    # Spoofed MIME: PNG bytes claimed as application/pdf or .jpg extension.
    with pytest.raises(ValidationError):
        validate_and_save_upload(
            filename="fake.jpg", mime_type="image/jpeg",
            raw_bytes=png_bytes, upload_dir=tmp_path,
        )
    with pytest.raises(ValidationError):
        validate_and_save_upload(
            filename="fake.png", mime_type="application/pdf",
            raw_bytes=png_bytes, upload_dir=tmp_path,
        )

    # Oversized (> max_bytes) rejected.
    with pytest.raises(ValidationError):
        validate_and_save_upload(
            filename="big.png", mime_type="image/png",
            raw_bytes=png_bytes, upload_dir=tmp_path, max_bytes=10,
        )

    # Valid PNG saves with randomized hex filename; path traversal rejected.
    saved = validate_and_save_upload(
        filename="tt.png", mime_type="image/png",
        raw_bytes=png_bytes, upload_dir=tmp_path,
    )
    assert saved["stored_filename"] != "tt.png"
    assert safe_upload_path(tmp_path, saved["stored_filename"]).exists()
    with pytest.raises(ValidationError):
        safe_upload_path(tmp_path, "../../server.py")


def test_missing_tesseract_fails_cleanly_without_fake_results(db_or_skip, tmp_path, monkeypatch):
    """When Tesseract is missing, run_ocr_job marks status=failed with Windows help and 0 fake entries."""
    from pathlib import Path
    monkeypatch.setattr("shutil.which", lambda _: None)
    orig_exists = Path.exists
    monkeypatch.setattr(
        "app.services.ocr_service.Path.exists",
        lambda self: False if "tesseract" in str(self).lower() else orig_exists(self),
    )
    tess = detect_tesseract(configured_cmd=r"C:\nonexistent\tesseract.exe")
    assert tess["installed"] is False
    assert "TESSERACT_CMD" in tess["install_help"]

    saved = validate_and_save_upload(
        filename="tt.png", mime_type="image/png",
        raw_bytes=_make_png_bytes(), upload_dir=tmp_path,
    )
    job_res = db_or_skip["ocr_jobs"].insert_one(
        {
            "branch": "CSE", "section": "A",
            "original_filename": saved["original_filename"],
            "stored_filename": saved["stored_filename"],
            "mime_type": saved["mime_type"], "size_bytes": saved["size_bytes"],
            "status": "queued", "extracted_entries": [],
        }
    )
    run_ocr_job(
        job_res.inserted_id, upload_dir=tmp_path,
        tesseract_cmd=r"C:\nonexistent\tesseract.exe", db=db_or_skip,
    )
    job = db_or_skip["ocr_jobs"].find_one({"_id": job_res.inserted_id})
    assert job["status"] == "failed"
    assert job["extracted_entries"] == []
    assert "Tesseract" in job["error"]


def test_fuzzy_matching_confidence_levels_and_ocr_smoke(db_or_skip, tmp_path, monkeypatch):
    """Test Pillow preprocessing, fuzzy matching scores/confidence levels, and mocked OCR smoke run."""
    admin = create_user(email="admin@college.edu", name="Admin", role="super_admin", password=_PW)
    create_faculty(name="Dr. Ramesh Kumar", email="ramesh@college.edu", department="CSE", actor_user=admin, db=db_or_skip)
    create_subject(code="CS401", name="Cyber Security", subject_type="practical", actor_user=admin, db=db_or_skip)
    create_lab(name="Cyber Lab", building="B1", room="201", actor_user=admin)

    # High vs Low confidence checks.
    high = fuzzy_match_value("Dr. Ramesh Kumar", ["Dr. Ramesh Kumar", "Prof. Anita"], ocr_conf=92.0)
    low = fuzzy_match_value("xyz123", ["Dr. Ramesh Kumar", "Prof. Anita"], ocr_conf=90.0)
    assert high["confidence"] == "High"
    assert low["confidence"] == "Low"

    # Real Pillow preprocessing smoke test.
    img = Image.new("RGB", (400, 200), color="white")
    proc = preprocess_image_for_ocr(img)
    assert proc.mode == "L"
    assert proc.width >= 1400

    # Mock Tesseract detection + image_to_data for deterministic OCR pipeline smoke test.
    monkeypatch.setattr(
        "app.services.ocr_service.detect_tesseract",
        lambda cmd="": {"installed": True, "cmd": "tesseract", "install_help": ""},
    )
    monkeypatch.setattr(
        "app.services.ocr_service.pytesseract.image_to_data",
        lambda *args, **kwargs: {
            "text": ["Monday", "10:00-12:00", "CS401", "Dr.", "Ramesh", "Kumar", "Practical", "Cyber", "Lab"],
            "conf": ["90", "92", "95", "88", "89", "91", "90", "90", "90"],
            "block_num": [1] * 9,
            "par_num": [1] * 9,
            "line_num": [1] * 9,
        },
    )

    saved = validate_and_save_upload(
        filename="tt.png", mime_type="image/png",
        raw_bytes=_make_png_bytes(), upload_dir=tmp_path,
    )
    job_res = db_or_skip["ocr_jobs"].insert_one(
        {
            "branch": "CSE", "section": "A",
            "original_filename": saved["original_filename"],
            "stored_filename": saved["stored_filename"],
            "mime_type": saved["mime_type"], "size_bytes": saved["size_bytes"],
            "status": "queued", "extracted_entries": [],
        }
    )
    run_ocr_job(job_res.inserted_id, upload_dir=tmp_path, db=db_or_skip)
    job = db_or_skip["ocr_jobs"].find_one({"_id": job_res.inserted_id})
    assert job["status"] == "done"
    assert len(job["extracted_entries"]) == 1
    entry = job["extracted_entries"][0]
    assert entry["start_time"] == "10:00"
    assert entry["end_time"] == "12:00"
    assert entry["subject_code"] == "CS401"


def test_ocr_routes_permissions_and_draft_only_approval_restriction(client, db_or_skip):
    """Faculty gets 403 on OCR routes; saving OCR result creates DRAFT only with file audit ref."""
    admin = create_user(email="admin@college.edu", name="Admin", role="super_admin", password=_PW)
    create_user(email="fac@college.edu", name="Faculty", role="faculty", password=_PW)
    fac = create_faculty(name="Prof Sita", email="sita@college.edu", department="CSE", actor_user=admin, db=db_or_skip)
    create_subject(code="CS402", name="OS", subject_type="theory", actor_user=admin, db=db_or_skip)

    _login(client, "fac@college.edu")
    assert client.get("/timetables/ocr").status_code == 403
    client.post("/logout")

    _login(client, "admin@college.edu")
    job_res = db_or_skip["ocr_jobs"].insert_one(
        {
            "branch": "CSE", "section": "A",
            "original_filename": "sem1.png", "stored_filename": "a" * 32 + ".png",
            "mime_type": "image/png", "size_bytes": 1234,
            "status": "done", "extracted_entries": [],
        }
    )
    save_resp = client.post(
        f"/timetables/ocr/{job_res.inserted_id}/save-draft",
        data={
            "branch": "CSE", "section": "A", "academic_term": "2026-S1",
            "effective_from": "2026-12-01", "effective_to": "2026-12-31",
            "day_of_week": ["0"], "start_time": ["09:00"], "end_time": ["10:00"],
            "subject_code": ["CS402"], "faculty_id": [str(fac["_id"])],
            "session_type": ["theory"], "lab_code": [""],
        },
    )
    assert save_resp.status_code == 302
    tt = db_or_skip["timetables"].find_one({"source_ocr_job_id": job_res.inserted_id})
    assert tt is not None
    assert tt["status"] == "draft"
    assert tt["original_filename"] == "sem1.png"
