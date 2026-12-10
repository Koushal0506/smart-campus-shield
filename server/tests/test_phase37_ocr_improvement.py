"""Tests for Phase 37: Improved AI timetable OCR extraction, missing/ambiguous flags, and approval gating."""

from datetime import datetime, timezone
import io
from PIL import Image, ImageDraw

from app.services.ocr_service import parse_ocr_lines_to_entries, preprocess_image_for_ocr, validate_and_save_upload
from app.services.timetable_service import create_timetable, get_active_entry


def _make_sample_image_bytes(fmt: str) -> bytes:
    img = Image.new("RGB", (400, 120), color="white")
    draw = ImageDraw.Draw(img)
    draw.text((10, 20), "CSE Section A Monday 09:00-10:00 CS301", fill="black")
    buf = io.BytesIO()
    img.save(buf, format=fmt)
    return buf.getvalue()


def test_preprocess_and_upload_validation_for_png_and_jpeg(tmp_path):
    png_bytes = _make_sample_image_bytes("PNG")
    jpg_bytes = _make_sample_image_bytes("JPEG")

    saved_png = validate_and_save_upload(
        filename="timetable.png",
        mime_type="image/png",
        raw_bytes=png_bytes,
        upload_dir=tmp_path,
    )
    saved_jpg = validate_and_save_upload(
        filename="timetable.jpg",
        mime_type="image/jpeg",
        raw_bytes=jpg_bytes,
        upload_dir=tmp_path,
    )
    assert saved_png["stored_filename"].endswith(".png")
    assert saved_jpg["stored_filename"].endswith(".jpg")

    with Image.open(io.BytesIO(png_bytes)) as im:
        processed = preprocess_image_for_ocr(im)
        assert processed.mode == "L"
        assert processed.width > im.width


def test_parse_ocr_lines_extracts_all_fields_and_flags_missing_ambiguous(db_or_skip, monkeypatch):
    now = datetime.now(timezone.utc)
    db_or_skip["faculty"].insert_one(
        {"name": "Prof. Ananya Rao", "email": "ananya@college.edu", "department": "CSE", "is_active": True, "created_at": now}
    )
    db_or_skip["subjects"].insert_one(
        {"code": "CS301", "name": "Computer Networks", "type": "both", "created_at": now}
    )
    monkeypatch.setattr(
        "app.services.ocr_service.list_labs",
        lambda: [{"lab_code": "LAB-1", "name": "Networking Lab"}],
    )

    lines = [
        {"text": "Department: CSE Section A", "conf": 95.0},
        {"text": "Monday 09:30 AM - 11:30 AM CS301 Practical LAB-1 Prof. Ananya Rao", "conf": 92.0},
        {"text": "Tuesday 02:00 PM - 03:00 PM UNKNOWN_SUBJ", "conf": 50.0},
    ]
    entries = parse_ocr_lines_to_entries(lines, db=db_or_skip)
    assert len(entries) == 2

    first = entries[0]
    assert first["branch"] == "CSE"
    assert first["section"] == "A"
    assert first["day_of_week"] == 0
    assert first["start_time"] == "09:30"
    assert first["end_time"] == "11:30"
    assert first["subject_code"] == "CS301"
    assert first["lab_code"] == "LAB-1"
    assert first["missing_fields"] == []

    second = entries[1]
    assert second["day_of_week"] == 1
    assert second["start_time"] == "14:00"
    assert second["end_time"] == "15:00"
    assert second["needs_review"] is True
    assert second["confidence_level"] == "Low"


def test_ocr_saved_draft_never_auto_approved_for_faculty_identification(db_or_skip):
    now = datetime.now(timezone.utc)
    fac_id = db_or_skip["faculty"].insert_one(
        {"name": "Prof. Mehta", "email": "mehta@college.edu", "department": "CSE", "is_active": True, "created_at": now}
    ).inserted_id
    db_or_skip["timetables"].insert_one(
        {
            "branch": "CSE",
            "section": "A",
            "academic_term": "2026-27",
            "effective_from": datetime(2026, 1, 1, tzinfo=timezone.utc),
            "effective_to": datetime(2026, 12, 31, tzinfo=timezone.utc),
            "status": "draft",
            "entries": [
                {
                    "day_of_week": 0,
                    "start_time": "09:00",
                    "end_time": "11:00",
                    "subject_code": "CS301",
                    "faculty_id": str(fac_id),
                    "session_type": "practical",
                    "lab_code": "LAB-1",
                }
            ],
            "created_at": now,
        }
    )
    # Monday 10:00 IST -> must return no active entry because timetable is still draft (not approved)
    mon_10_ist = datetime(2026, 12, 7, 4, 30, tzinfo=timezone.utc)
    active = get_active_entry("CSE", "A", "LAB-1", mon_10_ist, db=db_or_skip)
    assert active["status"] == "none"
    assert active["entry"] is None
