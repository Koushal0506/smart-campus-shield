"""Secure timetable upload validation, Pillow/PyMuPDF/Tesseract OCR, and fuzzy matching."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import io
import logging
from pathlib import Path
import re
import secrets
import shutil
from typing import Any
from bson import ObjectId
import fitz  # PyMuPDF
from PIL import Image, ImageOps, UnidentifiedImageError
from pymongo import DESCENDING
from pymongo.database import Database
import pytesseract
from rapidfuzz import fuzz, process

from app.models.db import get_db
from app.models.lab import list_labs
from app.security.validators import ValidationError
from app.services.faculty_service import list_faculty, list_subjects

_LOGGER = logging.getLogger(__name__)
_OCR_EXECUTOR = ThreadPoolExecutor(max_workers=2, thread_name_prefix="scs-ocr")

ALLOWED_EXTENSIONS: frozenset[str] = frozenset({".jpg", ".jpeg", ".png", ".pdf"})
_ALLOWED_MIMES: dict[str, frozenset[str]] = {
    ".jpg": frozenset({"image/jpeg", "image/jpg"}),
    ".jpeg": frozenset({"image/jpeg", "image/jpg"}),
    ".png": frozenset({"image/png"}),
    ".pdf": frozenset({"application/pdf"}),
}
_SAFE_STORED_NAME_RE = re.compile(r"^[a-f0-9]{32}\.(jpg|jpeg|png|pdf)$")

_DAY_KEYWORDS: dict[str, int] = {
    "monday": 0, "mon": 0,
    "tuesday": 1, "tue": 1, "tues": 1,
    "wednesday": 2, "wed": 2,
    "thursday": 3, "thu": 3, "thur": 3, "thurs": 3,
    "friday": 4, "fri": 4,
    "saturday": 5, "sat": 5,
    "sunday": 6, "sun": 6,
}
_TIME_RANGE_RE = re.compile(
    r"([01]?\d|2[0-3]):([0-5]\d)\s*(AM|PM)?\s*(?:-|to|–)\s*([01]?\d|2[0-3]):([0-5]\d)\s*(AM|PM)?",
    re.IGNORECASE,
)
_BRANCH_RE = re.compile(r"\b(?:branch[:\s-]*)?(CSE|IT|ECE|EEE|ME|CE|AI|AIML|DS)\b", re.IGNORECASE)
_SECTION_RE = re.compile(r"\b(?:section|sec)[:\s-]*([A-Z])\b", re.IGNORECASE)


def _to_24h(hour_str: str, minute_str: str, ampm: str | None) -> str:
    h = int(hour_str)
    if ampm:
        ap = ampm.upper()
        if ap == "PM" and h < 12:
            h += 12
        elif ap == "AM" and h == 12:
            h = 0
    return f"{h:02d}:{minute_str}"

WINDOWS_TESSERACT_HELP = (
    "Tesseract OCR binary was not found. On Windows, install Tesseract from "
    "https://github.com/UB-Mannheim/tesseract/wiki, then add its folder to PATH "
    "or set TESSERACT_CMD=C:\\Program Files\\Tesseract-OCR\\tesseract.exe in server/.env."
)


def detect_tesseract(configured_cmd: str = "") -> dict[str, Any]:
    """Detect whether the OS-level Tesseract binary is available."""
    candidates: list[str] = []
    if configured_cmd and configured_cmd.strip():
        candidates.append(configured_cmd.strip())
    which_cmd = shutil.which("tesseract")
    if which_cmd:
        candidates.append(which_cmd)
    win_default = Path(r"C:\Program Files\Tesseract-OCR\tesseract.exe")
    if win_default.exists():
        candidates.append(str(win_default))

    for cand in candidates:
        p = Path(cand)
        if p.exists() or shutil.which(cand):
            return {"installed": True, "cmd": cand, "install_help": ""}

    return {"installed": False, "cmd": None, "install_help": WINDOWS_TESSERACT_HELP}


def validate_and_save_upload(
    *,
    filename: str,
    mime_type: str,
    raw_bytes: bytes,
    upload_dir: str | Path,
    max_bytes: int = 10 * 1024 * 1024,
    max_pdf_pages: int = 5,
) -> dict[str, Any]:
    """Validate extension, MIME, magic bytes, size, and PDF page count; save randomized file."""
    if not filename or "." not in filename:
        raise ValidationError("File must have a valid extension (.jpg, .jpeg, .png, .pdf).")
    ext = Path(filename).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise ValidationError("Unsupported file extension. Allowed: JPG, JPEG, PNG, PDF.")

    if not raw_bytes:
        raise ValidationError("Uploaded file is empty.")
    if len(raw_bytes) > max_bytes:
        raise ValidationError("Uploaded file exceeds the 10 MB size limit.")

    norm_mime = (mime_type or "").split(";")[0].strip().lower()
    if norm_mime not in _ALLOWED_MIMES[ext]:
        raise ValidationError("File MIME type does not match its extension.")

    # Verify magic-byte file signature and structural integrity.
    if ext in {".jpg", ".jpeg"}:
        if not raw_bytes.startswith(b"\xff\xd8\xff"):
            raise ValidationError("Invalid JPEG file signature.")
        try:
            with Image.open(io.BytesIO(raw_bytes)) as img:
                img.verify()
        except (UnidentifiedImageError, OSError) as exc:
            raise ValidationError("Corrupted or invalid JPEG image.") from exc
    elif ext == ".png":
        if not raw_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
            raise ValidationError("Invalid PNG file signature.")
        try:
            with Image.open(io.BytesIO(raw_bytes)) as img:
                img.verify()
        except (UnidentifiedImageError, OSError) as exc:
            raise ValidationError("Corrupted or invalid PNG image.") from exc
    elif ext == ".pdf":
        if not raw_bytes.startswith(b"%PDF-"):
            raise ValidationError("Invalid PDF file signature.")
        try:
            with fitz.open(stream=raw_bytes, filetype="pdf") as doc:
                if doc.page_count < 1 or doc.page_count > max_pdf_pages:
                    raise ValidationError(
                        f"PDF must contain between 1 and {max_pdf_pages} pages."
                    )
        except ValidationError:
            raise
        except Exception as exc:
            raise ValidationError("Corrupted or unreadable PDF file.") from exc

    target_dir = Path(upload_dir).resolve()
    target_dir.mkdir(parents=True, exist_ok=True)
    stored_filename = f"{secrets.token_hex(16)}{ext}"
    dest = (target_dir / stored_filename).resolve()
    if dest.parent != target_dir:
        raise ValidationError("Invalid upload path.")
    dest.write_bytes(raw_bytes)

    return {
        "original_filename": Path(filename).name[:150],
        "stored_filename": stored_filename,
        "mime_type": norm_mime,
        "size_bytes": len(raw_bytes),
    }


def safe_upload_path(upload_dir: str | Path, stored_filename: str) -> Path:
    """Resolve a stored filename safely within upload_dir, preventing path traversal."""
    if not _SAFE_STORED_NAME_RE.fullmatch(stored_filename or ""):
        raise ValidationError("Invalid stored upload filename.")
    base = Path(upload_dir).resolve()
    candidate = (base / stored_filename).resolve()
    if candidate.parent != base or not candidate.exists():
        raise ValidationError("Uploaded file not found.")
    return candidate


def preprocess_image_for_ocr(img: Image.Image) -> Image.Image:
    """Apply grayscale, resizing, contrast improvement, and thresholding via Pillow."""
    gray = img.convert("L")
    if gray.width < 1400:
        scale = 1400 / max(gray.width, 1)
        gray = gray.resize(
            (int(gray.width * scale), int(gray.height * scale)),
            Image.Resampling.LANCZOS,
        )
    contrasted = ImageOps.autocontrast(gray)
    # Binary thresholding improves Tesseract word segmentation on scanned grids.
    thresholded = contrasted.point(lambda p: 255 if p > 140 else 0, mode="1").convert("L")
    return thresholded


def _score_confidence_level(match_score: float, ocr_conf: float) -> str:
    """Map numeric match + OCR confidence to High / Medium / Low."""
    effective = min(match_score, ocr_conf if ocr_conf >= 0 else match_score)
    if effective >= 85:
        return "High"
    if effective >= 65:
        return "Medium"
    return "Low"


def fuzzy_match_value(
    query: str,
    choices: list[str],
    *,
    ocr_conf: float = 100.0,
) -> dict[str, Any]:
    """Match an extracted OCR string against known master records using rapidfuzz."""
    if not query.strip() or not choices:
        return {"value": "", "score": 0.0, "confidence": "Low"}
    hit = process.extractOne(query.strip(), choices, scorer=fuzz.WRatio)
    if hit is None:
        return {"value": "", "score": 0.0, "confidence": "Low"}
    matched_val, score, _ = hit
    return {
        "value": str(matched_val),
        "score": round(float(score), 1),
        "confidence": _score_confidence_level(float(score), ocr_conf),
    }


def parse_ocr_lines_to_entries(
    lines: list[dict[str, Any]],
    *,
    db: Database,
    default_branch: str = "",
    default_section: str = "",
) -> list[dict[str, Any]]:
    """Extract timetable candidate entries from OCR lines, fuzzy-match master records, and flag gaps."""
    faculty_docs = list_faculty(active_only=True, db=db)
    faculty_names = [f["name"] for f in faculty_docs]
    faculty_id_by_name = {f["name"]: str(f["_id"]) for f in faculty_docs}

    subject_docs = list_subjects(db=db)
    subject_codes = [s["code"] for s in subject_docs]

    lab_docs = list_labs()
    lab_choices: list[str] = []
    lab_code_by_choice: dict[str, str] = {}
    for l in lab_docs:
        lab_choices.append(l["name"])
        lab_code_by_choice[l["name"]] = l["lab_code"]
        if l["lab_code"] not in lab_code_by_choice:
            lab_choices.append(l["lab_code"])
            lab_code_by_choice[l["lab_code"]] = l["lab_code"]

    extracted: list[dict[str, Any]] = []
    current_day = 0
    current_branch = default_branch
    current_section = default_section

    for line in lines:
        text = str(line.get("text") or "").strip()
        if not text:
            continue
        ocr_conf = float(line.get("conf", 80.0))

        b_hit = _BRANCH_RE.search(text)
        if b_hit and not current_branch:
            current_branch = b_hit.group(1).upper()
        s_hit = _SECTION_RE.search(text)
        if s_hit and not current_section:
            current_section = s_hit.group(1).upper()

        lower_tokens = re.findall(r"[a-z]+", text.lower())
        for tok in lower_tokens:
            if tok in _DAY_KEYWORDS:
                current_day = _DAY_KEYWORDS[tok]
                break

        time_match = _TIME_RANGE_RE.search(text)
        if not time_match:
            continue

        s_h, s_m, s_ap, e_h, e_m, e_ap = time_match.groups()
        start_time = _to_24h(s_h, s_m, s_ap)
        end_time = _to_24h(e_h, e_m, e_ap)
        session_type = "practical" if ("practical" in text.lower() or "lab" in text.lower()) else "theory"

        subj_match = fuzzy_match_value(text, subject_codes, ocr_conf=ocr_conf)
        fac_match = fuzzy_match_value(text, faculty_names, ocr_conf=ocr_conf)
        lab_match = (
            fuzzy_match_value(text, lab_choices, ocr_conf=ocr_conf)
            if session_type == "practical"
            else {"value": "", "score": 100.0, "confidence": "High"}
        )

        lab_code = lab_code_by_choice.get(lab_match["value"], "")
        missing_fields: list[str] = []
        if not current_branch:
            missing_fields.append("branch")
        if not current_section:
            missing_fields.append("section")
        if not subj_match["value"]:
            missing_fields.append("subject_code")
        if not fac_match["value"]:
            missing_fields.append("faculty_name")
        if session_type == "practical" and not lab_code:
            missing_fields.append("lab_code")

        ambiguous_fields: list[str] = []
        if subj_match["confidence"] != "High":
            ambiguous_fields.append("subject_code")
        if fac_match["confidence"] != "High":
            ambiguous_fields.append("faculty_name")
        if session_type == "practical" and lab_match["confidence"] != "High":
            ambiguous_fields.append("lab_code")

        if missing_fields or "Low" in {subj_match["confidence"], fac_match["confidence"], lab_match["confidence"]}:
            overall_conf = "Low"
        elif ambiguous_fields:
            overall_conf = "Medium"
        else:
            overall_conf = "High"

        extracted.append(
            {
                "branch": current_branch,
                "section": current_section,
                "day_of_week": current_day,
                "start_time": start_time,
                "end_time": end_time,
                "subject_code": subj_match["value"],
                "subject_score": subj_match["score"],
                "subject_confidence": subj_match["confidence"],
                "faculty_id": faculty_id_by_name.get(fac_match["value"], ""),
                "faculty_name": fac_match["value"],
                "faculty_score": fac_match["score"],
                "faculty_confidence": fac_match["confidence"],
                "session_type": session_type,
                "lab_code": lab_code,
                "lab_confidence": lab_match["confidence"],
                "missing_fields": missing_fields,
                "ambiguous_fields": ambiguous_fields,
                "confidence_level": overall_conf,
                "needs_review": bool(missing_fields or ambiguous_fields),
                "raw_line": text[:200],
            }
        )

    return extracted


def _image_to_lines(
    img: Image.Image,
    *,
    timeout_seconds: int,
) -> list[dict[str, Any]]:
    """Preprocess image and group pytesseract.image_to_data words into horizontal lines."""
    processed = preprocess_image_for_ocr(img)
    data = pytesseract.image_to_data(
        processed,
        output_type=pytesseract.Output.DICT,
        timeout=timeout_seconds,
    )
    grouped: dict[tuple[int, int, int], list[tuple[str, float]]] = {}
    n = len(data.get("text", []))
    for i in range(n):
        word = str(data["text"][i]).strip()
        if not word:
            continue
        conf_raw = float(data["conf"][i]) if str(data["conf"][i]).lstrip("-").isdigit() else 0.0
        key = (int(data["block_num"][i]), int(data["par_num"][i]), int(data["line_num"][i]))
        grouped.setdefault(key, []).append((word, conf_raw))

    lines: list[dict[str, Any]] = []
    for key in sorted(grouped.keys()):
        items = grouped[key]
        text = " ".join(w for w, _ in items)
        confs = [c for _, c in items if c >= 0]
        avg_conf = sum(confs) / len(confs) if confs else 0.0
        lines.append({"text": text, "conf": round(avg_conf, 1)})
    return lines


def run_ocr_job(
    job_id: ObjectId,
    *,
    upload_dir: str | Path,
    tesseract_cmd: str = "",
    timeout_seconds: int = 60,
    max_pdf_pages: int = 5,
    db: Database | None = None,
) -> None:
    """Execute OCR pipeline for a queued job: queued -> processing -> done | failed."""
    target_db = db if db is not None else get_db()
    job = target_db["ocr_jobs"].find_one({"_id": job_id})
    if job is None:
        return

    target_db["ocr_jobs"].update_one(
        {"_id": job_id},
        {"$set": {"status": "processing", "started_at": datetime.now(timezone.utc)}},
    )

    tess = detect_tesseract(tesseract_cmd)
    if not tess["installed"]:
        target_db["ocr_jobs"].update_one(
            {"_id": job_id},
            {
                "$set": {
                    "status": "failed",
                    "error": tess["install_help"],
                    "completed_at": datetime.now(timezone.utc),
                }
            },
        )
        return

    pytesseract.pytesseract.tesseract_cmd = tess["cmd"]

    try:
        file_path = safe_upload_path(upload_dir, job["stored_filename"])
        all_lines: list[dict[str, Any]] = []

        if file_path.suffix.lower() == ".pdf":
            with fitz.open(file_path) as pdf:
                for page_idx in range(min(pdf.page_count, max_pdf_pages)):
                    pix = pdf[page_idx].get_pixmap(dpi=200)
                    img = Image.open(io.BytesIO(pix.tobytes("png")))
                    all_lines.extend(_image_to_lines(img, timeout_seconds=timeout_seconds))
        else:
            with Image.open(file_path) as img:
                all_lines.extend(_image_to_lines(img, timeout_seconds=timeout_seconds))

        entries = parse_ocr_lines_to_entries(
            all_lines,
            db=target_db,
            default_branch=job.get("branch", ""),
            default_section=job.get("section", ""),
        )
        from app.ai.orchestrator import get_ai_orchestrator

        post_summary = get_ai_orchestrator().dispatch(
            "ocr_postprocess",
            {"entries": entries},
            use_cache=False,
        )
        target_db["ocr_jobs"].update_one(
            {"_id": job_id},
            {
                "$set": {
                    "status": "done",
                    "extracted_entries": entries,
                    "ocr_review_summary": post_summary,
                    "requires_human_approval": True,
                    "raw_line_count": len(all_lines),
                    "completed_at": datetime.now(timezone.utc),
                }
            },
        )
    except Exception as exc:
        _LOGGER.exception("OCR job %s failed", job_id)
        target_db["ocr_jobs"].update_one(
            {"_id": job_id},
            {
                "$set": {
                    "status": "failed",
                    "error": f"OCR processing failed: {exc}",
                    "completed_at": datetime.now(timezone.utc),
                }
            },
        )


def enqueue_ocr_job(
    job_id: ObjectId,
    *,
    upload_dir: str | Path,
    tesseract_cmd: str = "",
    timeout_seconds: int = 60,
    max_pdf_pages: int = 5,
) -> None:
    """Submit an OCR job to the background thread pool."""
    _OCR_EXECUTOR.submit(
        run_ocr_job,
        job_id,
        upload_dir=upload_dir,
        tesseract_cmd=tesseract_cmd,
        timeout_seconds=timeout_seconds,
        max_pdf_pages=max_pdf_pages,
    )
