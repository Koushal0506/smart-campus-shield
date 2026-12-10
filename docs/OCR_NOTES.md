# Timetable OCR Notes & Limitations — Smart Campus Shield AI

This document describes the timetable upload security controls, OCR preprocessing pipeline, Tesseract setup on Windows, and mandatory human verification rules.

---

## 1. Upload Security Controls

- **Allowed Formats:** `.jpg`, `.jpeg`, `.png`, `.pdf` only.
- **Defense-in-Depth Validation:** Every upload checks file extension, MIME type, magic-byte signature (`\xff\xd8\xff` for JPEG, `\x89PNG` for PNG, `%PDF-` for PDF), structural integrity via Pillow/PyMuPDF, 10 MB size cap, and PDF page limit (max 5 pages).
- **Storage Isolation:** Files are saved under `server/uploads/` (outside `app/static/`) using 32-character hex randomized filenames and served only through an authenticated `@permission_required("timetable.manage")` preview route.

---

## 2. OCR Preprocessing Pipeline

1. **PDF Rendering:** `PyMuPDF` (`fitz`) renders each page at 200 DPI.
2. **Pillow Preprocessing:** Grayscale conversion → upscale to ≥1400 px width → `ImageOps.autocontrast` → binary thresholding.
3. **Word & Confidence Extraction:** `pytesseract.image_to_data` extracts words, line groupings, and per-word confidence scores (`0–100`).
4. **Fuzzy Master Matching:** `rapidfuzz` matches extracted text against active `faculty`, `subjects`, and `labs`, labeling matches **High** (`≥ 85`), **Medium** (`65–84`), or **Low** (`< 65`).

---

## 3. Windows Tesseract Installation

`pytesseract` requires the native **Tesseract OCR** binary:
1. Download the Windows installer from [UB-Mannheim Tesseract Wiki](https://github.com/UB-Mannheim/tesseract/wiki).
2. Install to `C:\Program Files\Tesseract-OCR\`.
3. Either add that folder to your Windows `PATH` or set `TESSERACT_CMD=C:\Program Files\Tesseract-OCR\tesseract.exe` in `server/.env`.

If Tesseract is missing, OCR jobs transition cleanly to `status: "failed"` with instructions—never fabricating extracted entries.

---

## 4. Honest Limitations & Mandatory Human Verification

- **Table Layout Sensitivity:** Merged cells, handwritten annotations, low-DPI scans, or multi-line timetable cells can cause misread times or swapped columns.
- **No Auto-Approval:** OCR output is **never** automatically approved. Admins must review the side-by-side preview, correct any highlighted **Low**-confidence cells, save as a **Draft** timetable (validated by Phase 9 overlap rules), and explicitly click **Approve Timetable** before faculty attribution uses it.
