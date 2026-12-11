"""Browser window-title normalization, keyword extraction, and ML classification."""

from __future__ import annotations

import re
from typing import Any

from app.ai.classifier import build_feature_text, predict_sample

_BROWSER_SUFFIX_RE = re.compile(
    r"\s*(?:-|\u2014|\u2013)\s*(?:Google Chrome|Microsoft\s*Edge|Brave|Mozilla Firefox|Opera)\s*$",
    re.IGNORECASE,
)
_SEARCH_SUFFIX_RE = re.compile(
    r"\s*(?:-|\u2014|\u2013)\s*(?:Google Search|Bing|DuckDuckGo)\s*$",
    re.IGNORECASE,
)
_STOPWORDS = frozenset(
    {"the", "and", "for", "with", "from", "that", "this", "http", "https", "www", "com", "org", "net"}
)
_EDUCATIONAL_HINTS = frozenset(
    {"python", "tutorial", "documentation", "docs", "programming", "course", "lecture", "github", "stackoverflow", "code"}
)
_SEARCH_ENGINE_DOMAINS = frozenset(
    {"google.com", "www.google.com", "google.co.in", "www.google.co.in", "bing.com", "www.bing.com", "duckduckgo.com", "search.yahoo.com"}
)


def normalize_window_title(title: str | None) -> str:
    """Strip browser/search suffixes and normalize whitespace."""
    text = str(title or "").strip()
    if not text:
        return ""
    prev = None
    while prev != text:
        prev = text
        text = _BROWSER_SUFFIX_RE.sub("", text).strip()
        text = _SEARCH_SUFFIX_RE.sub("", text).strip()
    return re.sub(r"\s+", " ", text).strip()


def extract_title_keywords(normalized_title: str) -> list[str]:
    """Extract lowercase alphanumeric tokens >= 3 chars excluding common stopwords."""
    tokens = re.findall(r"[a-z0-9]{3,}", normalized_title.lower())
    seen: list[str] = []
    for tok in tokens:
        if tok not in _STOPWORDS and tok not in seen:
            seen.append(tok)
    return seen[:12]


def analyze_title_and_domain(
    *,
    app_name: str | None,
    window_title: str | None,
    domain: str | None,
    confidence_threshold: float = 0.65,
) -> dict[str, Any]:
    """Classify normalized window title + domain using the trained TF-IDF + LogisticRegression model."""
    raw_title = str(window_title or "")
    is_search_query = bool(_SEARCH_SUFFIX_RE.search(_BROWSER_SUFFIX_RE.sub("", raw_title)))
    norm_title = normalize_window_title(raw_title)
    keywords = extract_title_keywords(norm_title)

    # Strong educational indicator without restricted domain stays safe/low-risk unless model overrides strongly.
    feature_text = build_feature_text(app_name, norm_title or raw_title, domain)
    pred = predict_sample(feature_text, confidence_threshold=confidence_threshold)

    if not pred.get("model_available"):
        return {
            "normalized_title": norm_title,
            "keywords": keywords,
            "is_search_query": is_search_query,
            "model_available": False,
            "model_version": str(pred.get("model_version") or "unavailable"),
            "label": "unknown",
            "confidence": 0.0,
            "needs_review": False,
            "explanation": "No trained ML model available.",
        }

    label = str(pred["label"])
    conf = float(pred["confidence"])
    needs_review = bool(pred["needs_review"])

    # A search query or search-engine page alone is never proof of visiting a restricted website;
    # keep search queries safe/review-only so Google searches like "online games" never block google.com.
    clean_dom = str(domain or "").strip().lower()
    if is_search_query or clean_dom in _SEARCH_ENGINE_DOMAINS:
        label = "safe"
        needs_review = False
    elif label != "safe" and not clean_dom and conf < confidence_threshold:
        needs_review = True

    if label != "safe" and any(k in _EDUCATIONAL_HINTS for k in keywords) and not domain and conf < 0.85:
        needs_review = True

    explanation = (
        f"Title '{norm_title or 'N/A'}' + domain '{domain or 'none'}' classified as "
        f"'{label}' (confidence={conf:.2f}, keywords={','.join(keywords[:5]) or 'none'})."
    )
    if needs_review:
        explanation += " Flagged as needs_review (ambiguous or below threshold)."

    return {
        "normalized_title": norm_title,
        "keywords": keywords,
        "is_search_query": is_search_query,
        "model_available": True,
        "model_version": str(pred.get("model_version") or "latest"),
        "label": label,
        "confidence": conf,
        "needs_review": needs_review,
        "explanation": explanation,
    }
