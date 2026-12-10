"""Authorized Administrator AI Assistant backed by read-only MongoDB aggregations."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from pymongo.database import Database

from app.ai.orchestrator import get_ai_orchestrator
from app.models.db import get_db
from app.security.permissions import role_has_permission


def _collect_verified_security_facts(target_db: Database) -> dict[str, Any]:
    """Run fixed, read-only MongoDB aggregations (never LLM-generated queries)."""
    now = datetime.now(timezone.utc)
    week_ago = now - timedelta(days=7)
    online_cutoff = now - timedelta(seconds=60)

    total_computers = target_db["devices"].count_documents({"is_deleted": {"$ne": True}})
    online_computers = target_db["devices"].count_documents(
        {"is_deleted": {"$ne": True}, "last_seen": {"$gte": online_cutoff}}
    )
    total_incidents = target_db["incidents"].count_documents({})
    active_incidents = target_db["incidents"].count_documents(
        {"status": {"$in": ["open", "acknowledged"]}}
    )
    resolved_incidents = target_db["incidents"].count_documents(
        {"status": {"$in": ["resolved", "false_positive"]}}
    )

    top_labs_week = list(
        target_db["incidents"].aggregate(
            [
                {"$match": {"created_at": {"$gte": week_ago}}},
                {"$group": {"_id": {"$ifNull": ["$lab_code", "UNASSIGNED"]}, "count": {"$sum": 1}}},
                {"$sort": {"count": -1, "_id": 1}},
                {"$limit": 5},
            ]
        )
    )
    top_categories = list(
        target_db["incidents"].aggregate(
            [
                {"$group": {"_id": {"$ifNull": ["$category", "unknown"]}, "count": {"$sum": 1}}},
                {"$sort": {"count": -1, "_id": 1}},
                {"$limit": 5},
            ]
        )
    )
    repeated_devices = list(
        target_db["incidents"].aggregate(
            [
                {"$group": {"_id": {"$ifNull": ["$device_id", "UNKNOWN"]}, "count": {"$sum": 1}}},
                {"$match": {"count": {"$gte": 2}}},
                {"$sort": {"count": -1, "_id": 1}},
                {"$limit": 5},
            ]
        )
    )
    high_risk_docs = list(
        target_db["incidents"]
        .find(
            {"$or": [{"risk_score": {"$gte": 70}}, {"severity": {"$in": ["high", "critical"]}}]},
            {
                "_id": 1,
                "device_id": 1,
                "lab_code": 1,
                "category": 1,
                "risk_score": 1,
                "severity": 1,
                "status": 1,
                "domain": 1,
                "created_at": 1,
            },
        )
        .sort([("risk_score", -1), ("created_at", -1)])
        .limit(5)
    )

    return {
        "stats": {
            "total_computers": int(total_computers),
            "online_computers": int(online_computers),
            "active_incidents": int(active_incidents),
            "resolved_incidents": int(resolved_incidents),
            "total_incidents": int(total_incidents),
        },
        "top_labs_week": [{"lab_code": str(r["_id"]), "count": int(r["count"])} for r in top_labs_week],
        "top_categories": [{"category": str(r["_id"]), "count": int(r["count"])} for r in top_categories],
        "repeated_devices": [{"device_id": str(r["_id"]), "count": int(r["count"])} for r in repeated_devices],
        "high_risk_incidents": [
            {
                "id": str(d["_id"]),
                "device_id": str(d.get("device_id") or ""),
                "lab_code": str(d.get("lab_code") or ""),
                "category": str(d.get("category") or ""),
                "risk_score": int(d.get("risk_score") or 0),
                "severity": str(d.get("severity") or "medium"),
                "status": str(d.get("status") or "open"),
                "domain": d.get("domain"),
            }
            for d in high_risk_docs
        ],
    }


def _build_deterministic_answer(question: str, facts: dict[str, Any]) -> str:
    """Build a strictly factual answer from verified MongoDB aggregates (no invented stats)."""
    q = question.lower()
    stats = facts["stats"]
    top_labs = facts["top_labs_week"]
    top_cats = facts["top_categories"]
    rep_devs = facts["repeated_devices"]
    high_risk = facts["high_risk_incidents"]

    if "lab" in q and ("most" in q or "week" in q or "incident" in q):
        if not top_labs:
            return "Information unavailable: no incidents were recorded in any lab during the last 7 days."
        lead = top_labs[0]
        others = ", ".join(f"{x['lab_code']} ({x['count']})" for x in top_labs)
        return f"Lab {lead['lab_code']} had the most incidents this week with {lead['count']} incident(s). Top labs (7d): {others}."

    if "category" in q or "frequent" in q or "restricted" in q:
        if not top_cats:
            return "Information unavailable: no restricted activity incidents have been recorded yet."
        lead = top_cats[0]
        others = ", ".join(f"{x['category']} ({x['count']})" for x in top_cats)
        return f"The most frequent restricted activity category is '{lead['category']}' with {lead['count']} incident(s). Breakdown: {others}."

    if "repeat" in q or "device" in q:
        if not rep_devs:
            return "No devices currently have repeated incidents (2 or more recorded incidents)."
        items = ", ".join(f"{d['device_id']} ({d['count']} incidents)" for d in rep_devs)
        return f"Devices with repeated incidents: {items}."

    if "high-risk" in q or "high risk" in q or "critical" in q:
        if not high_risk:
            return "No high-risk incidents (risk score >= 70 or high/critical severity) are currently recorded."
        items = "; ".join(
            f"{h['device_id']} in {h['lab_code']} ({h['category']}, risk {h['risk_score']}/100, {h['status']})"
            for h in high_risk
        )
        return f"Top high-risk incidents ({len(high_risk)} shown): {items}."

    if "improve" in q or "recommend" in q:
        top_cat = top_cats[0]["category"] if top_cats else "general policy"
        top_lab = top_labs[0]["lab_code"] if top_labs else "all labs"
        return (
            f"Based on {stats['total_incidents']} recorded incident(s) ({stats['active_incidents']} active): "
            f"prioritize reviewing '{top_cat}' rules, audit timetable/faculty coverage in {top_lab}, "
            "and verify Chrome extension blocklist sync on devices with repeated alerts."
        )

    return (
        f"Lab Security Summary: {stats['total_computers']} registered computer(s) "
        f"({stats['online_computers']} online), {stats['total_incidents']} total incident(s) "
        f"({stats['active_incidents']} active, {stats['resolved_incidents']} resolved), "
        f"and {len(high_risk)} high-risk incident(s) in the top-5 list."
    )


def query_admin_assistant(
    question: str,
    user: dict[str, Any],
    *,
    db: Database | None = None,
    orchestrator: Any | None = None,
) -> dict[str, Any]:
    """Answer an administrator security question using authorized MongoDB aggregates."""
    if not user or not role_has_permission(user.get("role", ""), "incidents.view_all"):
        raise PermissionError("Administrator permission required to use the AI Assistant.")

    cleaned_q = str(question or "").strip()
    if not cleaned_q:
        raise ValueError("Question is required.")
    if len(cleaned_q) > 400:
        raise ValueError("Question must be 400 characters or fewer.")

    target_db = db if db is not None else get_db()
    facts = _collect_verified_security_facts(target_db)
    verified_answer = _build_deterministic_answer(cleaned_q, facts)

    orch = orchestrator if orchestrator is not None else get_ai_orchestrator()
    # Provide verified aggregates to the orchestrator; external LLMs never query MongoDB.
    llm_res = orch.dispatch(
        "admin_qa",
        {
            "question": (
                f"{cleaned_q} Use ONLY these verified facts (do not invent numbers): "
                f"{verified_answer}"
            ),
            "stats": facts["stats"],
        },
        use_cache=False,
    )
    provider = str(llm_res.get("provider") or "local_qa")
    if provider in {"gemini", "groq"} and llm_res.get("answer"):
        final_answer = str(llm_res["answer"])
    else:
        final_answer = verified_answer
        provider = "local_qa"

    return {
        "ok": True,
        "question": cleaned_q,
        "answer": final_answer,
        "verified_facts_summary": verified_answer,
        "provider": provider,
        "facts": facts,
    }
