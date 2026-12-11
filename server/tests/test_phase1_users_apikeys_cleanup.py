"""Phase 1 tests: production DB cleanup, 6 initial users, SCU-XXXX IDs, RBAC, API keys, and CSV bulk upload."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import io

from app.models.api_credential import (
    API_KEY_PREFIX,
    create_api_credential,
    find_active_api_credential_by_raw_key,
    hash_api_credential,
    regenerate_api_credential,
    revoke_api_credential,
)
from app.models.indexes import ensure_indexes
from app.models.user import find_user_by_email, find_user_by_user_id, next_user_id
from app.services.demo_service import (
    DemoSafetyError,
    clean_production_database,
    preview_production_cleanup,
)
from app.services.user_service import create_user, initialize_initial_users


def _login(client, email: str, password: str):
    return client.post(
        "/login",
        json={"email": email, "password": password},
        follow_redirects=False,
    )


def test_initial_six_users_and_idempotency(db_or_skip):
    ensure_indexes(db=db_or_skip)

    # Pre-seed Koushal Fand and Palak Soni with existing credentials to verify preservation.
    existing_koushal = create_user(
        email="koushal15156@gmail.com",
        name="Koushal Fand",
        role="super_admin",
        password="KoushalStrong!2026",
    )
    existing_palak = create_user(
        email="palsoni789@gmail.com",
        name="Palak Soni",
        role="faculty",
        password="PalakStrong!2026",
    )
    # Remove user_id to simulate pre-Phase-1 accounts.
    db_or_skip["users"].update_many({}, {"$unset": {"user_id": ""}})

    res1 = initialize_initial_users(db=db_or_skip)
    assert len(res1["preserved"]) == 2
    assert len(res1["created"]) == 4
    assert res1["next_user_id"] == "SCU-0007"

    koushal = find_user_by_user_id("SCU-0001")
    assert koushal is not None
    assert koushal["email"] == "koushal15156@gmail.com"
    assert koushal["role"] == "super_admin"
    assert koushal["_id"] == existing_koushal["_id"]

    palak = find_user_by_user_id("SCU-0003")
    assert palak is not None
    assert palak["email"] == "palsoni789@gmail.com"
    assert palak["role"] == "faculty"
    assert palak["_id"] == existing_palak["_id"]

    for uid in ("SCU-0002", "SCU-0004", "SCU-0005", "SCU-0006"):
        u = find_user_by_user_id(uid)
        assert u is not None
        assert u["must_change_password"] is True

    # Repeated initialization preserves all 6 and creates 0 duplicates.
    res2 = initialize_initial_users(db=db_or_skip)
    assert len(res2["preserved"]) == 6
    assert len(res2["created"]) == 0
    assert db_or_skip["users"].count_documents({}) == 6

    # Next created user receives SCU-0007.
    seventh = create_user(
        email="seventh@campus.local",
        name="Seventh User",
        role="user",
        password="SeventhStrong!2026",
    )
    assert seventh["user_id"] == "SCU-0007"


def test_user_id_generation_concurrent_and_no_reuse_on_delete(app, client, db_or_skip):
    ensure_indexes(db=db_or_skip)
    initialize_initial_users(db=db_or_skip)

    # Concurrent next_user_id allocations produce strictly unique sequential IDs.
    def _alloc():
        with app.app_context():
            return next_user_id(db=db_or_skip)

    with ThreadPoolExecutor(max_workers=6) as pool:
        ids = list(pool.map(lambda _: _alloc(), range(6)))

    assert len(set(ids)) == 6
    assert sorted(ids) == [
        "SCU-0007",
        "SCU-0008",
        "SCU-0009",
        "SCU-0010",
        "SCU-0011",
        "SCU-0012",
    ]

    # Soft-deleting a user must never allow their ID to be reused.
    sa = create_user(
        email="sa@campus.local",
        name="Super Admin",
        role="super_admin",
        password="SuperStrong!2026",
    )
    assert sa["user_id"] == "SCU-0013"
    target = create_user(
        email="temp@campus.local",
        name="Temp User",
        role="user",
        password="TempStrong!2026",
    )
    assert target["user_id"] == "SCU-0014"

    _login(client, "sa@campus.local", "SuperStrong!2026")
    del_resp = client.post(f"/admin/users/{target['_id']}/delete", follow_redirects=False)
    assert del_resp.status_code == 302
    assert find_user_by_user_id("SCU-0014") is None

    after_del = create_user(
        email="next@campus.local",
        name="Next User",
        role="user",
        password="NextStrong!2026",
    )
    assert after_del["user_id"] == "SCU-0015"


def test_user_management_search_edit_and_rbac(client, db_or_skip):
    ensure_indexes(db=db_or_skip)
    create_user(
        email="super@campus.local",
        name="Super Admin",
        role="super_admin",
        password="SuperStrong!2026",
    )
    ca = create_user(
        email="cadmin@campus.local",
        name="College Admin",
        role="college_admin",
        password="AdminStrong!2026",
    )
    std_user = create_user(
        email="student@campus.local",
        name="Standard User",
        role="user",
        password="UserStrong!2026",
    )

    # Standard user cannot access /admin/users.
    _login(client, "student@campus.local", "UserStrong!2026")
    assert client.get("/admin/users").status_code == 403
    assert client.get("/dashboard", follow_redirects=True).status_code == 200

    # College admin can list/search/create/edit regular users, but cannot promote to super_admin.
    _login(client, "cadmin@campus.local", "AdminStrong!2026")
    page = client.get(f"/admin/users?q={std_user['user_id']}")
    assert page.status_code == 200
    assert std_user["user_id"].encode() in page.data

    forbidden_create = client.post(
        "/admin/users",
        data={
            "name": "Rogue SA",
            "email": "rogue@campus.local",
            "role": "super_admin",
            "password": "RogueStrong!2026",
        },
    )
    assert forbidden_create.status_code == 403

    # Edit user name and deactivate.
    upd = client.post(
        f"/admin/users/{std_user['_id']}/update",
        data={"name": "Updated User", "role": "faculty", "is_active": ""},
        follow_redirects=False,
    )
    assert upd.status_code == 302
    refreshed = find_user_by_email("student@campus.local")
    assert refreshed["name"] == "Updated User"
    assert refreshed["role"] == "faculty"
    assert refreshed["is_active"] is False

    # Inactive user cannot log in.
    assert _login(client, "student@campus.local", "UserStrong!2026").status_code == 401
    assert ca is not None


def test_api_key_lifecycle_and_middleware(client, db_or_skip):
    ensure_indexes(db=db_or_skip)
    sa = create_user(
        email="apiadmin@campus.local",
        name="API Admin",
        role="super_admin",
        password="ApiAdminStrong!2026",
    )
    regular = create_user(
        email="apiuser@campus.local",
        name="API Regular",
        role="user",
        password="ApiUserStrong!2026",
    )

    cred, raw_key = create_api_credential(user_id=sa["user_id"], label="CI Key")
    assert raw_key.startswith(API_KEY_PREFIX)
    assert len(raw_key) == len(API_KEY_PREFIX) + 32

    # Only hash is stored in MongoDB.
    stored = db_or_skip["api_credentials"].find_one({"credential_id": cred["credential_id"]})
    assert stored is not None
    assert "raw_key" not in stored
    assert stored["key_hash"] == hash_api_credential(raw_key)
    assert find_active_api_credential_by_raw_key(raw_key) is not None

    # Middleware validates Bearer and X-Api-Key headers.
    r1 = client.get("/api/v1/whoami", headers={"Authorization": f"Bearer {raw_key}"})
    assert r1.status_code == 200
    assert r1.get_json()["user"]["user_id"] == sa["user_id"]

    r2 = client.get("/api/v1/users", headers={"X-Api-Key": raw_key})
    assert r2.status_code == 200

    # RBAC enforced on API key: regular user cannot call /api/v1/users.
    _, user_key = create_api_credential(user_id=regular["user_id"], label="User Key")
    assert client.get("/api/v1/whoami", headers={"X-Api-Key": user_key}).status_code == 200
    assert client.get("/api/v1/users", headers={"X-Api-Key": user_key}).status_code == 403

    # Regeneration revokes old key immediately and issues a new unique key.
    new_cred, new_key = regenerate_api_credential(cred["credential_id"], actor_id=str(sa["_id"]))
    assert new_key != raw_key
    assert client.get("/api/v1/whoami", headers={"X-Api-Key": raw_key}).status_code == 401
    assert client.get("/api/v1/whoami", headers={"X-Api-Key": new_key}).status_code == 200

    # Immediate revocation records revoked_at and blocks access.
    revoked = revoke_api_credential(new_cred["credential_id"], revoked_by=str(sa["_id"]))
    assert revoked is not None
    assert revoked["is_active"] is False
    assert revoked["revoked_at"] is not None
    assert client.get("/api/v1/whoami", headers={"X-Api-Key": new_key}).status_code == 401


def test_csv_bulk_user_upload_and_reports(client, db_or_skip):
    ensure_indexes(db=db_or_skip)
    create_user(
        email="bulkadmin@campus.local",
        name="Bulk Admin",
        role="super_admin",
        password="BulkAdminStrong!2026",
    )
    create_user(
        email="existing@campus.local",
        name="Existing Person",
        role="faculty",
        password="ExistingStrong!2026",
    )

    _login(client, "bulkadmin@campus.local", "BulkAdminStrong!2026")

    # Download CSV template.
    tpl = client.get("/admin/users/bulk-template")
    assert tpl.status_code == 200
    assert b"full_name,role" in tpl.data

    # Reject non-CSV upload.
    bad_ext = client.post(
        "/admin/users/bulk-upload",
        data={"csv_file": (io.BytesIO(b"hello"), "users.txt")},
        content_type="multipart/form-data",
    )
    assert bad_ext.status_code == 400

    csv_payload = (
        "full_name,role\n"
        "Alice Student,user\n"
        "Bob Admin,admin\n"
        "Alice Student,user\n"
        "Existing Person,user\n"
        "Bad Role,unknown_role\n"
    ).encode("utf-8")

    resp = client.post(
        "/admin/users/bulk-upload",
        data={
            "csv_file": (io.BytesIO(csv_payload), "users.csv"),
            "generate_api_keys": "on",
        },
        content_type="multipart/form-data",
    )
    assert resp.status_code == 200
    assert b"2 created, 3 failed" in resp.data
    assert b"SC_API_" in resp.data

    # Existing user was NOT overwritten.
    existing = find_user_by_email("existing@campus.local")
    assert existing["role"] == "faculty"

    # Download upload report CSV.
    rep = client.get("/admin/users/bulk-report")
    assert rep.status_code == 200
    assert b"Alice Student" in rep.data
    assert b"Duplicate full_name within CSV." in rep.data


def test_empty_dashboard_and_safe_production_cleanup(client, db_or_skip):
    ensure_indexes(db=db_or_skip)
    sa = create_user(
        email="cleanadmin@campus.local",
        name="Clean Admin",
        role="super_admin",
        password="CleanAdminStrong!2026",
    )

    # Insert demo records + genuine records.
    db_or_skip["users"].insert_one(
        {"email": "demo@demo.invalid", "name": "Demo", "role": "user", "is_demo": True}
    )
    db_or_skip["devices"].insert_one(
        {"device_id": "SCS-DEMO1", "lab_code": "LAB-1", "status": "active", "is_demo": True}
    )
    db_or_skip["activity"].insert_one(
        {"device_id": "SCS-DEMO1", "app_name": "chrome.exe"}
    )

    preview = preview_production_cleanup(db=db_or_skip)
    assert preview["total_demo"] == 2
    assert preview["total_orphaned"] == 1

    # Wrong confirmation name must abort without deleting anything.
    try:
        clean_production_database(confirm_db_name="wrong_db_name", db=db_or_skip)
        assert False, "Expected DemoSafetyError"
    except DemoSafetyError:
        pass
    assert db_or_skip["devices"].count_documents({"is_demo": True}) == 1

    # Exact DB name confirmation cleans demo & orphaned records while preserving real user.
    res = clean_production_database(confirm_db_name=preview["db_name"], db=db_or_skip)
    assert res["total_deleted"] == 3
    assert db_or_skip["users"].count_documents({}) == 1
    assert find_user_by_email(sa["email"]) is not None

    # Dashboard shows empty states when no devices/incidents exist.
    _login(client, "cleanadmin@campus.local", "CleanAdminStrong!2026")
    dash = client.get("/admin/dashboard")
    assert dash.status_code == 200
    assert b"No incidents recorded yet" in dash.data
    assert b"No devices registered yet" in dash.data
