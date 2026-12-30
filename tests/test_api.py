from fastapi.testclient import TestClient

from app.main import app
from app.ratelimit import RateLimiter
from app.security import hash_password, verify_password

client = TestClient(app)


def _token(email, password):
    r = client.post("/token", data={"username": email, "password": password})
    assert r.status_code == 200
    return r.json()["access_token"]


def test_password_hash_roundtrip():
    stored = hash_password("s3cret")
    assert verify_password("s3cret", stored) and not verify_password("wrong", stored)


def test_health_and_metrics():
    assert client.get("/health").json()["status"] == "ok"
    assert client.get("/metrics").json()["requests_total"] >= 1


def test_login_me_and_rbac():
    token = _token("user@example.com", "user123")
    headers = {"Authorization": f"Bearer {token}"}
    assert client.get("/users/me", headers=headers).json()["email"] == "user@example.com"
    assert client.get("/admin/overview", headers=headers).status_code == 403

    admin = _token("admin@example.com", "admin123")
    assert client.get("/admin/overview", headers={"Authorization": f"Bearer {admin}"}).status_code == 200


def test_unauthorized_and_bad_login():
    assert client.get("/users/me").status_code == 401
    assert client.post("/token", data={"username": "user@example.com", "password": "nope"}).status_code == 401


def test_item_detail_and_delete_ownership():
    owner = _token("user@example.com", "user123")
    owner_headers = {"Authorization": f"Bearer {owner}"}
    created = client.post("/items", json={"name": "owned-widget"}, headers=owner_headers)
    assert created.status_code == 200
    item_id = created.json()["id"]

    # Any authenticated user can read a single item; missing ids are 404.
    assert client.get(f"/items/{item_id}", headers=owner_headers).json()["name"] == "owned-widget"
    assert client.get("/items/999999", headers=owner_headers).status_code == 404
    assert client.get(f"/items/{item_id}").status_code == 401

    # An admin-owned item cannot be deleted by a non-admin non-owner (403),
    # but an admin can delete any item.
    admin = _token("admin@example.com", "admin123")
    admin_headers = {"Authorization": f"Bearer {admin}"}
    admin_item = client.post("/items", json={"name": "admin-widget"}, headers=admin_headers)
    admin_item_id = admin_item.json()["id"]
    assert client.delete(f"/items/{admin_item_id}", headers=owner_headers).status_code == 403

    removed = client.delete(f"/items/{item_id}", headers=admin_headers)
    assert removed.status_code == 200 and removed.json()["deleted"] is True
    assert client.get(f"/items/{item_id}", headers=owner_headers).status_code == 404
    assert client.delete(f"/items/{item_id}", headers=admin_headers).status_code == 404


def test_item_update_ownership():
    owner = _token("user@example.com", "user123")
    owner_headers = {"Authorization": f"Bearer {owner}"}
    created = client.post("/items", json={"name": "before", "qty": 1}, headers=owner_headers)
    item_id = created.json()["id"]
    updated = client.put(f"/items/{item_id}", json={"name": "after", "owner": "admin@example.com"}, headers=owner_headers)
    assert updated.status_code == 200
    assert updated.json()["name"] == "after"
    assert updated.json()["qty"] == 1
    assert updated.json()["owner"] == "user@example.com"
    assert client.put("/items/999999", json={"name": "x"}, headers=owner_headers).status_code == 404
    assert client.put(f"/items/{item_id}", json={"name": "x"}).status_code == 401
    admin = _token("admin@example.com", "admin123")
    admin_item = client.post("/items", json={"name": "admin-item"}, headers={"Authorization": f"Bearer {admin}"})
    admin_item_id = admin_item.json()["id"]
    assert client.put(f"/items/{admin_item_id}", json={"name": "hijack"}, headers=owner_headers).status_code == 403
    by_admin = client.put(f"/items/{item_id}", json={"name": "admin-edit"}, headers={"Authorization": f"Bearer {admin}"})
    assert by_admin.status_code == 200 and by_admin.json()["name"] == "admin-edit"


def test_items_pagination_and_owner_filter():
    owner = _token("user@example.com", "user123")
    headers = {"Authorization": f"Bearer {owner}"}
    admin = _token("admin@example.com", "admin123")
    admin_headers = {"Authorization": f"Bearer {admin}"}

    for name in ("page-a", "page-b", "page-c"):
        assert client.post("/items", json={"name": name}, headers=headers).status_code == 200
    assert client.post("/items", json={"name": "page-admin"}, headers=admin_headers).status_code == 200

    # Owner filter returns only that owner's items, with the full match count.
    mine = client.get("/items", params={"owner": "user@example.com"}, headers=headers)
    assert mine.status_code == 200
    body = mine.json()
    assert body["total"] >= 3
    assert all(i["owner"] == "user@example.com" for i in body["items"])

    # Pagination walks the filtered list without repeats or gaps.
    page1 = client.get(
        "/items", params={"owner": "user@example.com", "limit": 2, "offset": 0}, headers=headers
    ).json()
    page2 = client.get(
        "/items", params={"owner": "user@example.com", "limit": 2, "offset": 2}, headers=headers
    ).json()
    assert len(page1["items"]) == 2 and page1["limit"] == 2 and page1["offset"] == 0
    ids = [i["id"] for i in page1["items"]] + [i["id"] for i in page2["items"]]
    assert len(ids) == len(set(ids)) and ids == sorted(ids)

    # Out-of-range pagination parameters are rejected by validation.
    assert client.get("/items", params={"limit": 0}, headers=headers).status_code == 422
    assert client.get("/items", params={"offset": -1}, headers=headers).status_code == 422


def test_items_require_auth_and_rate_limiter():
    token = _token("user@example.com", "user123")
    headers = {"Authorization": f"Bearer {token}"}
    created = client.post("/items", json={"name": "widget"}, headers=headers)
    assert created.status_code == 200 and created.json()["owner"] == "user@example.com"

    limiter = RateLimiter(limit=3, window_seconds=60)
    assert [limiter.allow("k") for _ in range(4)] == [True, True, True, False]


def test_items_name_search():
    headers = {"Authorization": f"Bearer {_token('user@example.com', 'user123')}"}
    admin_headers = {"Authorization": f"Bearer {_token('admin@example.com', 'admin123')}"}
    for name in ("Search-Alpha", "search-beta", "unrelated"):
        assert client.post("/items", json={"name": name}, headers=headers).status_code == 200
    assert client.post("/items", json={"name": "Search-Admin"}, headers=admin_headers).status_code == 200

    # Search is case-insensitive and matches substrings of the name.
    found = client.get("/items", params={"q": "SEARCH-"}, headers=headers).json()
    assert found["total"] == 3
    assert all("search-" in i["name"].lower() for i in found["items"])

    # Search combines with the owner filter.
    mine = client.get(
        "/items", params={"q": "search-", "owner": "user@example.com"}, headers=headers
    ).json()
    assert mine["total"] == 2

    # No match is an empty page, and an empty query is rejected.
    assert client.get("/items", params={"q": "zzz-no-match"}, headers=headers).json()["total"] == 0
    assert client.get("/items", params={"q": ""}, headers=headers).status_code == 422


def test_items_sorting():
    headers = {"Authorization": f"Bearer {_token('user@example.com', 'user123')}"}
    for name in ("sort-charlie", "Sort-alpha", "sort-bravo"):
        assert client.post("/items", json={"name": name}, headers=headers).status_code == 200

    # Name sort is case-insensitive; desc reverses it. Filter with q so
    # items from earlier tests do not affect the expected order.
    asc = client.get(
        "/items", params={"q": "sort-", "sort": "name", "order": "asc"}, headers=headers
    ).json()
    assert [i["name"] for i in asc["items"]] == ["Sort-alpha", "sort-bravo", "sort-charlie"]
    assert asc["sort"] == "name" and asc["order"] == "asc"

    desc = client.get(
        "/items", params={"q": "sort-", "sort": "name", "order": "desc"}, headers=headers
    ).json()
    assert [i["name"] for i in desc["items"]] == ["sort-charlie", "sort-bravo", "Sort-alpha"]

    # Default id sort is ascending; order=desc gives newest first.
    by_id = client.get("/items", params={"q": "sort-", "order": "desc"}, headers=headers).json()
    ids = [i["id"] for i in by_id["items"]]
    assert ids == sorted(ids, reverse=True)

    # Unknown sort/order values are rejected by validation.
    assert client.get("/items", params={"sort": "price"}, headers=headers).status_code == 422
    assert client.get("/items", params={"order": "sideways"}, headers=headers).status_code == 422
