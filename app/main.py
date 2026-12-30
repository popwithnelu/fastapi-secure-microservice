import time

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.security import OAuth2PasswordRequestForm

from .auth import authenticate, create_token, get_current_user, require_role
from .ratelimit import REQUESTS, check_rate_limit
from .security import limiter

app = FastAPI(title="FastAPI Secure Microservice")
limiter.init_app(app)
START = time.time()
REQUESTS = REQUESTS
ITEMS = {}


@app.middleware("http")
async def count_requests(request: Request, call_next):
    REQUESTS["count"] += 1
    if not check_rate_limit(request.client.host if request.client else "unknown"):
        raise HTTPException(429, "Rate limit exceeded")
    return await call_next(request)


@app.get("/health")
def health():
    return {"status": "ok", "uptime_seconds": int(time.time() - START)}


@app.get("/metrics")
def metrics():
    return {"requests_total": REQUESTS["count"], "items": len(ITEMS)}


@app.post("/token")
def login(form: OAuth2PasswordRequestForm = Depends()):
    user = authenticate(form.username, form.password)
    if not user:
        raise HTTPException(401, "Incorrect email or password")
    return {"access_token": create_token(user["email"], user["roles"]), "token_type": "bearer"}


@app.get("/users/me")
def me(user: dict = Depends(get_current_user)):
    return user


@app.get("/admin/overview")
def admin_overview(user: dict = Depends(require_role("admin"))):
    return {"users": 2, "items": len(ITEMS), "requested_by": user["email"]}


@app.post("/items")
def create_item(item: dict, user: dict = Depends(get_current_user)):
    item_id = max(ITEMS.keys(), default=0) + 1
    ITEMS[item_id] = {**item, "owner": user["email"]}
    return {"id": item_id, **ITEMS[item_id]}


@app.get("/items")
def list_items(
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    owner: str | None = None,
    q: str | None = Query(None, min_length=1, max_length=100),
    sort: str = Query("id", pattern="^(id|name)$"),
    order: str = Query("asc", pattern="^(asc|desc)$"),
    user: dict = Depends(get_current_user),
):
    # Optional owner and case-insensitive name-search filters, then a
    # stable sorted page of the matches. Items without a string name
    # never match a search and sort last by name (first when descending
    # is avoided by keeping unnamed items at the end either way).
    matched = [
        {"id": k, **v}
        for k, v in sorted(ITEMS.items())
        if (owner is None or v["owner"] == owner)
        and (
            q is None
            or (isinstance(v.get("name"), str) and q.lower() in v["name"].lower())
        )
    ]
    reverse = order == "desc"
    if sort == "name":
        named = [i for i in matched if isinstance(i.get("name"), str)]
        unnamed = [i for i in matched if not isinstance(i.get("name"), str)]
        named.sort(key=lambda i: (i["name"].lower(), i["id"]), reverse=reverse)
        matched = named + unnamed
    elif reverse:
        matched.reverse()
    return {
        "items": matched[offset : offset + limit],
        "total": len(matched),
        "limit": limit,
        "offset": offset,
        "sort": sort,
        "order": order,
    }


@app.get("/items/{item_id}")
def get_item(item_id: int, user: dict = Depends(get_current_user)):
    item = ITEMS.get(item_id)
    if item is None:
        raise HTTPException(404, "Item not found")
    return {"id": item_id, **item}


@app.put("/items/{item_id}")
def update_item(item_id: int, item: dict, user: dict = Depends(get_current_user)):
    existing = ITEMS.get(item_id)
    if existing is None:
        raise HTTPException(404, "Item not found")
    if existing["owner"] != user["email"] and "admin" not in user["roles"]:
        raise HTTPException(403, "Only the owner or an admin can update this item")
    # Owner is immutable: an update can never transfer ownership.
    updated = {**existing, **item, "owner": existing["owner"]}
    ITEMS[item_id] = updated
    return {"id": item_id, **updated}


@app.delete("/items/{item_id}")
def delete_item(item_id: int, user: dict = Depends(get_current_user)):
    item = ITEMS.get(item_id)
    if item is None:
        raise HTTPException(404, "Item not found")
    if item["owner"] != user["email"] and "admin" not in user["roles"]:
        raise HTTPException(403, "Only the owner or an admin can delete this item")
    deleted = ITEMS.pop(item_id)
    return {"deleted": True, "id": item_id, **deleted}
