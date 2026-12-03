import time

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.security import OAuth2PasswordRequestForm

from .auth import authenticate, get_current_user, require_role
from .ratelimit import RateLimiter
from .security import create_token

app = FastAPI(title="Secure Microservice")
limiter = RateLimiter(limit=100, window_seconds=60)
START = time.time()
REQUESTS = {"count": 0}
ITEMS: dict[int, dict] = {}


@app.middleware("http")
async def rate_limit_and_count(request: Request, call_next):
    REQUESTS["count"] += 1
    if not limiter.allow(request.client.host):
        raise HTTPException(429, "Rate limit exceeded")
    return await call_next(request)


@app.get("/health")
def health():
    return {"status": "ok", "uptime_seconds": round(time.time() - START, 1)}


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
def list_items(user: dict = Depends(get_current_user)):
    return {"items": [{"id": k, **v} for k, v in ITEMS.items()]}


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
