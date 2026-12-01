"""Role checks and per-customer data scoping."""
from __future__ import annotations

from fastapi import HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import Customer, Domain, User

# (path prefix, minimum role for GET, minimum role for POST). First match wins.
RULES: list[tuple[str, str, str]] = [
    ("/account", "viewer", "viewer"),
    ("/settings", "admin", "admin"),
    ("/users", "admin", "admin"),
    ("/mail-dns", "admin", "admin"),
    ("/integrations", "editor", "editor"),
    ("/alerts", "viewer", "editor"),
    ("/ingest", "editor", "editor"),
    ("/api/", "viewer", "editor"),
]
DEFAULT_GET, DEFAULT_POST = "viewer", "editor"
# Paths that need access to every customer (not just assigned ones)
UNSCOPED_ONLY = ("/settings", "/users", "/mail-dns", "/ingest", "/integrations/itglue", "/alerts/run")


# Need a recent sign-in (Settings, users, and changes through integrations)
REAUTH_ALWAYS = ("/settings", "/users")
REAUTH_WRITES = ("/integrations",)


def needs_reauth(path: str, method: str) -> bool:
    write = method not in ("GET", "HEAD", "OPTIONS")
    return path.startswith(REAUTH_ALWAYS) or (write and path.startswith(REAUTH_WRITES))


def required_role(path: str, method: str) -> str:
    write = method not in ("GET", "HEAD", "OPTIONS")
    for prefix, get_role, post_role in RULES:
        if path.startswith(prefix):
            return post_role if write else get_role
    return DEFAULT_POST if write else DEFAULT_GET


def allowed(user: User, path: str, method: str) -> bool:
    if not user.has_role(required_role(path, method)):
        return False
    if not user.all_customers and path.startswith(UNSCOPED_ONLY):
        return False
    return True


def current_user(request: Request) -> User | None:
    return getattr(request.state, "user_obj", None)


def domain_scope(request: Request, db: Session) -> list[int] | None:
    """Domain ids the user may see, or None for everything."""
    user = current_user(request)
    if user is None or user.all_customers:
        return None
    cids = [c.id for c in user.customers]
    if not cids:
        return []
    return list(db.scalars(select(Domain.id).where(Domain.customer_id.in_(cids))))


def customer_scope(request: Request) -> list[int] | None:
    user = current_user(request)
    if user is None or user.all_customers:
        return None
    return [c.id for c in user.customers]


def check_domain_allowed(request: Request, db: Session, domain: Domain) -> None:
    scope = domain_scope(request, db)
    if scope is not None and domain.id not in scope:
        raise HTTPException(404, "Unknown domain")


def check_customer_allowed(request: Request, customer: Customer) -> None:
    scope = customer_scope(request)
    if scope is not None and customer.id not in scope:
        raise HTTPException(404, "Unknown customer")


def intersect(a: list[int] | None, b: list[int] | None) -> list[int] | None:
    if a is None:
        return b
    if b is None:
        return a
    return [x for x in a if x in set(b)]
