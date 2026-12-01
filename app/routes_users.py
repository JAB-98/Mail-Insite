"""User management (admins) and the signed-in user's own account page."""
from __future__ import annotations

import re

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import access, auth
from .models import ROLES, Customer, User
from .templating import get_db, render

router = APIRouter()
USERNAME = re.compile(r"^[A-Za-z0-9._@+-]{2,200}$")


def _active_admins(db: Session, exclude: int | None = None) -> int:
    q = select(func.count(User.id)).where(User.role == "admin", User.active.is_(True))
    if exclude is not None:
        q = q.where(User.id != exclude)
    return db.scalar(q) or 0


def _apply_form(db: Session, user: User, form, creating: bool) -> list[str]:
    errors = []
    before = (user.role, user.active, user.all_customers, sorted(c.id for c in user.customers or []), user.password_hash)
    if creating:
        username = (form.get("username") or "").strip()
        if not USERNAME.match(username):
            errors.append("Username: 2 or more letters, digits or . _ @ + -")
        elif db.scalar(select(User).where(func.lower(User.username) == username.lower())):
            errors.append("That username is taken.")
        user.username = username
    user.email = (form.get("email") or "").strip() or None
    user.display_name = (form.get("display_name") or "").strip() or None
    role = form.get("role", "viewer")
    user.role = role if role in ROLES else "viewer"
    user.active = form.get("active") == "on" if not creating else True
    user.all_customers = form.get("all_customers") == "on"
    ids = [int(x) for x in form.getlist("customer_ids") if str(x).isdigit()]
    user.customers = list(db.scalars(select(Customer).where(Customer.id.in_(ids or [-1]))))
    if user.source == "saml":
        user.role_from_idp = form.get("role_from_idp") == "on"
    pw = form.get("password") or ""
    if pw:
        if len(pw) < 10:
            errors.append("Passwords need at least 10 characters.")
        else:
            user.password_hash = auth.hash_password(pw)
    elif creating and user.source == "local":
        errors.append("Set a password for the new local user.")
    if not user.all_customers and user.role == "admin":
        errors.append("Admins always see every customer. Choose editor or viewer for restricted users.")
    after = (user.role, user.active, user.all_customers, sorted(c.id for c in user.customers or []), user.password_hash)
    if not creating and before != after:
        user.session_version = (user.session_version or 0) + 1  # signs the user out everywhere
    return errors


@router.get("/users", response_class=HTMLResponse)
def users_page(request: Request, db: Session = Depends(get_db)):
    users = list(db.scalars(select(User).order_by(User.username)))
    customers = list(db.scalars(select(Customer).order_by(Customer.name)))
    return render(request, "users.html", users=users, customers=customers, roles=ROLES, errors=[],
                  msg=request.query_params.get("msg"), edit=None)


@router.get("/users/{uid}", response_class=HTMLResponse)
def user_edit_page(uid: int, request: Request, db: Session = Depends(get_db)):
    user = db.get(User, uid)
    if user is None:
        raise HTTPException(404)
    customers = list(db.scalars(select(Customer).order_by(Customer.name)))
    return render(request, "user_edit.html", u=user, customers=customers, roles=ROLES, errors=[],
                  msg=request.query_params.get("msg"))


@router.post("/users")
async def create_user(request: Request, db: Session = Depends(get_db)):
    form = await request.form()
    user = User(source="local")
    errors = _apply_form(db, user, form, creating=True)
    if errors:
        customers = list(db.scalars(select(Customer).order_by(Customer.name)))
        users = list(db.scalars(select(User).order_by(User.username)))
        return render(request, "users.html", users=users, customers=customers, roles=ROLES, errors=errors,
                      msg=None, edit=None, status_code=400)
    db.add(user)
    db.commit()
    return RedirectResponse(f"/users?msg=Created {user.username}", status_code=303)


@router.post("/users/{uid}")
async def update_user(uid: int, request: Request, db: Session = Depends(get_db)):
    user = db.get(User, uid)
    if user is None:
        raise HTTPException(404)
    form = await request.form()
    me = access.current_user(request)
    version = user.session_version
    errors = _apply_form(db, user, form, creating=False)
    if (user.role != "admin" or not user.active) and _active_admins(db, exclude=user.id) == 0:
        errors.append("At least one active admin must remain.")
    if me and me.id == user.id and not user.active:
        errors.append("You can't deactivate yourself.")
    if errors:
        db.rollback()
        customers = list(db.scalars(select(Customer).order_by(Customer.name)))
        return render(request, "user_edit.html", u=db.get(User, uid), customers=customers, roles=ROLES,
                      errors=errors, status_code=400)
    if me and me.id == user.id and user.session_version != version:
        return _resign(request, db, user, f"/users?msg=Saved {user.username}. Your other sessions were signed out.")
    db.commit()
    msg = f"Saved {user.username}" + (". Their sessions were signed out." if user.session_version != version else "")
    return RedirectResponse(f"/users?msg={msg}", status_code=303)


@router.post("/users/{uid}/delete")
def delete_user(uid: int, request: Request, db: Session = Depends(get_db)):
    user = db.get(User, uid)
    me = access.current_user(request)
    if user is None:
        raise HTTPException(404)
    if me and me.id == uid:
        return RedirectResponse("/users?msg=You can't delete yourself.", status_code=303)
    if user.role == "admin" and _active_admins(db, exclude=uid) == 0:
        return RedirectResponse("/users?msg=At least one active admin must remain.", status_code=303)
    name = user.username
    db.delete(user)
    db.commit()
    return RedirectResponse(f"/users?msg=Deleted {name}", status_code=303)


# ------------------------------------------------------------------ own account

@router.get("/account", response_class=HTMLResponse)
def account_page(request: Request, db: Session = Depends(get_db)):
    me = db.get(User, access.current_user(request).id)
    return render(request, "account.html", me=me, errors=[], msg=request.query_params.get("msg"))


@router.post("/account/password")
async def change_password(request: Request, db: Session = Depends(get_db)):
    me = db.get(User, access.current_user(request).id)
    form = await request.form()
    errors = []
    if me.password_hash and not auth.verify_password(form.get("current", ""), me.password_hash):
        errors.append("Current password is wrong.")
    new = form.get("new", "")
    if len(new) < 10:
        errors.append("Use a new password of at least 10 characters.")
    if new != form.get("new2", ""):
        errors.append("The new passwords do not match.")
    if errors:
        return render(request, "account.html", me=me, errors=errors, msg=None, status_code=400)
    me.password_hash = auth.hash_password(new)
    return _resign(request, db, me, "/account?msg=Password changed. Other sessions were signed out.")


@router.post("/account/sessions")
def sign_out_other_sessions(request: Request, db: Session = Depends(get_db)):
    me = db.get(User, access.current_user(request).id)
    return _resign(request, db, me, "/account?msg=Signed out of every other session.")


def _resign(request: Request, db: Session, me: User, url: str):
    """Revoke every session of `me`, then sign this browser back in."""
    from .routes_admin import set_session_cookie

    s = request.state.settings
    sess = getattr(request.state, "session", None) or {}
    me.session_version = (me.session_version or 0) + 1
    db.commit()
    resp = RedirectResponse(url, status_code=303)
    set_session_cookie(resp, request, auth.make_session(s.session_secret, me, sess.get("via", "local"), s.session_hours,
                                                        expires=sess.get("exp"), auth_at=sess.get("auth")))
    return resp


@router.post("/users/{uid}/sign-out")
def sign_out_user(uid: int, request: Request, db: Session = Depends(get_db)):
    user = db.get(User, uid)
    if user is None:
        raise HTTPException(404)
    me = access.current_user(request)
    if me and me.id == user.id:
        return _resign(request, db, user, f"/users/{uid}?msg=Signed out of every other session.")
    user.session_version = (user.session_version or 0) + 1
    db.commit()
    return RedirectResponse(f"/users/{uid}?msg=Signed {user.username} out of every session.", status_code=303)
