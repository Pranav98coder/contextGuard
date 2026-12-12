import functools
import hashlib

from flask import abort, session


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()


def current_user():
    return session.get("user")


def login_required(view):
    @functools.wraps(view)
    def wrapper(*args, **kwargs):
        if current_user() is None:
            abort(401)
        return view(*args, **kwargs)

    return wrapper


def admin_required(view):
    @functools.wraps(view)
    def wrapper(*args, **kwargs):
        user = current_user()
        if user is None or user.get("role") != "admin":
            abort(403)
        return view(*args, **kwargs)

    return wrapper
