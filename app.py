import logging
import os
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path

import jwt
from flask import Flask, g, jsonify, request
from flask_bcrypt import Bcrypt

BASE_DIR = Path(__file__).resolve().parent
DATABASE_PATH = BASE_DIR / "secure_shield.db"
LOG_PATH = BASE_DIR / "security.log"

app = Flask(__name__)
app.config["JWT_SECRET_KEY"] = os.getenv("JWT_SECRET_KEY", "change-me-in-production")
app.config["JWT_EXPIRATION_MINUTES"] = int(os.getenv("JWT_EXPIRATION_MINUTES", "60"))
app.config["ADMIN_BOOTSTRAP_USERNAME"] = os.getenv("ADMIN_BOOTSTRAP_USERNAME", "admin")
app.config["ADMIN_BOOTSTRAP_PASSWORD"] = os.getenv("ADMIN_BOOTSTRAP_PASSWORD", "Admin@123!")
app.config["ADMIN_BOOTSTRAP_ROLE"] = "Admin"

bcrypt = Bcrypt(app)

security_logger = logging.getLogger("security")
security_logger.setLevel(logging.WARNING)
if not security_logger.handlers:
    file_handler = logging.FileHandler(LOG_PATH, encoding="utf-8")
    file_handler.setFormatter(logging.Formatter("%(asctime)s | %(levelname)s | %(message)s"))
    security_logger.addHandler(file_handler)


def get_db():
    if "db" not in g:
        connection = sqlite3.connect(DATABASE_PATH)
        connection.row_factory = sqlite3.Row
        g.db = connection
    return g.db


@app.teardown_appcontext
def close_db(exception):
    connection = g.pop("db", None)
    if connection is not None:
        connection.close()


def init_db():
    connection = sqlite3.connect(DATABASE_PATH)
    try:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('User', 'Admin')),
                created_at TEXT NOT NULL
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS token_blacklist (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                jti TEXT NOT NULL UNIQUE,
                token TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                blacklisted_at TEXT NOT NULL
            )
            """
        )
        connection.commit()
    finally:
        connection.close()


def bootstrap_admin():
    db = sqlite3.connect(DATABASE_PATH)
    db.row_factory = sqlite3.Row
    try:
        row = db.execute("SELECT id FROM users WHERE username = ?", (app.config["ADMIN_BOOTSTRAP_USERNAME"],)).fetchone()
        if row is None:
            password_hash = bcrypt.generate_password_hash(app.config["ADMIN_BOOTSTRAP_PASSWORD"]).decode("utf-8")
            db.execute(
                "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
                (
                    app.config["ADMIN_BOOTSTRAP_USERNAME"],
                    password_hash,
                    app.config["ADMIN_BOOTSTRAP_ROLE"],
                    datetime.now(timezone.utc).isoformat(),
                ),
            )
            db.commit()
    finally:
        db.close()


def create_token(user_id, username, role):
    issued_at = datetime.now(timezone.utc)
    expiration = issued_at + timedelta(minutes=app.config["JWT_EXPIRATION_MINUTES"])
    payload = {
        "sub": username,
        "user_id": user_id,
        "role": role,
        "iat": int(issued_at.timestamp()),
        "exp": int(expiration.timestamp()),
        "jti": str(uuid.uuid4()),
    }
    token = jwt.encode(payload, app.config["JWT_SECRET_KEY"], algorithm="HS256")
    return token


def get_token_from_request():
    authorization_header = request.headers.get("Authorization", "")
    if not authorization_header.startswith("Bearer "):
        return None
    return authorization_header.removeprefix("Bearer ").strip() or None


def is_blacklisted(jti):
    db = get_db()
    row = db.execute("SELECT 1 FROM token_blacklist WHERE jti = ?", (jti,)).fetchone()
    return row is not None


def blacklist_token(token, jti, expires_at):
    db = get_db()
    db.execute(
        "INSERT OR IGNORE INTO token_blacklist (jti, token, expires_at, blacklisted_at) VALUES (?, ?, ?, ?)",
        (jti, token, expires_at.isoformat(), datetime.now(timezone.utc).isoformat()),
    )
    db.commit()


def cleanup_blacklist():
    db = get_db()
    current_time = datetime.now(timezone.utc).isoformat()
    db.execute("DELETE FROM token_blacklist WHERE expires_at < ?", (current_time,))
    db.commit()


def log_forbidden_attempt(action, user=None):
    username = getattr(user, "get", lambda _key, default=None: default)("username") if user else None
    role = getattr(user, "get", lambda _key, default=None: default)("role") if user else None
    security_logger.warning(
        "403 Forbidden | action=%s | user=%s | role=%s | path=%s | ip=%s",
        action,
        username or "anonymous",
        role or "unknown",
        request.path,
        request.remote_addr or "unknown",
    )


def token_required(view_function):
    @wraps(view_function)
    def wrapper(*args, **kwargs):
        token = get_token_from_request()
        if token is None:
            return jsonify({"message": "Missing or invalid Authorization header."}), 401

        try:
            payload = jwt.decode(token, app.config["JWT_SECRET_KEY"], algorithms=["HS256"])
        except jwt.ExpiredSignatureError:
            return jsonify({"message": "Token has expired."}), 401
        except jwt.InvalidTokenError:
            return jsonify({"message": "Invalid token."}), 401

        if is_blacklisted(payload["jti"]):
            return jsonify({"message": "Token has been revoked."}), 401

        db = get_db()
        user = db.execute(
            "SELECT id, username, role, created_at FROM users WHERE id = ?",
            (payload["user_id"],),
        ).fetchone()
        if user is None:
            return jsonify({"message": "User not found."}), 401

        g.current_user = {
            "id": user["id"],
            "username": user["username"],
            "role": user["role"],
            "created_at": user["created_at"],
            "token": token,
            "jti": payload["jti"],
            "exp": datetime.fromtimestamp(payload["exp"], tz=timezone.utc),
        }
        return view_function(*args, **kwargs)

    return wrapper


def role_required(*allowed_roles):
    def decorator(view_function):
        @wraps(view_function)
        def wrapper(*args, **kwargs):
            current_user = getattr(g, "current_user", None)
            if current_user is None:
                return jsonify({"message": "Authentication required."}), 401

            if current_user["role"] not in allowed_roles:
                log_forbidden_attempt(f"role_required:{','.join(allowed_roles)}", current_user)
                return jsonify({"message": "Forbidden: insufficient role."}), 403

            return view_function(*args, **kwargs)

        return wrapper

    return decorator


@app.route("/", methods=["GET"])
def index():
    return jsonify(
        {
            "service": "SecureShield",
            "status": "running",
            "endpoints": ["/register", "/login", "/logout", "/profile", "/user/<id>"],
        }
    )


@app.route("/register", methods=["POST"])
def register():
    payload = request.get_json(silent=True) or {}
    username = str(payload.get("username", "")).strip()
    password = str(payload.get("password", ""))

    if not username or not password:
        return jsonify({"message": "Username and password are required."}), 400

    db = get_db()
    existing_user = db.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
    if existing_user is not None:
        return jsonify({"message": "Username already exists."}), 409

    password_hash = bcrypt.generate_password_hash(password).decode("utf-8")
    role = "User"
    db.execute(
        "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
        (username, password_hash, role, datetime.now(timezone.utc).isoformat()),
    )
    db.commit()

    return jsonify({"message": "User registered successfully.", "username": username, "role": role}), 201


@app.route("/login", methods=["POST"])
def login():
    payload = request.get_json(silent=True) or {}
    username = str(payload.get("username", "")).strip()
    password = str(payload.get("password", ""))

    if not username or not password:
        return jsonify({"message": "Username and password are required."}), 400

    db = get_db()
    user = db.execute(
        "SELECT id, username, password_hash, role FROM users WHERE username = ?",
        (username,),
    ).fetchone()

    if user is None or not bcrypt.check_password_hash(user["password_hash"], password):
        return jsonify({"message": "Invalid username or password."}), 401

    token = create_token(user["id"], user["username"], user["role"])
    return jsonify(
        {
            "message": "Login successful.",
            "token": token,
            "token_type": "Bearer",
            "user": {
                "id": user["id"],
                "username": user["username"],
                "role": user["role"],
            },
        }
    )


@app.route("/logout", methods=["POST"])
@token_required
def logout():
    current_user = g.current_user
    payload = jwt.decode(current_user["token"], app.config["JWT_SECRET_KEY"], algorithms=["HS256"], options={"verify_exp": False})
    expires_at = datetime.fromtimestamp(payload["exp"], tz=timezone.utc)
    blacklist_token(current_user["token"], current_user["jti"], expires_at)
    return jsonify({"message": "Token revoked successfully."})


@app.route("/profile", methods=["GET"])
@token_required
def profile():
    current_user = g.current_user
    return jsonify(
        {
            "message": "Profile access granted.",
            "user": {
                "id": current_user["id"],
                "username": current_user["username"],
                "role": current_user["role"],
                "created_at": current_user["created_at"],
            },
        }
    )


@app.route("/user/<int:user_id>", methods=["DELETE"])
@token_required
@role_required("Admin")
def delete_user(user_id):
    db = get_db()
    target_user = db.execute("SELECT id, username, role FROM users WHERE id = ?", (user_id,)).fetchone()
    if target_user is None:
        return jsonify({"message": "User not found."}), 404

    db.execute("DELETE FROM users WHERE id = ?", (user_id,))
    db.commit()
    return jsonify({"message": "User deleted successfully.", "deleted_user": target_user["username"], "deleted_id": user_id})


@app.errorhandler(403)
def forbidden_error(error):
    current_user = getattr(g, "current_user", None)
    log_forbidden_attempt("errorhandler_403", current_user)
    return jsonify({"message": "Forbidden."}), 403


@app.cli.command("seed-admin")
def seed_admin_command():
    init_db()
    bootstrap_admin()
    print("Admin account ensured.")


init_db()
bootstrap_admin()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.getenv("PORT", "5000")), debug=True)
