# SecureShield

SecureShield is a small Flask API that demonstrates secure authentication and role-based authorization with bcrypt password hashing, JWT access tokens, token revocation, and 403 logging.

## Features

- `POST /register` for user signup with bcrypt password hashing
- `POST /login` for JWT issuance
- `POST /logout` to revoke the current token
- `GET /profile` for any authenticated user
- `DELETE /user/<id>` for admin-only user deletion
- `security.log` for forbidden access attempts

## Run

1. Create a virtual environment.
2. Install dependencies:

```bash
pip install -r requirements.txt
```

3. Start the app:

```bash
python app.py
```

The server runs on `http://127.0.0.1:5000` by default.

## Default Admin

The app bootstraps an admin account on first run if one does not already exist:

- Username: `admin`
- Password: `Admin@123!`

You can override these with environment variables:

- `ADMIN_BOOTSTRAP_USERNAME`
- `ADMIN_BOOTSTRAP_PASSWORD`
- `JWT_SECRET_KEY`

## Example Flow

1. Register a user.
2. Log in and copy the returned JWT.
3. Call protected routes with `Authorization: Bearer <token>`.
4. Log out to revoke the token.
5. Try `DELETE /user/<id>` as a normal user to get `403 Forbidden`.
