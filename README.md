# 🔐 JWT Authentication System

A full-featured authentication backend built with **Django REST Framework**, **JWT tokens**, **MySQL**, and **SMTP email integration**.

---

## 🚀 Features

| Feature | Details |
|---|---|
| **JWT Authentication** | Access (15 min) + Refresh (7 days) tokens via `djangorestframework-simplejwt` |
| **Token Blacklisting** | Logout invalidates the refresh token permanently |
| **User Registration** | Email + password with confirmation; inactive until email verified |
| **Email Verification** | UUID token with 24-hour expiry sent via SMTP |
| **Password Reset** | Secure flow: request → email → token → new password |
| **Password Change** | In-session change with current password verification |
| **Rate Limiting** | 5 req/min on login/register, 3 req/hr on password reset |
| **Account Locking** | Auto-lock for 15 min after 5 failed login attempts |
| **MySQL Database** | Optimized indexes, persistent connections, `STRICT_TRANS_TABLES` |
| **Session Management** | Track & revoke concurrent sessions |
| **User Profile** | Editable profile with avatar upload |
| **CSRF Protection** | Django built-in + disabled for stateless API routes |
| **Swagger Docs** | Auto-generated at `/api/docs/` via `drf-spectacular` |

---

## 🛠️ Tech Stack

- **Python 3.10+**
- **Django 4.2** + **Django REST Framework 3.14**
- **djangorestframework-simplejwt 5.3**
- **MySQL** via `mysqlclient`
- **SMTP** (Gmail / any provider)
- **drf-spectacular** (OpenAPI 3 docs)

---

## ⚙️ Setup

### 1. Clone & create virtual environment

```bash
git clone https://github.com/Neerajsinghkulhari/django-jwt-auth.git
cd django-jwt-auth
python -m venv venv
source venv/bin/activate   # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

### 2. Configure environment

```bash
cp .env.example .env
# Edit .env with your DB credentials and SMTP settings
```

### 3. Create MySQL database

```sql
CREATE DATABASE jwt_auth_db CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
```

### 4. Run migrations

```bash
python manage.py migrate
python manage.py createsuperuser
```

### 5. Start the server

```bash
python manage.py runserver
```

---

## 📡 API Endpoints

Base URL: `http://localhost:8000/api/v1/auth/`

| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| `POST` | `register/` | No | Register new user |
| `POST` | `verify-email/` | No | Verify email with token |
| `POST` | `resend-verification/` | No | Resend verification email |
| `POST` | `login/` | No | Get JWT access + refresh tokens |
| `POST` | `token/refresh/` | No | Refresh access token |
| `POST` | `logout/` | ✅ | Blacklist refresh token |
| `GET` | `profile/` | ✅ | Get current user profile |
| `PATCH` | `profile/` | ✅ | Update profile |
| `POST` | `password/change/` | ✅ | Change password (in-session) |
| `POST` | `password/reset/` | No | Request password reset email |
| `POST` | `password/reset/confirm/` | No | Confirm password reset |
| `GET` | `sessions/` | ✅ | List active sessions |
| `DELETE` | `sessions/` | ✅ | Revoke all other sessions |

📖 **Interactive docs:** `http://localhost:8000/api/docs/`

---

## 🔑 Authentication Flow

```
Register → Email Verification → Login → Access Token (15min) + Refresh Token (7d)
                                          ↓
                              Use Access Token in Authorization header:
                              Authorization: Bearer <access_token>
                                          ↓
                              When expired → POST /token/refresh/ with refresh token
                                          ↓
                              Logout → Refresh token blacklisted
```

---

## 📧 Email Configuration

For **development**, keep `EMAIL_BACKEND=django.core.mail.backends.console.EmailBackend` — emails print to the terminal.

For **production with Gmail**:
1. Enable 2FA on your Google account
2. Generate an [App Password](https://myaccount.google.com/apppasswords)
3. Set `EMAIL_BACKEND=django.core.mail.backends.smtp.EmailBackend` in `.env`
4. Fill in `EMAIL_HOST_USER` and `EMAIL_HOST_PASSWORD`

---

## 🛡️ Security Highlights

- **Stateless JWT** — no server-side session storage
- **Token rotation** — refresh tokens are rotated and old ones blacklisted
- **Account locking** — 5 failed logins → 15-minute lockout
- **User enumeration protection** — password reset & resend verification always return 200
- **Rate limiting** — tiered limits on sensitive endpoints
- **Input validation** — Django's built-in validators + DRF serializer validation
- **HTTPS enforcement** — auto-enabled when `DEBUG=False`
- **HSTS headers** — preloaded in production

---

## 📁 Project Structure

```
django-jwt-auth/
├── core/                   # Django project config
│   ├── settings.py
│   ├── urls.py
│   └── wsgi.py
├── authentication/         # Main auth app
│   ├── models.py           # User, tokens, profile, sessions
│   ├── serializers.py      # All DRF serializers
│   ├── views.py            # API views
│   ├── urls.py             # URL routing
│   ├── utils.py            # Email helpers, response wrappers
│   ├── throttles.py        # Custom rate limiters
│   ├── admin.py            # Django admin config
│   └── templates/          # HTML email templates
│       └── authentication/
│           ├── email_verification.html
│           ├── password_reset.html
│           └── password_changed.html
├── requirements.txt
├── manage.py
├── .env.example
└── .gitignore
```

---

## 📄 License

MIT License — feel free to use this as a foundation for your projects.
