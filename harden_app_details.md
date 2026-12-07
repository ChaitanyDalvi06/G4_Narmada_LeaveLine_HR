# Hardened App Complete Details (`harden_app_details.md`)

**Project:** Narmada Polymers, Vadodara – LeaveLine HR Leave Management System (v3.0 Hardened)  
**Team:** Group 4 (G4) – Chaitanya Dalvi, Hanshika, Vrishank  
**Main Code File:** [app.py](file:///Users/chaitanyadalvi/Desktop/G4_Narmada_LeaveLine/app.py) (965+ lines)  
**Purpose:** Complete, simple-English reference of every feature, security control, tool, test, and compliance standard implemented in the **Hardened App** for the Day 15 Final Project Report (PPT).

---

## 1. Business Overview & DPDP Act Relevance

- **Company:** Narmada Polymers (Vadodara manufacturing & operations).
- **What LeaveLine Does:** Employees apply for Casual Leave (`CL`), Sick Leave (`SL`), or Earned Leave (`EL`); managers approve or reject leave for their direct team; HR oversees all employees, salaries, and leave balances; an AI assistant (`LeaveSathi`) summarizes authorized leave records.
- **User Roles:**
  1. `employee` (e.g., `deepak`, `sunita`, `irfan`) – Apply for leave, view own leave history & own profile.
  2. `manager` (e.g., `anil` for Production, `farah` for Quality) – Approve/reject leave **only for their own direct team**, plus view subordinates' profiles.
  3. `hr` (e.g., `hr.meera`) – Full HR oversight, create new employees, view all employee salaries/PANs (protected by Step-Up Re-Authentication).
- **Sensitive Personal Data Held (Why DPDP Act Matters):**
  - The database (`leave.db`) stores **PAN numbers**, **monthly salaries**, **phone numbers**, **scrypt password hashes**, **TOTP MFA secrets**, and **leave reasons** (including medical details for Sick Leave).
  - Under India's **Digital Personal Data Protection (DPDP) Act**, Narmada Polymers is a Data Fiduciary and must enforce **purpose limitation**, **data minimization** (e.g., stripping `password`, `totp_secret`, `pan`, and `monthly_salary` from unauthorized API responses), and **reasonable security safeguards** against unauthorized access or leaks.

---

## 2. Technical Architecture

- **Backend:** Python 3.13 + Flask (`debug=False` in production).
- **Database:** SQLite (`leave.db`) with parameterized `?` queries across 100% of endpoints.
- **Templates:** Jinja2 HTML templates (`templates/*.html`) with auto-escaping enabled (`|safe` completely removed).
- **Add-ons (Day 12):** `addons/activity_log.py` (logs every request/login to `logs/activity.log`) and `addons/assistant.py` (`LeaveSathi` mock AI at `/assistant` with 5 guardrails).
- **All Routes & Endpoints:**
  - **Web Pages:** `/`, `/login`, `/mfa-setup`, `/mfa-verify`, `/reauth`, `/logout`, `/employee`, `/apply`, `/profile/<emp_id>`, `/manager`, `/leave/decide`, `/hr`, `/hr/add_employee`, `/assistant`.
  - **JSON API:** `/api/v1/login`, `/api/v1/leaves/<request_id>`, `/api/v1/employees/<emp_id>`.

---

## 3. Authentication, Password Security & MFA (Days 4 & 13)

### 3.1 Password Hashing (`scrypt`) & Password Policy (F-04)
- **Algorithm:** Uses salted `hashlib.scrypt` (`n=16384, r=8, p=1`, random 16-byte salt) with constant-time `hmac.compare_digest()`.
- **Safe On-Login Migration:** Existing Day 3 users who still had legacy MD5 hashes are verified once against MD5 (`usedforsecurity=False`), then **automatically re-hashed to `scrypt`** in SQLite on login (`PASSWORD_MIGRATED` logged).
- **Password Policy (`validate_password`):** Minimum **8 characters** (max 128) and checked against a common weak-password blocklist (`password`, `12345678`, `admin123`, `qwerty123`, etc.).

### 3.2 Login Throttling & Account Lockout (F-03)
- Tracked in the `login_attempts` table in `leave.db`.
- After **5 failed login attempts**, the account is **locked for 300 seconds (5 minutes)** and returns **HTTP `429 Too Many Requests`**.
- **Generic Error Messages:** Failed logins always return `"Invalid username or password"` (HTTP `401`) so attackers cannot enumerate valid usernames.
- Every failure and lockout is logged with username, timestamp, and IP address (`LOGIN_FAILED`, `ACCOUNT_LOCKED`, `LOGIN_REJECTED`).

### 3.3 TOTP Multi-Factor Authentication (MFA) + Replay Protection
- **Who Requires MFA:** Mandatory for privileged roles (`manager` and `hr`).
- **First-Time Enrollment (`/mfa-setup`):** Generates a random Base32 TOTP secret (`pyotp.random_base32()`), displays a QR code (`otpauth://totp/LeaveLine%20NP:...`), and requires verifying a live 6-digit authenticator code before enabling `mfa_enabled = 1`.
- **Subsequent Logins (`/mfa-verify`):** After password verification, managers and HR must enter a valid 6-digit TOTP code before receiving a full session.
- **OTP Anti-Replay Protection (`used_totp_tokens` table):** Every verified 6-digit code is recorded in `used_totp_tokens`. If an attacker or user tries to reuse the same 6-digit code within its time window, it is blocked (`MFA_REPLAY_ATTEMPT` / `MFA_ENROLL_REPLAY`).

### 3.4 Zero Trust Step-Up Re-Authentication (`@fresh_login(300)`) (Day 13)
- **Where Applied:** `/hr` (views all employee salaries & PAN numbers) and `/hr/add_employee` (creates new user accounts).
- **How It Works:**
  1. When a user logs in (or finishes MFA), `session["auth_time"] = time.time()` is saved.
  2. Whenever HR opens `/hr` or `/hr/add_employee`, `@fresh_login(300)` checks if `time.time() - session["auth_time"] > 300` (5 minutes).
  3. If stale (> 5 min), it logs `STEP_UP_REQUIRED` and redirects to `/reauth` (`templates/reauth.html`) asking for their current password again.
  4. Wrong password returns `401` (`STEP_UP_FAILED`); valid password refreshes `auth_time`, logs `STEP_UP_SUCCESS`, and redirects safely back to `/hr`.

---

## 4. Session & Cookie Security (Day 4 & 5)

- **Secret Key (F-09):** Loaded from `FLASK_SECRET_KEY` / `SECRET_KEY` environment variable (with a secure random `secrets.token_hex(24)` fallback — zero hardcoded keys).
- **Session Fixation Protection:** `session.clear()` is called before setting `session["user_id"]` on login, MFA setup, MFA verify, and API login.
- **Server-Side Role Loading (`current_user()`):** `session` only stores `user_id` — the user's `role`, `username`, and `dept` are **re-read from SQLite on every request**, never trusted from client cookies.
- **Idle Timeout:** `@app.before_request` (`enforce_idle_session_timeout`) expires sessions after **15 minutes (900 seconds)** of inactivity (`SESSION_EXPIRED` logged).
- **Secure Cookie Flags:**
  - `SESSION_COOKIE_HTTPONLY = True` (blocks JavaScript from reading cookies)
  - `SESSION_COOKIE_SAMESITE = "Lax"` (protects against cross-site request forgery)
  - `SESSION_COOKIE_SECURE = False` (documented for local HTTP `127.0.0.1`; set `True` in HTTPS production).
- **Proper Logout (`/logout`):** Clears server session and explicitly deletes the session cookie.

---

## 5. Access Control, Input Validation & Hardening (Days 3–5 & 10)

- **SQL Injection Fixed (F-01):** `/login` and `/leave/decide` use strictly parameterized `?` SQLite queries with an explicit column map (`cl_balance`, `sl_balance`, `el_balance`).
- **API Data Leak & IDOR Fixed (F-02):**
  - `/api/v1/employees/<emp_id>` checks caller identity (only self, direct manager, or HR). Strips `password` and `totp_secret` for everyone; strips `monthly_salary` and `pan` unless caller is self or HR.
  - `/api/v1/leaves/<request_id>` restricts access to the request owner, their direct manager, or HR.
- **Profile IDOR Fixed (F-05):** `/profile/<emp_id>` allows only self, direct manager, or HR (`403 Forbidden` + `IDOR_BLOCKED` logged otherwise).
- **Manager Scope & Self-Approval Blocked (F-06):**
  - Managers can only approve/reject leave for employees where `u.manager_id == caller["id"]` (`OUT_OF_TEAM_APPROVAL_BLOCKED`).
  - Managers **cannot** approve their own leave (`SELF_APPROVAL_BLOCKED`).
  - Checks sufficient leave balance before deducting days (`cl_balance >= req["days"]`, etc.) so balances never go negative.
- **Stored XSS Fixed (F-07):** Removed `|safe` from `templates/manager.html` and `addons/templates/assistant.html` so Jinja2 auto-escapes all user input.
- **CSRF Protection (F-08):** Per-session 256-bit `csrf_token` validated in `@app.before_request` using constant-time `hmac.compare_digest()` on all state-changing web POST routes (including `/assistant`).
- **Leave Input Validation (F-11 + Day 10):** `/apply` validates `leave_type`, `days > 0` and `<= 90`, `end_date >= start_date`, **calendar match `days == (end_date - start_date) + 1`**, and `days <= current_balance`.
- **Server Hardening (F-10):**
  - `FLASK_DEBUG` defaults to `0` (`debug=False`).
  - `MAX_CONTENT_LENGTH = 1MB` (413 error handler).
  - Generic error pages for `400`, `403`, `404`, `413`, `429`, `500` (no stack traces or SQL queries leaked).
  - HTTP Security Headers added in `@app.after_request`: `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, and `Content-Security-Policy`.

---

## 6. Automated Security Testing, AI Defenses & DevSecOps (Days 6–13)

- **Day 6 API Tests (`tests/test_api.py`):** 10 `pytest` security tests covering BOLA, property-level data exposure, function-level auth, no-token/bad-token auth, and login rate limiting — **10/10 PASS**.
- **Day 7 SAST:**
  - **Bandit:** **0 issues** (`bandit_hardened.json`).
  - **Semgrep:** Custom rules in `rules/leaveline-custom-rule.yaml` & `.semgrep/leaveline.yml` (raw SQLi + Jinja2 `|safe`) — **0 findings** on `app.py`. The 5 generic Semgrep hits (`4` logger word matches + `1` legacy MD5 migration) are triaged & documented in [sast.md](file:///Users/chaitanyadalvi/Desktop/G4_Narmada_LeaveLine/sast.md).
- **Day 8 DAST (OWASP ZAP):** Logged-in crawl reached 23 endpoints (including MFA & manager pages); identified remaining header/form hardening gaps (CSP `unsafe-inline` / missing on some routes, anti-CSRF form token visibility, `Server: Werkzeug` banner) for next sprint.
- **Day 9 Report Parser (`parser.py` & `tools/report_parser.py`):** Merges Bandit, Semgrep, ZAP, Leave Auditor, Gitleaks, and `pip-audit`; applies business-context scoring & CVSS v3.1 validation; outputs `plan.csv` and `trend.csv`.
- **Day 10 Leave Anomaly Auditor (`tools/leave_auditor.py`):** Read-only SQLite auditor (`PRAGMA query_only=ON`, scope guard, timeout, exit `0` when clean) checking self-approvals, out-of-team approvals, days vs date range, and negative balances — **0 anomalies (Exit 0)**.
- **Day 11 CI/CD Pipeline (`.github/workflows/security.yml`):** 16-step GitHub Actions workflow running Bandit, Semgrep, `pip-audit`, Gitleaks, `pytest`, live ZAP baseline, Leave Auditor, `--fail-on P1` Quality Gate (**PASSES GREEN ✅** on `main`), `trend.csv`, and 90-day artifacts.
- **Day 12 AI & Log Security:**
  - `detect.py`: 5 anomaly rules (4 sample log attacks + custom `RULE-5: Access-Denied / Lockout Probing`), **0 false alarms** on `sample_activity.log`.
  - `addons/assistant.py` + `assistant.html`: **5 AI Guardrails** blocking Direct Injection, Indirect Injection (role-scoped `fetch_scoped_records()` + `sanitize_record_text()`), System Prompt/Secret Leaks, HTML/XSS (`|safe` removed), and Tool Abuse (`execute_tool_with_auth()`).
- **Day 13 Zero Trust Posture:**
  - **CISA ZTMM v2.0 Scorecard:** Identity (**Advanced**), Applications & Workloads (**Advanced**), Automation & Orchestration (**Advanced**), Data (**Initial**), Visibility & Analytics (**Initial**), Governance (**Initial**), Devices (**Traditional** – design only), Networks (**Traditional** – design only).
  - **OWASP ASVS 5.0:** Compliant across V6, V7, V8, V13, V14, and V16.
