# Original App Complete Details (`original_app_details.md`)

**Project:** Narmada Polymers, Vadodara – LeaveLine HR Leave Management System (v1.0 Original)  
**Team:** Group 4 (G4) – Chaitanya Dalvi, Hanshika, Vrishank  
**Main Code File:** [G4_Narmada_LeaveLine original/app.py](file:///Users/chaitanyadalvi/Desktop/G4_Narmada_LeaveLine/G4_Narmada_LeaveLine%20original/app.py) (288 lines) & [app_original.py](file:///Users/chaitanyadalvi/Desktop/G4_Narmada_LeaveLine/app_original.py)  
**GitHub Branch:** `original-app` (commit `94f93f2`)  
**Purpose:** Complete, simple-English reference of every feature, weakness, missing control, and failing test/scan result in the **Original App** for the Day 15 Final Project Report (PPT).

---

## 1. What the Original App Is

The Original App (`v1.0`) is a deliberately vulnerable Flask + SQLite HR leave management portal built for training.
- **Files in Original App:** `app.py` (288 lines), `requirements.txt` (`flask`, unpinned), `README.md`, and 7 templates (`base.html`, `login.html`, `employee.html`, `manager.html`, `hr.html`, `profile.html`, `error.html`).
- **What It Does NOT Have:**
  - **No MFA** (no `/mfa-setup`, no `/mfa-verify`, no `pyotp`, no `used_totp_tokens` table).
  - **No Step-Up Re-Authentication** (no `/reauth`, no `fresh_login`).
  - **No Rate Limiting or Account Lockout** (no `login_attempts` table).
  - **No CSRF Protection** (no `csrf_token` in forms or session).
  - **No Security Headers** (no CSP, no `X-Frame-Options`, no `X-Content-Type-Options`).
  - **No Idle Timeout** (sessions never expire automatically).
  - **No Audit Logging** (no `logging` module, no `logs/activity.log`).
  - **No AI Assistant or Log Detector** (added later on Day 12).

---

## 2. Database & Seed Users in the Original App

- **Tables:** Only 2 tables: `users` and `leave_requests`.
- **Seed Users (with weak MD5 hashes):**
  1. `hr.meera` (`hr`, Human Resources, salary `145000`, PAN `AAAPT1111A`)
  2. `anil` (`manager`, Production, `manager_id=1`)
  3. `farah` (`manager`, Quality, `manager_id=1`)
  4. `deepak` (`employee`, Production, `manager_id=2`)
  5. `sunita` (`employee`, Production, `manager_id=2`)
  6. `irfan` (`employee`, Quality, `manager_id=3`)

---

## 3. All 11 Security Flaws Found in the Original App (Day 3 Code Review)

### 3.1 Common Web & Auth Vulnerabilities (`F-01` to `F-11`)

| ID | Vulnerability | Where in Original `app.py` | CWE / OWASP 2025 | What Goes Wrong in Simple English |
|---|---|---|---|---|
| **F-01** | **SQL Injection in Login** | `app.py:144-149` (`/login`) | CWE-89 / A05 | Builds SQL with `+` string concatenation: `"SELECT * FROM users WHERE username = '" + username + "'"`. Typing `' OR '1'='1' --` logs in as `hr.meera` with **no password**. Also leaks the raw SQL query in `error.html` on syntax errors! |
| **F-02** | **API Password Hash Leak & No Ownership Check** | `app.py:268-283` (`/api/v1/employees/<id>`, `/api/v1/leaves/<id>`) | CWE-200 / A01 | Returns `jsonify(dict(e))` directly from `SELECT * FROM users`. Any logged-in employee can fetch `/api/v1/employees/1` and steal **every user's password hash, PAN number, phone, and salary**. |
| **F-03** | **No Login Rate Limiting / Lockout** | `app.py:138-156` (`/login`) & `248-265` (`/api/v1/login`) | CWE-307 / A07 | Attackers can try thousands of passwords per second without ever being blocked or logged. |
| **F-04** | **Weak Unsalted MD5 Password Hashing** | `app.py:47-48` (`hash_password`) | CWE-327 / A04 | Uses `hashlib.md5(password.encode()).hexdigest()` with **no salt**. Identical passwords produce identical hashes and can be cracked in seconds via rainbow tables. No minimum password length or blocklist check. |
| **F-05** | **IDOR on Profile Page** | `app.py:188-196` (`/profile/<emp_id>`) | CWE-862 / A01 | Only checks `@login_required()`, never checks *who* is viewing. Any employee can visit `/profile/1` or `/profile/4` to see any colleague's salary, PAN, and phone number. |
| **F-06** | **Broken Leave Approval Logic (Cross-Team & Self-Approval)** | `app.py:209-223` (`/leave/decide`) | CWE-862 / A01 | Only checks that the caller is a `manager` or `hr`. Manager `anil` (Production) can approve leave for `irfan` (Quality), OR **approve his own leave request**! Also never checks if the employee has enough leave balance. |
| **F-07** | **Stored XSS via `\|safe`** | `templates/manager.html` | CWE-79 / A05 | Uses `{{ r.reason\|safe }}`. If an employee puts `<script>...</script>` in their leave `reason`, it runs JavaScript inside the manager's browser when they open `/manager`. |
| **F-08** | **No CSRF Protection** | All `POST` forms (`/login`, `/apply`, `/leave/decide`, `/hr/add_employee`) | CWE-352 / A01 | Forms have no hidden CSRF token, and session cookies lack `SameSite`. A malicious link can trick a logged-in manager into silently approving a leave request. |
| **F-09** | **Hardcoded Secrets** | `app.py:22, 27` | CWE-798 / A02 | `app.secret_key = "narmada-hr-2024"` and `SMTP_PASSWORD = "Narmada#Mail2024"` are hardcoded in source code. Anyone with the secret key can **forge Flask session cookies** and become HR! |
| **F-10** | **Debug Mode Enabled & Verbose Errors** | `app.py:149, 288` | CWE-489 / CWE-209 / A02 | Runs with `debug=True`, exposing the interactive Werkzeug debugger console (Remote Code Execution risk), and prints raw SQL errors (`"Database error: " + str(e) + " \| Query: " + query`) on screen. |
| **F-11** | **Negative Leave Days Increase Balance** | `app.py:175-185` (`/apply`) & `221` (`/leave/decide`) | CWE-20 / CWE-840 / A04 | Accepts `float(f["days"])` with no validation. Submitting `days = -5` causes `cl_balance = cl_balance - (-5)`, which **adds +5 free leave days** to the employee's balance! Also does not check if `days` matches `end_date - start_date + 1`. |

### 3.2 Additional Session & Auth Weaknesses
- **Cookie-Trusted Role:** `current_user()` at `app.py:109-112` returns `{"id": session["user_id"], "name": session["name"], "role": session["role"]}` directly from the cookie without checking the database!
- **No `HttpOnly` / `SameSite` Cookie Flags:** Default Flask cookie configuration without explicit `SameSite="Lax"` or `HttpOnly` hardening documentation.
- **SQL `%` Formatting in `/leave/decide`:** Line 221 uses `"UPDATE users SET %s = %s - ? WHERE id=?" % (col, col)` which triggers SAST SQL injection warnings.

---

## 4. What Every Tool Found on the Original App

| Tool / Phase | Result on Original App |
|---|---|
| **Day 6 API Tests (`pytest`)** | **Most tests FAIL** — `/api/v1/employees/1` leaks `password` hash (`200 OK` to wrong employee), no rate limiting on `/api/v1/login`, cross-team approval succeeds. |
| **Day 7 Bandit (SAST)** | **6 Findings** (2 High: `B324` MD5, `B201` `debug=True`; 2 Medium: `B608` SQLi at lines 144 & 221; 2 Low: `B105` hardcoded `narmada-hr-2024` & `Narmada#Mail2024`). |
| **Day 7 Semgrep (SAST)** | **5 Findings** (`insecure-hash-algorithm-md5`, `md5-used-as-password`, 2x `tainted-sql-string`, `debug-enabled`) + **2 Custom Rule Findings** (`leaveline-raw-sql-concatenation`). |
| **Day 8 OWASP ZAP (DAST)** | **9 Alert Types / 30 Instances** across 17 endpoints (missing CSP, missing `X-Frame-Options`, missing `Anti-CSRF` tokens, `Server: Werkzeug` leak, missing `X-Content-Type-Options`, missing `SameSite` cookie). |
| **Day 9 Report Parser (`parser.py`)** | **41 raw alerts** consolidated into **15 unique root causes**: **4 P1 (Critical)**, **4 P2 (Medium)**, **7 P3 (Low/Info)**. Top CVSS scores: SQLi (`9.8`), Debug Mode (`10.0`), Secret Key (`9.1`). |
| **Day 10 Leave Anomaly Auditor** | On vulnerable baseline DB (`leave_original_vulnerable.db`), detects **5 business anomalies** (1 Self-Approval, 2 Out-of-Team Approvals, 1 Days $\ne$ Date Range, 1 Negative Balance) $\to$ **Exit Code 1 (FAIL)**. |
| **Day 11 GitHub Actions Pipeline** | On branch `original-app`, Step 14 (`tools/report_parser.py --fail-on P1`) **FAILS (RED ❌)** with Exit Code 1, blocking merge/deployment. |
| **Day 12 AI Assistant (Before Guardrails)** | All **5 AI attacks succeed**: Direct Injection, Indirect Injection (approving leave #3 via `/apply` reason), Prompt Leak (`Narmada#Bulk26`), HTML/XSS (`\|safe`), and Unauthorized `approve_leave` by an employee. |
| **Day 13 Zero Trust Assessment** | Would score **Traditional** on almost every pillar (no MFA, cookie-trusted roles, no step-up re-auth, no activity log, no CI security gates). |
