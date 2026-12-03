# Day 13 Complete Guide: Zero Trust Scorecard + One ZT Control (`day13.md`)

**Project:** Narmada Polymers LeaveLine HR Leave Management System  
**Team:** Group 4 (G4) – Chaitanya Dalvi, Hanshika, Vrishank  
**Task:** Day 13 Task – Zero Trust Scorecard + One ZT Control (Due Day 14)  
**References:** NIST SP 800-207 (Zero Trust Architecture), CISA Zero Trust Maturity Model v2.0 (2023), NIST SP 800-63B §7.2  
**Deliverable Document:** `day13.md`  

---

## 1. What Was Done & Code Changes Summary

| File | Change Made | Why It Matters |
|---|---|---|
| [`app.py`](file:///Users/chaitanyadalvi/Desktop/G4_Narmada_LeaveLine/app.py#L406-L427) | Added `@fresh_login(max_age=300)` Zero Trust Step-Up Authentication decorator | Re-checks when the user last proved their identity (`auth_time`) before allowing access to sensitive HR pages |
| [`app.py`](file:///Users/chaitanyadalvi/Desktop/G4_Narmada_LeaveLine/app.py#L502-L588) | Recorded `session["auth_time"] = time.time()` in `login()`, `mfa_setup()`, `mfa_verify()`, and `api_login()` | Tracks the exact timestamp of the user's last password/MFA verification |
| [`app.py`](file:///Users/chaitanyadalvi/Desktop/G4_Narmada_LeaveLine/app.py#L600-L625) | Added `/reauth` (`GET` and `POST`) endpoint | Verifies the user's current password, refreshes `auth_time`, logs `STEP_UP_SUCCESS`/`STEP_UP_FAILED`, and safely redirects back |
| [`app.py`](file:///Users/chaitanyadalvi/Desktop/G4_Narmada_LeaveLine/app.py#L819-L835) | Applied `@fresh_login(300)` to `/hr` (`hr_home`) and `/hr/add_employee` (`add_employee`) | Protects employee salaries, PAN numbers, phone numbers, and user creation from unlocked-laptop or stale-cookie abuse |
| [`templates/reauth.html`](file:///Users/chaitanyadalvi/Desktop/G4_Narmada_LeaveLine/templates/reauth.html) | Created clean Step-Up Verification UI template | Asks the user to re-enter their password when `auth_time` is older than 5 minutes (300s) |

---

## 2. Step 1: Honest CISA ZTMM v2.0 Scorecard (5 Pillars + 3 Cross-Cutting Capabilities)

Per CISA Zero Trust Maturity Model v2.0, maturity is judged strictly on **working evidence**, not claims. Below is our honest rating of LeaveLine after adding our Day 13 Step-Up control (moving **Identity** up from *Initial* $\to$ *Advanced*).

| Pillar / Capability | Current Stage | Concrete Evidence (File, Line & Control) | Next Step to Advance |
|---|---|---|---|
| **1. Identity** | **Advanced** *(Moved up from Initial!)* | • `scrypt` password hashing + blocklist ([app.py:L146-L208](file:///Users/chaitanyadalvi/Desktop/G4_Narmada_LeaveLine/app.py#L146-L208))<br>• 5-attempt account lockout (`429`) ([app.py:L222-L265](file:///Users/chaitanyadalvi/Desktop/G4_Narmada_LeaveLine/app.py#L222-L265))<br>• TOTP MFA + replay prevention for Manager/HR ([app.py:L513-L590](file:///Users/chaitanyadalvi/Desktop/G4_Narmada_LeaveLine/app.py#L513-L590))<br>• **NEW:** `@fresh_login(300)` step-up re-auth on `/hr` ([app.py:L406-L427](file:///Users/chaitanyadalvi/Desktop/G4_Narmada_LeaveLine/app.py#L406-L427)) | Enforce phishing-resistant WebAuthn/FIDO2 passkeys and continuous risk-based session revocation |
| **2. Devices** *(Design Only)* | **Traditional** | • No device inventory, MDM posture, OS patch check, or browser fingerprint check on requests | Implement User-Agent / device hash session binding in `@app.before_request` and require corporate MDM compliance in production |
| **3. Networks** *(Design Only)* | **Traditional** | • Runs locally on `http://127.0.0.1:5050` without TLS; SQLite is a local file in the same process | Put app behind Nginx/TLS (`HTTPS` + HSTS), separate web/app/DB into micro-segmented zones, and restrict DB access to one app service account over mTLS |
| **4. Applications & Workloads** | **Advanced** | • Per-request DB role lookup (`current_user()` at [app.py:L370-L382](file:///Users/chaitanyadalvi/Desktop/G4_Narmada_LeaveLine/app.py#L370-L382))<br>• Team scope & IDOR checks (`profile`, `decide_leave`, `/api/v1/employees`)<br>• CSRF tokens, CSP/security headers, 15-min idle timeout<br>• CI/CD security gates (Bandit, Semgrep, ZAP, Leave Auditor in `.github/workflows/security.yml`)<br>• AI assistant guardrails ([addons/assistant.py](file:///Users/chaitanyadalvi/Desktop/G4_Narmada_LeaveLine/addons/assistant.py)) | Refactor route-level `if` checks into one central `can_access(user, action, obj)` policy engine |
| **5. Data** | **Initial** | • Password hashes & TOTP secrets stripped from `/api/v1/employees` ([app.py:L885-L893](file:///Users/chaitanyadalvi/Desktop/G4_Narmada_LeaveLine/app.py#L885-L893))<br>• Role-scoped AI data retrieval (`fetch_scoped_records()` in `addons/assistant.py`)<br>• Parameterized SQLite queries everywhere | Encrypt sensitive columns at rest (`pan`, `monthly_salary`, `totp_secret`) using AES-GCM and enforce a least-privilege DB user |
| **6. Visibility & Analytics** *(Cross-Cutting)* | **Initial** | • Structured security logging (`LOGIN_FAILED`, `IDOR_BLOCKED`, `STEP_UP_REQUIRED`) in `app.py`<br>• JSON request/login activity log ([logs/activity.log](file:///Users/chaitanyadalvi/Desktop/G4_Narmada_LeaveLine/logs/activity.log))<br>• Day 12 Anomaly Detector ([detect.py](file:///Users/chaitanyadalvi/Desktop/G4_Narmada_LeaveLine/detect.py)) | Automatically feed `detect.py` alerts back into `app.py` to block risky IPs/accounts in real time |
| **7. Automation & Orchestration** *(Cross-Cutting)* | **Advanced** | • Pre-commit hook (`gitleaks` + `bandit` in [pre-commit.sh](file:///Users/chaitanyadalvi/Desktop/G4_Narmada_LeaveLine/pre-commit.sh))<br>• GitHub Actions CI/CD pipeline blocking PRs on P1 findings ([.github/workflows/security.yml](file:///Users/chaitanyadalvi/Desktop/G4_Narmada_LeaveLine/.github/workflows/security.yml))<br>• Nightly log detector job (`nightly-log-detector`) | Automate dynamic incident response (auto-lockout / webhook alerts when detector fires) |
| **8. Governance** *(Cross-Cutting)* | **Initial** | • Documented RBAC (`employee`, `manager`, `hr`), password policy (`validate_password`), ASVS checklist, and written triage suppressions (`sast.md`, `report_parser.py`) | Schedule quarterly access reviews and formal key-rotation SOPs |

---

## 3. Step 2: Mapping LeaveLine to the 7 NIST SP 800-207 Tenets

| # | NIST SP 800-207 Tenet (Plain English) | Status | Honest Assessment for LeaveLine |
|---|---|---|---|
| **1** | **All data sources and services are resources** | **Meet** | Every page, API (`/api/v1/employees`), database (`leave.db`), AI bot (`/assistant`), and log file is treated as a protected resource behind `@login_required` and role/ownership checks. |
| **2** | **All communication is secured, regardless of network location** | **Miss** *(Local HTTP)* | Currently runs on `http://127.0.0.1:5050` with `SESSION_COOKIE_SECURE=False` for local class testing. In production, TLS 1.3 (HTTPS) and encrypted DB connections would be mandatory. |
| **3** | **Access is granted per session, per resource** | **Meet** | Sessions have a 15-minute idle timeout (`IDLE_TIMEOUT_SECONDS = 900`), API endpoints check per-record ownership (`/api/v1/employees/<id>`), and sensitive `/hr` routes require fresh 5-minute step-up re-authentication (`@fresh_login(300)`). |
| **4** | **Access is decided by dynamic policy** | **Partly Meet** | We check identity, DB role, team hierarchy (`manager_id`), and authentication freshness (`auth_time`). However, we do not yet check device posture or live risk scores from `detect.py` on every request. |
| **5** | **Integrity and posture of all assets is monitored** | **Partly Meet** | App code, dependencies (`pip-audit`), and `leave.db` integrity (`leave_auditor.py`) are verified in CI/CD, but client laptops/browsers are not posture-checked. |
| **6** | **Authentication & authorization are dynamic and strictly enforced before access** | **Meet** | `current_user()` re-reads the user's role from SQLite on **every single request** (never trusting cookies), TOTP MFA + replay protection is enforced for managers/HR, and `@fresh_login(300)` re-verifies passwords for `/hr`. |
| **7** | **Collect as much info as possible and use it to improve** | **Partly Meet** | `addons/activity_log.py` and `app.py` log all auth/authZ/step-up decisions and `detect.py` finds attacks, though alerts are not yet automatically fed back into live blocking decisions. |

---

## 4. Step 3: Implementing One Zero Trust Control in Code (Step-Up Re-Authentication)

### Why We Chose Step-Up Re-Authentication (`@fresh_login(300)`)
- Think of a banking app: you can view your balance all day, but before transferring money, it asks for your PIN again.
- In LeaveLine, `/hr` and `/hr/add_employee` expose **every employee's monthly salary, PAN number, phone number, and account creation**.
- **Before:** If HR (`hr.meera`) logged in once and left her laptop unlocked for 10 minutes, anyone walking up to her desk could view all salaries or create a new admin user.
- **After:** With `@fresh_login(300)`, if more than **5 minutes (300 seconds)** have passed since her last password check (`session["auth_time"]`), LeaveLine stops the request, logs `STEP_UP_REQUIRED`, and redirects to `/reauth` to verify her password again before opening `/hr`.

### Code Added in `app.py`:
```python
def fresh_login(max_age=300):
    """
    Zero Trust Step-Up Authentication Guard (NIST SP 800-63B §7.2 / SP 800-207 Tenets 3, 4, 6).
    Requires a fresh password verification within `max_age` seconds (default 5 min)
    before granting access to sensitive HR salary/PAN or admin routes.
    """
    def wrap(fn):
        def inner(*args, **kwargs):
            user = current_user()
            if not user:
                return redirect(url_for("login"))
            last_auth = session.get("auth_time", 0)
            age = time.time() - last_auth
            if age > max_age:
                logger.warning(
                    "STEP_UP_REQUIRED: user='%s' auth_age=%.0fs (>%ds) accessing '%s' from IP='%s'",
                    user["username"], age, max_age, request.path, request.remote_addr
                )
                if request.path.startswith("/api/"):
                    return jsonify({"ok": False, "error": "Step-up re-authentication required"}), 403
                session["next"] = request.path if request.method == "GET" else url_for("hr_home")
                return redirect(url_for("reauth"))
            return fn(*args, **kwargs)
        inner.__name__ = fn.__name__
        return inner
    return wrap
```

Protected routes:
```python
@app.route("/hr")
@login_required("hr")
@fresh_login(300)
def hr_home():
    ...

@app.route("/hr/add_employee", methods=["POST"])
@login_required("hr")
@fresh_login(300)
def add_employee():
    ...
```

---

## 5. Step 4: Live Proof — Before vs. After & Audit Logging

We verified the control live against the Flask app:
1. **Fresh session (`auth_time` < 5 minutes):** `GET /hr` returns **`200 OK`**.
2. **Stale session (`auth_time` = 400 seconds ago, > 300s):**
   - Previously, `GET /hr` would succeed with `200 OK` and leak all salaries and PANs.
   - **Now:** `GET /hr` returns **`302 Redirect` to `/reauth`** and logs:
     ```text
     WARNING STEP_UP_REQUIRED: user='hr.meera' auth_age=400s (>300s) accessing '/hr' from IP='127.0.0.1'
     ```
3. **Wrong password submitted on `/reauth`:**
   - Returns **`401 Unauthorized`** and logs:
     ```text
     WARNING STEP_UP_FAILED: user='hr.meera' failed step-up password verification from IP='127.0.0.1'
     ```
4. **Correct password submitted on `/reauth`:**
   - Refreshes `session["auth_time"]`, redirects **`302` back to `/hr`**, and logs:
     ```text
     INFO STEP_UP_SUCCESS: user='hr.meera' re-authenticated for '/hr' from IP='127.0.0.1'
     ```
   - Subsequent `GET /hr` returns **`200 OK`**.

---

## 6. Bring on Day 14: Presentation Guide

### Which Pillar Is Weakest and Why?
- **Weakest Pillars: `Devices` (Traditional) and `Networks` (Traditional).**
- **Why:**
  - LeaveLine is a local Flask application running over plain HTTP (`127.0.0.1:5050`) with an embedded SQLite file (`leave.db`), so there is no network micro-segmentation, no TLS encryption, and no device posture/MDM verification.
- **What We WOULD Do in Production (Design-Only Plan):**
  1. **Networks:** Deploy behind an HTTPS reverse proxy (Nginx with TLS 1.3 + HSTS), place the web tier, Flask app tier, and database in separate micro-segmented network zones (deny-by-default east-west traffic), and use mutual TLS (mTLS) between the app and a dedicated PostgreSQL server.
  2. **Devices:** Bind each session to a hashed browser/device fingerprint (`User-Agent` + device token) and require corporate MDM health checks (OS patched, disk encrypted) at the identity provider before issuing tokens.

### Team Speaking Roles (10–15 Minutes, Every Member Speaks)
1. **Chaitanya:** Presents the **CISA ZTMM v2.0 Scorecard** slide and explains why **Identity** moved to *Advanced* while **Devices** and **Networks** remain *Traditional* (and our production design for them).
2. **Hanshika:** Presents the **7 NIST SP 800-207 Tenets** mapping slide (Meet / Partly Meet / Miss) and explains the **Zero Trust Architecture** (PEP, PE, PA) inside LeaveLine.
3. **Vrishank:** Walks through the **`@fresh_login(300)` + `/reauth`** code and runs the **live demo** showing a stale HR session getting redirected to `/reauth`, failing on wrong password (`401`), succeeding on valid password (`200`), and logging every decision.
