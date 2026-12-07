# Original vs. Hardened App Comparison (`compare_app_details.md`)

**Project:** Narmada Polymers, Vadodara – LeaveLine HR Leave Management System  
**Team:** Group 4 (G4) – Chaitanya Dalvi, Hanshika, Vrishank  
**Purpose:** Complete side-by-side comparison of the **Original App (`v1.0`)** vs. **Hardened App (`v3.0`)** across Days 1–15 in simple English, ready to build the **15–20 slide Final Project PPT** and **4-minute Day 15 Live Demo**.

---

## 1. High-Level Summary: Before vs. After

| Aspect | Original App (`original-app` / `v1.0`) | Hardened App (`main` / `v3.0`) |
|---|---|---|
| **Code Size & Structure** | 288 lines in `app.py`, 2 DB tables | 965+ lines in `app.py`, 5 DB tables, `addons/`, `tools/`, `tests/`, `detect.py` |
| **Passwords** | Unsalted `MD5`, no length/blocklist check | Salted `scrypt` (`n=16384`), transparent MD5 $\to$ `scrypt` migration, $\ge 8$ chars + blocklist |
| **Multi-Factor Auth (MFA)** | None | Mandatory **TOTP MFA** (QR enrollment + replay protection) for `manager` and `hr` |
| **Brute-Force Protection** | Unlimited login attempts | **5-attempt lockout** for 300s (`429`), generic `401` errors, full logging |
| **Session & Role Trust** | Hardcoded key (`narmada-hr-2024`), role read from cookie, no timeout | Env-var key, **role re-read from SQLite on every request**, `HttpOnly` + `SameSite=Lax`, **15-min idle timeout** |
| **Zero Trust Step-Up** | None (log in once, access `/hr` forever) | **`@fresh_login(300)`** forces password re-verification at `/reauth` after 5 min for `/hr` |
| **Database Queries** | String concatenation (`+`) and `%` formatting (SQLi) | **100% parameterized `?` queries** |
| **Authorization (IDOR/BOLA)** | Any user can view any profile or API employee record; managers can self-approve or cross-team approve | Strict owner / direct-manager / HR checks on `/profile`, `/api/v1/employees`, `/api/v1/leaves`, and `/leave/decide` |
| **XSS & CSRF** | `\|safe` in templates; no CSRF tokens | Auto-escaping enabled (`\|safe` removed); **256-bit CSRF tokens** on all POST forms |
| **Input Validation** | Negative leave days (`-5`) increase balance | `days > 0`, `days <= 90`, `end_date >= start_date`, `days == (end-start)+1`, `days <= balance` |
| **AI Assistant (`LeaveSathi`)** | Vulnerable to all 5 LLM attacks (injection, leak, XSS, tool abuse) | **5 Guardrails** (input block, role-scoped SQL + sanitization, secret removal + output filter, no `\|safe`, RBAC tool gate) |
| **CI/CD & Monitoring** | None | Pre-commit hook + **16-step GitHub Actions pipeline** (`--fail-on P1`) + `detect.py` + `leave_auditor.py` |

---

## 2. Day 3 Findings (`F-01` to `F-11`): Before vs. After Proof

| ID | Flaw | Original App (Attack Works ❌) | Hardened App (Attack Fails ✅) |
|---|---|---|---|
| **F-01** | SQLi in `/login` | `' OR '1'='1' --` logs in as `hr.meera` without password | Parameterized `?` query treats payload as literal text $\to$ `401 Invalid username or password` |
| **F-02** | API Data Leak | `GET /api/v1/employees/1` returns `hr.meera`'s MD5 hash & PAN to any employee | Returns `403 Forbidden` to other employees; `password` & `totp_secret` stripped for everyone |
| **F-03** | No Login Rate Limit | 100 wrong passwords in a row still return `200`/`401` | 6th wrong attempt returns **`429 Too Many Requests`** (locked 300s) |
| **F-04** | Weak MD5 Hashing | DB stores plain unsalted MD5 (`e80b5017...`) | DB stores salted `scrypt:...`; legacy users auto-upgraded on login |
| **F-05** | Profile IDOR | Employee `irfan` opens `/profile/1` and sees `hr.meera`'s salary & PAN | Returns **`403 Forbidden`** and logs `IDOR_BLOCKED` |
| **F-06** | Cross-Team & Self-Approval | Manager `anil` (Production) approves `irfan` (Quality) or his own leave | Returns **`403 Forbidden`** and logs `OUT_OF_TEAM_APPROVAL_BLOCKED` / `SELF_APPROVAL_BLOCKED` |
| **F-07** | Stored XSS | `<script>alert(1)</script>` in `reason` runs in `/manager` | Jinja2 auto-escapes `&lt;script&gt;` as harmless plain text |
| **F-08** | Missing CSRF | Forged cross-site POST form approves leave without consent | Missing/invalid `csrf_token` returns **`403 Forbidden`** (`CSRF_REJECTED`) |
| **F-09** | Hardcoded Secrets | `"narmada-hr-2024"` & `"Narmada#Mail2024"` in `app.py` | Loaded from environment variables (`FLASK_SECRET_KEY`, `SMTP_PASSWORD`) |
| **F-10** | Debug Mode & Error Leak | `debug=True` + raw SQL query printed on error page | `debug=False` + generic `error.html` (`400`/`403`/`404`/`500`) |
| **F-11** | Negative Leave Days | Applying `-5` days adds `+5` to leave balance | Rejected with **`400 Bad Request`** (`days` must be `> 0` and match calendar span) |

---

## 3. Tool-by-Tool Scan & Test Comparison (Days 6–13)

| Tool / Stage | Original App Result | Hardened App Result | Key Takeaway |
|---|---|---|---|
| **Day 6: `pytest` API Tests** | **Most fail** (BOLA, data leak, rate limit fail) | **15/15 PASS** (10 API tests + 5 parser unit tests) | Automated regression suite proves API security |
| **Day 7: Bandit (SAST)** | **6 findings** (2 High, 2 Medium, 2 Low) | **0 findings** (`100% clean`) | All static Python flaws eliminated |
| **Day 7: Semgrep (SAST)** | **5 standard + 2 custom rule findings** | **0 custom findings**; 5 standard hits triaged (4 logger FPs + 1 legacy MD5 migration) | Custom rule proves SQLi & `\|safe` cannot return |
| **Day 8: OWASP ZAP (DAST)** | **9 alert types / 30 instances** (17 endpoints) | **12 alert types / 59 instances** (23 endpoints) | Authenticated crawl reached MFA/manager pages; exposed remaining CSP `unsafe-inline` & CSRF form gaps |
| **Day 9: Report Parser (`plan.csv`)** | **15 unique root causes** (**4 P1**, 4 P2, 7 P3) | **17 unique root causes** (**1 P1** before triage; **0 P1** after Day 7 triage suppressions) | P1 critical code flaws dropped to **0** |
| **Day 10: Leave Anomaly Auditor** | **5 anomalies** (Self-approval, Out-of-team, Date mismatch, Negative balance) $\to$ **Exit 1** | **0 anomalies** $\to$ **Exit 0** | Business logic in `leave.db` verified clean |
| **Day 11: GitHub Actions (`security.yml`)** | `original-app` branch **FAILS (RED ❌)** at `--fail-on P1` | `main` branch **PASSES (GREEN ✅)** (and reverted PR turns **GREEN ✅**) | Real CI/CD security gate proven live |
| **Day 12: AI Assistant (`LeaveSathi`)** | **5/5 attacks succeed** (Injection, Indirect Injection, Prompt Leak, XSS, Tool Abuse) | **5/5 attacks blocked/escaped** | Defense-in-depth across prompt, data, template & RBAC |
| **Day 12: Activity Log Detector (`detect.py`)** | No activity logging at all | Logs every request/login; catches all **4 sample attacks (0 FPs)** + live brute-force/IDOR probing (**Rule 5**) | Visibility & anomaly detection active |
| **Day 13: Zero Trust Maturity (CISA ZTMM)** | **Traditional** across all pillars | **Advanced** in Identity, Applications, Automation; **Initial** in Data, Visibility, Governance | `@fresh_login(300)` moved Identity up to **Advanced** |

---

## 4. Recommended 18-Slide Final PPT Structure (Matches `final ppt.docx`)

Use this exact slide map to assemble your Day 15 presentation:

1. **Slide 1 – Title:** Narmada Polymers LeaveLine HR Security Story (Group 4: Chaitanya, Hanshika, Vrishank).
2. **Slide 2 – Section 1: About LeaveLine (Business & DPDP Act):** Roles (`employee`, `manager`, `hr`), sensitive PII (`PAN`, `monthly_salary`, `phone`), and DPDP Act obligations.
3. **Slide 3 – Section 1: Technical Architecture (Before vs. After):** Flask + SQLite + JSON API + `addons/`, showing where each security layer now sits.
4. **Slide 4 – Section 2: Methodology & Concepts:** Secure SDLC, STRIDE, OWASP Top 10:2025, API Top 10, ASVS 5.0, CI/CD Security, Zero Trust.
5. **Slide 5 – Section 2: Security Tools & Prioritisation:** Burp, `pytest`, Bandit, Semgrep, ZAP, Leave Auditor, Report Parser (`P1/P2/P3` + CVSS v3.1).
6. **Slide 6 – Section 3a: Threat Model & Day 3 Findings (`F-01`–`F-11`):** Summary by severity & OWASP category.
7. **Slide 7 – Section 3a: Key Attacks on Original App:** SQLi bypass (`/login`), API hash leak (`/api/v1/employees/1`), negative days (`-5`) & self-approval.
8. **Slide 8 – Section 3b: Authentication, MFA & Session Fixes:** `scrypt`, 5-attempt lockout (`429`), TOTP MFA + replay prevention, server-side role loading.
9. **Slide 9 – Section 3b: Access Control, XSS & Input Validation:** Profile IDOR, team-scoped approvals, `\|safe` removed, CSRF tokens, calendar date validation.
10. **Slide 10 – Section 3b: Day 6 API Tests & Day 7 SAST Results:** `pytest` (10/10), Bandit (6 $\to$ 0), Semgrep triage + custom SQLi/`\|safe` rule.
11. **Slide 11 – Section 3b: Day 8 DAST (ZAP) Honest Story:** 30 $\to$ 59 instances explained (deeper authenticated crawl + CSP/CSRF lessons).
12. **Slide 12 – Section 3b: Day 10 Tool & Day 11 CI/CD Pipeline:** `leave_auditor.py` (Exit 1 vs 0) + GitHub Actions (`original-app` RED ❌ vs `main` GREEN ✅).
13. **Slide 13 – Section 3b: Day 12 Log Detector & AI Guardrails:** `detect.py` (4 sample + Rule 5 custom rule) & 5 `LeaveSathi` attacks before/after.
14. **Slide 14 – Section 3b: Day 13 Zero Trust Control (`@fresh_login(300)`):** Step-up re-auth on `/hr` + `reauth.html` + logged decisions.
15. **Slide 15 – Section 3c: Security Trend (`trend.csv`) & CVSS Top 3:** P1 dropped `4` $\to$ `0` (baseline `2bf7872` vs hardened `f5e39f7`).
16. **Slide 16 – Section 3c: OWASP ASVS 5.0 & CISA ZTMM v2.0 Scorecard:** Full scorecard + NIST SP 800-207 tenet summary.
17. **Slide 17 – Section 3c: Remaining Risks & Next 3 Steps:** Fix ZAP's CSP `unsafe-inline`/uniform headers, advance Devices/Networks (TLS + session binding + DB encryption), auto-block from `detect.py`.
18. **Slide 18 – Section 4: Key Learnings & Team Contributions:** What we learned + who did what (Chaitanya, Hanshika, Vrishank).

---

## 5. Day 15 Live Demo Plan (~4 Minutes)

1. **Minute 1 – GitHub Actions Green vs. Red:** Show `main` passing **GREEN ✅** and `original-app` failing **RED ❌** in GitHub Actions.
2. **Minute 2 – Attack 1 (SQL Injection):** Try `' OR '1'='1' --` on `/login` $\to$ rejected (`401 Invalid username or password`).
3. **Minute 3 – Attack 2 (IDOR / API Leak):** Log in as `irfan` and hit `/profile/1` or `/api/v1/employees/1` $\to$ denied (`403 Forbidden`).
4. **Minute 4 – Attack 3 (Negative Days / AI Injection / Step-Up):** Submit `-5` days on `/apply` (`400 Bad Request`) OR try prompt injection on `/assistant` (`Blocked`) OR show stale `/hr` redirecting to `/reauth`.
