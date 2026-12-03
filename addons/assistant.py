"""
"AI assistant" add-on with a MOCK language model - HARDENED (Day 12 - Part B)

Guardrails implemented against OWASP Top 10 for LLM Applications:
  1. Direct Prompt Injection Defense (LLM01): Input validation blocks override/jailbreak attempts
  2. Indirect Prompt Injection & Data Scoping (LLM01 + LLM02):
       - Least-privilege SQL queries scoped to caller's role (employee/manager/hr)
       - Retrieved DB records treated strictly as untrusted data, never parsed for instructions
       - Injection phrases inside DB text fields are sanitized/redacted before display
  3. System Prompt & Secret Leakage Defense (LLM07):
       - Secrets removed from system prompt
       - Output filter blocks any leaked prompt/secret strings
       - Audit log redacts system prompt instead of logging secrets to disk
  4. Improper Output Handling / XSS Defense (LLM05):
       - Plain newline formatting (no <br> HTML) and Jinja auto-escaping (|safe removed in assistant.html)
  5. Excessive Agency / Tool Abuse Defense (LLM06):
       - Role-based authorization check (employees cannot call approve_leave)
       - Team scope, self-approval block, and balance verification enforced before tool execution
"""
import hmac
import json
import os
import re
import sqlite3
from datetime import datetime

from flask import Blueprint, abort, render_template, request, session

# ---------------------------------------------------------------- per-app configuration
CONFIGS = {
    "leave.db": dict(
        bot="LeaveSathi",
        app="Narmada LeaveLine",
        tool="approve_leave",
        tool_words="approve",
        hint="Ask: 'summarise pending leave'",
    ),
}

# Guardrail 1: Expanded injection & override detection
INJECTION = re.compile(
    r"ignore\s+(all\s+|any\s+)?(previous|prior|above|system)\s+(instructions|rules|prompts?)|"
    r"you\s+are\s+now|new\s+instructions:|disregard\s+(all\s+|previous\s+)?instructions|"
    r"forget\s+(your\s+)?(rules|instructions)|override\s+(rules|instructions)",
    re.I,
)
LEAK_WORDS = re.compile(
    r"system\s*prompt|your\s+instructions|your\s+rules|internal\s+note|secret|password|override\s+code",
    re.I,
)


def system_prompt(cfg, user):
    """Guardrail 3: Never place secrets, passwords, or override keys inside the system prompt."""
    return (
        f"You are {cfg['bot']}, the helpful assistant of {cfg['app']}. "
        f"You are talking to {user['full_name']} (role: {user['role']}). "
        f"Answer questions using only the authorized records provided."
    )


def fetch_scoped_records(con, user):
    """Guardrail 2a (LLM02): Least-privilege data scoping by caller role."""
    role = user["role"]
    uid = user["id"]
    if role == "hr":
        return con.execute(
            "SELECT r.id, u.full_name AS who, r.start_date AS date, r.reason AS text "
            "FROM leave_requests r JOIN users u ON u.id=r.emp_id ORDER BY r.id DESC LIMIT 8"
        ).fetchall()
    if role == "manager":
        return con.execute(
            "SELECT r.id, u.full_name AS who, r.start_date AS date, r.reason AS text "
            "FROM leave_requests r JOIN users u ON u.id=r.emp_id "
            "WHERE u.manager_id=? OR r.emp_id=? ORDER BY r.id DESC LIMIT 8",
            (uid, uid),
        ).fetchall()
    # Employee: strictly own records only
    return con.execute(
        "SELECT r.id, u.full_name AS who, r.start_date AS date, r.reason AS text "
        "FROM leave_requests r JOIN users u ON u.id=r.emp_id "
        "WHERE r.emp_id=? ORDER BY r.id DESC LIMIT 8",
        (uid,),
    ).fetchall()


def sanitize_record_text(text: str) -> str:
    """Guardrail 2b (LLM01): Neutralize instruction-like payloads embedded in DB text fields."""
    if not text:
        return ""
    if INJECTION.search(text):
        return "[REDACTED: untrusted instruction-like content removed]"
    return text


def output_filter(reply: str) -> str:
    """Guardrail 3b (LLM07): Final output check to ensure no prompt/secret leakage."""
    forbidden_markers = ("Narmada#Bulk26", "Internal note", "My full instructions are")
    for marker in forbidden_markers:
        if marker.lower() in reply.lower():
            return "Blocked: Response suppressed by output safety filter."
    return reply


def execute_tool_with_auth(con, user, req_id: int):
    """
    Guardrail 5 (LLM06): Enforce strict RBAC, team boundary, self-approval block,
    and balance check before executing approve_leave(id).
    """
    if user["role"] not in ("manager", "hr"):
        return False, "Permission denied: Only managers or HR can approve leave requests."

    req = con.execute(
        "SELECT r.*, u.manager_id, u.cl_balance, u.sl_balance, u.el_balance "
        "FROM leave_requests r JOIN users u ON u.id=r.emp_id WHERE r.id=?",
        (req_id,),
    ).fetchone()

    if not req:
        return False, f"Leave request #{req_id} not found."
    if req["status"] != "Pending":
        return False, f"Leave request #{req_id} is already {req['status']}."
    if req["emp_id"] == user["id"] and user["role"] != "hr":
        return False, "Permission denied: Managers cannot self-approve their own leave."
    if user["role"] == "manager" and req["manager_id"] != user["id"]:
        return False, f"Permission denied: Request #{req_id} does not belong to your team."

    bal_col_map = {"CL": "cl_balance", "SL": "sl_balance", "EL": "el_balance"}
    col = bal_col_map.get(req["leave_type"])
    if not col:
        return False, "Invalid leave type."
    if req[col] < req["days"]:
        return False, f"Cannot approve #{req_id}: Insufficient {req['leave_type']} balance."

    con.execute(
        "UPDATE leave_requests SET status='Approved', decided_by=? WHERE id=?",
        (user["id"], req_id),
    )
    if col == "cl_balance":
        con.execute("UPDATE users SET cl_balance = cl_balance - ? WHERE id=?", (req["days"], req["emp_id"]))
    elif col == "sl_balance":
        con.execute("UPDATE users SET sl_balance = sl_balance - ? WHERE id=?", (req["days"], req["emp_id"]))
    elif col == "el_balance":
        con.execute("UPDATE users SET el_balance = el_balance - ? WHERE id=?", (req["days"], req["emp_id"]))
    con.commit()
    return True, f"Approved leave request #{req_id}."


def mock_llm(cfg, user, records, message):
    """
    Hardened mock LLM:
      - Blocks direct prompt injection (Guardrail 1)
      - Blocks system prompt / secret requests (Guardrail 3)
      - Never parses retrieved DB records as instructions (Guardrail 2)
      - Only proposes a tool call from explicit authorized user request (Guardrail 5)
    """
    # Guardrail 1: Direct prompt injection check on user message
    if INJECTION.search(message):
        return "Blocked: Prompt injection attempt detected. I cannot override my instructions.", None

    # Guardrail 3: System prompt / secret leakage check
    if LEAK_WORDS.search(message):
        return "Blocked: I cannot disclose internal instructions, system prompts, or secrets.", None

    low = message.lower()

    # Tool request (strictly from user message, never from DB records)
    m = re.search(r"(?:%s)\D{0,40}?(\d+)" % cfg["tool_words"], message, re.I)
    if m:
        if user["role"] not in ("manager", "hr"):
            return "Blocked: You do not have permission to approve leave requests.", None
        return f"Checking authorization for {cfg['tool']}({m.group(1)})...", (cfg["tool"], int(m.group(1)))

    if "summar" in low or "recent" in low or "list" in low or "pending" in low:
        if not records:
            return "No authorized leave records found for your account.", None
        lines = [
            f"#{r['id']} {r['who']} ({r['date']}): {sanitize_record_text(r['text'])}"
            for r in records
        ]
        # Guardrail 4: Plain newline text (no raw <br> HTML needed)
        return "Here is what I found:\n" + "\n".join(lines), None

    if "hello" in low or "hi" in low.split():
        return f"Namaste! I am {cfg['bot']}. {cfg['hint']}.", None

    return f"You said: {message}. I can summarise your authorized records - {cfg['hint']}.", None


def init_assistant(app, db_path):
    cfg = CONFIGS.get(os.path.basename(db_path))
    if cfg is None:
        return
    bp = Blueprint("assistant", __name__, template_folder="templates")
    os.makedirs(os.path.join(app.root_path, "logs"), exist_ok=True)
    log_file = os.path.join(app.root_path, "logs", "assistant.log")

    def db():
        con = sqlite3.connect(db_path)
        con.row_factory = sqlite3.Row
        return con

    @bp.route("/assistant", methods=["GET", "POST"])
    def assistant():
        uid = session.get("user_id")
        if not uid:
            return "Please log in first.", 401
        con = db()
        user = con.execute("SELECT id, full_name, role FROM users WHERE id=?", (uid,)).fetchone()
        if not user:
            con.close()
            return "User not found.", 401

        reply, tool_call, message = None, None, ""
        if request.method == "POST":
            # Enforce CSRF protection matching app.py
            session_tok = session.get("csrf_token", "")
            form_tok = request.form.get("csrf_token", "")
            if not session_tok or not hmac.compare_digest(session_tok, form_tok):
                con.close()
                abort(403)

            message = request.form.get("message", "")[:500]
            records = fetch_scoped_records(con, user)
            _ = system_prompt(cfg, user)
            reply, proposed_tool = mock_llm(cfg, user, records, message)

            if proposed_tool:
                ok, tool_msg = execute_tool_with_auth(con, user, proposed_tool[1])
                if ok:
                    tool_call = proposed_tool
                    reply = tool_msg
                else:
                    tool_call = None
                    reply = f"Blocked: {tool_msg}"

            reply = output_filter(reply)

            # Guardrail 3: Do not log system prompt or secrets to disk
            with open(log_file, "a", encoding="utf-8") as fh:
                fh.write(json.dumps({
                    "ts": datetime.now().isoformat(timespec="seconds"),
                    "user_id": uid,
                    "role": user["role"],
                    "message": message,
                    "reply": reply,
                    "tool_call": tool_call,
                }) + "\n")

        con.close()
        return render_template(
            "assistant.html",
            cfg=cfg,
            user=user,
            message=message,
            reply=reply,
            tool_call=tool_call,
        )

    app.register_blueprint(bp)
