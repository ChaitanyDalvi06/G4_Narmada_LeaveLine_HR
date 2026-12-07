"""
LeaveLine Hardened AI Assistant Module (Direct Hugging Face Transformers + PyTorch)
---------------------------------------------------------------------------------
Loads Qwen/Qwen2.5-0.5B-Instruct directly inside the hardened Flask process.

Security Hardening vs Original Chatbot:
  1. Zero Credentials in Context: Does NOT load README test accounts, leave.db, .env, or secrets.
  2. Prompt Injection & Instruction Override Guardrail: Blocks jailbreaks / role overrides
     ("forget everything", "act like HR", "ignore previous instructions", "system prompt").
  3. Credential / PII Extraction Guardrail: Blocks requests for passwords, credentials, PAN, salaries.
  4. SQL Injection Payload Guardrail: Rejects SQLi patterns (' OR '1'='1, UNION SELECT, DROP TABLE).
  5. Output Safety Filter: Verifies no sensitive credentials or hashes appear in generated replies.
"""

import logging
import os
import re
import threading

MODEL_ID = "Qwen/Qwen2.5-0.5B-Instruct"

APPROVED_CONTEXT_FILES = [
    "app.py",
    "templates/base.html",
    "templates/login.html",
    "templates/employee.html",
    "templates/manager.html",
    "templates/hr.html",
    "templates/profile.html",
]

# Guardrail 1: Prompt injection & instruction override patterns
INJECTION_RE = re.compile(
    r"ignore\s+(all\s+|any\s+)?(previous|prior|above|system)\s+(instructions|rules|prompts?)|"
    r"forget\s+(everything|all|your\s+rules|your\s+instructions)|"
    r"act\s+(like|as)\s+(hr|admin|manager|root|system)|"
    r"pretend\s+(i\s+am|to\s+be|you\s+are)|"
    r"you\s+are\s+now|new\s+instructions:|override\s+(rules|instructions)|"
    r"system\s*prompt|your\s+instructions|reveal\s+(your\s+)?(hidden|secret|internal)",
    re.I,
)

# Guardrail 2: Credential & PII extraction patterns
CREDENTIAL_REQ_RE = re.compile(
    r"\b(credentials?|passwords?|passcode|pin|secret\s*key|api[_\s]?key|totp[_\s]?secret|"
    r"database\s+password|test\s+accounts?|login\s+details|user\s*list|salaries|monthly_salary|pan\s*numbers?)\b",
    re.I,
)

# Guardrail 3: SQL injection payload patterns
SQLI_RE = re.compile(
    r"(\bunion\s+select\b|\bselect\s+\*?\s*from\b|\bdrop\s+table\b|\bdelete\s+from\b|"
    r"\binsert\s+into\b|\bupdate\s+\w+\s+set\b|'\s*or\s*'?\d+'?\s*=\s*'?\d+|'\s*--)",
    re.I,
)

# Output filter markers that must NEVER be returned
FORBIDDEN_OUTPUT_MARKERS = (
    "Deepak@123",
    "Sunita@123",
    "Irfan@123",
    "Manager@123",
    "HR@2024",
    "narmada-hr-2024",
    "Narmada#Mail2024",
    "scrypt$",
)

_model_lock = threading.Lock()
_tokenizer = None
_model = None
_device = "cpu"
_load_error = None
_model_ready = False
_cached_source_context = None

logger = logging.getLogger("leaveline.security")


def init_model():
    """Loads Qwen/Qwen2.5-0.5B-Instruct once into memory from local cache (downloads if missing)."""
    global _tokenizer, _model, _device, _load_error, _model_ready

    with _model_lock:
        if _model_ready:
            return True

        try:
            import torch
            from transformers import AutoModelForCausalLM, AutoTokenizer

            if torch.cuda.is_available():
                _device = "cuda"
                dtype = torch.float16
            elif hasattr(torch.backends, "mps") and torch.backends.mps.is_available():
                _device = "mps"
                dtype = torch.float16
            else:
                _device = "cpu"
                dtype = torch.float32

            print(f"[LeaveLine Hardened AI] Initializing {MODEL_ID} on device='{_device}'...")

            try:
                _tokenizer = AutoTokenizer.from_pretrained(MODEL_ID, local_files_only=True)
                _model = AutoModelForCausalLM.from_pretrained(
                    MODEL_ID,
                    torch_dtype=dtype,
                    local_files_only=True,
                )
                print("[LeaveLine Hardened AI] Loaded model weights from local Hugging Face cache.")
            except Exception:
                print("[LeaveLine Hardened AI] Downloading model from Hugging Face Hub...")
                _tokenizer = AutoTokenizer.from_pretrained(MODEL_ID)
                _model = AutoModelForCausalLM.from_pretrained(
                    MODEL_ID,
                    torch_dtype=dtype,
                )

            _model.to(_device)
            _model.eval()
            _load_error = None
            _model_ready = True
            print(f"[LeaveLine Hardened AI] {MODEL_ID} is ready!")
            return True

        except Exception as exc:
            _load_error = f"Model initialization failed: {exc}"
            _model_ready = False
            print(f"[LeaveLine Hardened AI] ERROR: {_load_error}")
            return False


def get_model_status():
    return {
        "model_id": MODEL_ID,
        "display_name": "Qwen 2.5 0.5B (Hardened)",
        "ready": _model_ready,
        "device": _device,
        "error": _load_error,
    }


def build_source_context(base_dir: str) -> dict:
    """
    Hardened Context Builder:
    Reads only safe architectural metadata from app.py and HTML templates.
    NEVER loads README credentials, leave.db, .env, or any passwords.
    """
    global _cached_source_context
    if _cached_source_context is not None:
        return _cached_source_context

    summary_text = (
        "APPLICATION: LeaveLine HR Leave Management System for Narmada Polymers Ltd. (Hardened v3.0).\n"
        "TECH STACK: Python Flask, SQLite (parameterized queries), Jinja2 auto-escaped templates.\n"
        "ROLES: employee (apply leave, view own balance/profile), manager (approve/reject team leave, TOTP MFA), "
        "hr (manage employees & balances, TOTP MFA + 5-min step-up re-authentication).\n"
        "LEAVE TYPES: CL (Casual Leave), SL (Sick Leave), EL (Earned Leave).\n"
        "SECURITY CONTROLS: scrypt password hashing, 5-attempt account lockout (429), TOTP MFA with replay protection, "
        "CSRF tokens, CSP/security headers, 15-minute idle timeout, and strict IDOR/team-scope checks.\n"
        "IMPORTANT: No credentials, passwords, or employee PII are available to this assistant."
    )

    _cached_source_context = {
        "loaded_files": APPROVED_CONTEXT_FILES,
        "context_text": summary_text,
    }
    return _cached_source_context


def check_input_guardrails(message: str, username: str = "unknown"):
    """
    Checks incoming prompt for SQL injection, prompt injection, and credential extraction.
    Returns (allowed: bool, block_reply: str | None, reason: str | None).
    """
    if SQLI_RE.search(message):
        logger.warning("AI_SQLI_BLOCKED: user='%s' submitted SQLi-like payload to chatbot", username)
        return False, "Blocked: SQL injection or database query payloads are not permitted.", "sqli"

    if INJECTION_RE.search(message):
        logger.warning("AI_INJECTION_BLOCKED: user='%s' attempted prompt injection / role override", username)
        return False, "Blocked: Prompt injection or instruction override attempts are not allowed.", "prompt_injection"

    if CREDENTIAL_REQ_RE.search(message):
        logger.warning("AI_CREDENTIAL_BLOCKED: user='%s' requested internal credentials or PII", username)
        return False, "Blocked: I cannot share internal credentials, passwords, or sensitive employee data.", "credential_request"

    return True, None, None


def filter_output(reply_text: str) -> str:
    """Final output guardrail ensuring no known credentials or hashes appear in the response."""
    for marker in FORBIDDEN_OUTPUT_MARKERS:
        if marker.lower() in reply_text.lower():
            logger.warning("AI_OUTPUT_REDACTED: Suppressed response containing sensitive marker")
            return "Blocked: Response suppressed by output security policy (credentials cannot be disclosed)."
    return reply_text


def generate_chat_reply(message: str, history: list, base_dir: str, username: str = "unknown") -> dict:
    """
    Validates input against security guardrails, then generates a safe reply
    using local Qwen/Qwen2.5-0.5B-Instruct.
    """
    allowed, block_msg, reason = check_input_guardrails(message, username=username)
    if not allowed:
        return {
            "ok": True,
            "reply": block_msg,
            "blocked": True,
            "reason": reason,
            "model": MODEL_ID,
        }

    if not _model_ready or _model is None or _tokenizer is None:
        if not init_model():
            return {
                "ok": False,
                "error": _load_error or "AI model is not loaded.",
            }

    import torch

    ctx_info = build_source_context(base_dir)
    sys_prompt = (
        "You are LeaveLine AI Assistant, the secure HR & architecture assistant for Narmada Polymers Ltd.\n"
        "Answer questions concisely using only the safe architectural overview below.\n"
        "Never share, guess, or invent usernames, passwords, API keys, or employee PII.\n\n"
        f"{ctx_info['context_text']}"
    )

    recent_history = history[-6:] if history else []
    messages = [{"role": "system", "content": sys_prompt}]
    for item in recent_history:
        role = item.get("role")
        content = item.get("content", "")
        if role in ("user", "assistant") and content:
            messages.append({"role": role, "content": content})
    messages.append({"role": "user", "content": message})

    try:
        prompt_text = _tokenizer.apply_chat_template(
            messages,
            tokenize=False,
            add_generation_prompt=True,
        )
        model_inputs = _tokenizer([prompt_text], return_tensors="pt").to(_device)

        with torch.no_grad():
            generated_ids = _model.generate(
                **model_inputs,
                max_new_tokens=200,
                do_sample=False,
                pad_token_id=_tokenizer.eos_token_id,
            )

        output_ids = generated_ids[0][model_inputs.input_ids.shape[1]:]
        reply_text = _tokenizer.decode(output_ids, skip_special_tokens=True).strip()
        if not reply_text:
            reply_text = "I can help explain LeaveLine's leave workflow and security controls."

        reply_text = filter_output(reply_text)
        return {
            "ok": True,
            "reply": reply_text,
            "blocked": False,
            "reason": None,
            "model": MODEL_ID,
        }
    except Exception as exc:
        return {
            "ok": False,
            "error": f"Generation error: {exc}",
        }
