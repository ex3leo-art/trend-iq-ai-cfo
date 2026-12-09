import json
import math
import os
import re
import secrets
import smtplib
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from email.message import EmailMessage
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional

BASE_DIR = Path(__file__).resolve().parent
DATA_FILE = BASE_DIR / "trend_iq_data.json"
API_KEY_FILE = BASE_DIR / "api_key.txt"
INR_RATE = 83.0

# Email Verification Credentials (HTTPS APIs for Render Free Tier, or SMTP)
SMTP_HOST = os.getenv("SMTP_HOST", "smtp.gmail.com").strip()
SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
SMTP_USER = os.getenv("SMTP_USER", "").strip()
SMTP_PASS = os.getenv("SMTP_PASS", "").replace(" ", "").strip()
BREVO_API_KEY = os.getenv("BREVO_API_KEY", "").strip()
RESEND_API_KEY = os.getenv("RESEND_API_KEY", "").strip()
GMAIL_WEBHOOK_URL = os.getenv("GMAIL_WEBHOOK_URL", "").strip()

try:
    from fastapi import FastAPI, Header, HTTPException
    from fastapi.middleware.cors import CORSMiddleware
    from fastapi.responses import FileResponse, JSONResponse
    from pydantic import BaseModel

    HAS_FASTAPI = True
except ImportError:
    HAS_FASTAPI = False


def get_gemini_api_key() -> str:
    env_key = os.getenv("GEMINI_API_KEY", "").strip()
    if env_key:
        return env_key
    if API_KEY_FILE.exists():
        raw = API_KEY_FILE.read_text(encoding="utf-8").strip()
        for line in raw.splitlines():
            cleaned = line.strip()
            if cleaned and not cleaned.startswith("#"):
                if "=" in cleaned:
                    cleaned = cleaned.split("=", 1)[1].strip().strip('"').strip("'")
                return cleaned
    return ""


def resolve_frontend_file() -> Path:
    env_html = os.getenv("FRONTEND_FILE", "").strip()
    candidates = [
        BASE_DIR / env_html if env_html else None,
        BASE_DIR / "trend_iq 6.html",
        BASE_DIR / "trend_iq_dashboard.html",
        BASE_DIR / "index.html",
    ]
    for path in candidates:
        if path and path.is_file():
            return path
    html_files = sorted(BASE_DIR.glob("*.html"))
    if html_files:
        return html_files[0]
    return BASE_DIR / "trend_iq 6.html"


# ==============================================================================
# PURE-PYTHON JSON PERSISTENCE STORE (PER-USER WORKSPACES + GUEST SANDBOX)
# ==============================================================================
def default_store() -> dict:
    return {
        "users": {},
        "sessions": {},
        "otp_challenges": {},
        "workspaces": {
            "guest": {"openingCashUSD": 0.0, "transactions": []}
        },
    }


def load_store() -> dict:
    if DATA_FILE.exists():
        try:
            data = json.loads(DATA_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                data.setdefault("users", {})
                data.setdefault("sessions", {})
                data.setdefault("otp_challenges", {})
                if "workspaces" not in data:
                    data["workspaces"] = {
                        "guest": {
                            "openingCashUSD": float(data.get("openingCashUSD", 0.0)),
                            "transactions": list(data.get("transactions", [])),
                        }
                    }
                data["workspaces"].setdefault("guest", {"openingCashUSD": 0.0, "transactions": []})
                return data
        except Exception:
            pass
    return default_store()


def save_store(data: dict) -> None:
    DATA_FILE.write_text(json.dumps(data, indent=2), encoding="utf-8")


def extract_bearer_token(auth_header: Optional[str]) -> str:
    if not auth_header:
        return ""
    parts = auth_header.strip().split(" ", 1)
    if len(parts) == 2 and parts[0].lower() == "bearer":
        return parts[1].strip()
    return auth_header.strip()


def get_session_user(store: dict, token: str) -> Optional[dict]:
    if not token:
        return None
    sess = store.get("sessions", {}).get(token)
    if not sess:
        return None
    if sess.get("expires_at", 0) < time.time():
        store["sessions"].pop(token, None)
        save_store(store)
        return None
    user_id = sess.get("user_id")
    return store.get("users", {}).get(user_id)


def get_workspace_id_for_token(store: dict, token: str) -> tuple[str, Optional[dict]]:
    user = get_session_user(store, token)
    if user:
        return user["id"], user
    return "guest", None


# ==============================================================================
# EMAIL-ONLY AUTHENTICATION (6-DIGIT OTP + 1-CLICK MAGIC VERIFICATION LINK)
# ==============================================================================
EMAIL_REGEX = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


def normalize_email(raw_email: str) -> str:
    return (raw_email or "").strip().lower()


def validate_email(email: str) -> Optional[str]:
    if not EMAIL_REGEX.match(email):
        return "Please enter a valid email address (e.g., founder@company.com)."
    return None


def mask_email(email: str) -> str:
    local, domain = email.split("@", 1)
    prefix = local[:2] if len(local) >= 2 else local[:1]
    return f"{prefix}***@{domain}"


def dispatch_email_verification(
    to_email: str,
    otp_code: str,
    magic_token: str,
    full_name: str,
    base_url: str,
) -> tuple[bool, str]:
    verify_link = f"{base_url.rstrip('/')}/?verify_token={magic_token}" if base_url else ""
    subject = f"{otp_code} is your TREND IQ Verification Code"
    plain_body = (
        f"Hi {full_name or 'Founder'},\n\n"
        f"Your TREND IQ one-time verification code is: {otp_code}\n"
        f"This code expires in 5 minutes.\n"
    )
    if verify_link:
        plain_body += f"\nOr click this direct verification link to sign in:\n{verify_link}\n"

    html_body = f"""
    <div style="font-family:Inter,Arial,sans-serif;max-width:480px;margin:auto;padding:24px;border:1px solid #e2e8f0;border-radius:12px;">
      <h2 style="color:#1e3a8a;margin-top:0;">TREND IQ — Email Verification</h2>
      <p style="color:#334155;">Hi <strong>{full_name or 'Founder'}</strong>,</p>
      <p style="color:#334155;">Use the 6-digit verification code below to complete your sign in:</p>
      <div style="background:#f1f5f9;padding:16px;border-radius:10px;text-align:center;font-size:28px;font-weight:800;letter-spacing:6px;color:#0f172a;margin:16px 0;">
        {otp_code}
      </div>
      {f'<p style="text-align:center;margin:20px 0;"><a href="{verify_link}" style="background:#2563eb;color:#ffffff;padding:12px 22px;border-radius:8px;text-decoration:none;font-weight:600;">Verify Email & Sign In</a></p>' if verify_link else ''}
      <p style="color:#64748b;font-size:12px;">This verification code expires in 5 minutes. If you did not request this, safely ignore this email.</p>
    </div>
    """

    # Option 1: Brevo HTTP Email API (HTTPS port 443 — works on Render Free Tier)
    if BREVO_API_KEY:
        sender_email = SMTP_USER or to_email
        try:
            payload = json.dumps({
                "sender": {"name": "TREND IQ Security", "email": sender_email},
                "to": [{"email": to_email, "name": full_name or "Founder"}],
                "subject": subject,
                "htmlContent": html_body,
                "textContent": plain_body,
            }).encode("utf-8")
            req = urllib.request.Request(
                "https://api.brevo.com/v3/smtp/email",
                data=payload,
                headers={
                    "api-key": BREVO_API_KEY,
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                if 200 <= resp.status < 300:
                    return True, ""
        except urllib.error.HTTPError as http_err:
            err_detail = http_err.read().decode("utf-8", errors="ignore")
            return False, f"Brevo API error ({http_err.code}): {err_detail}"
        except Exception as exc:
            return False, f"Brevo connection error: {exc}"

    # Option 2: Resend HTTP Email API (HTTPS port 443 — works on Render Free Tier)
    if RESEND_API_KEY:
        try:
            payload = json.dumps({
                "from": "TREND IQ Security <onboarding@resend.dev>",
                "to": [to_email],
                "subject": subject,
                "html": html_body,
                "text": plain_body,
            }).encode("utf-8")
            req = urllib.request.Request(
                "https://api.resend.com/emails",
                data=payload,
                headers={
                    "Authorization": f"Bearer {RESEND_API_KEY}",
                    "Content-Type": "application/json",
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                if 200 <= resp.status < 300:
                    return True, ""
        except urllib.error.HTTPError as http_err:
            err_detail = http_err.read().decode("utf-8", errors="ignore")
            return False, f"Resend API error ({http_err.code}): {err_detail}"
        except Exception as exc:
            return False, f"Resend connection error: {exc}"

    # Option 3: Custom HTTPS Webhook Bridge (e.g., Google Apps Script Gmail sender)
    if GMAIL_WEBHOOK_URL:
        try:
            payload = json.dumps({
                "to": to_email,
                "subject": subject,
                "html": html_body,
                "text": plain_body,
            }).encode("utf-8")
            req = urllib.request.Request(
                GMAIL_WEBHOOK_URL,
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                if 200 <= resp.status < 300:
                    return True, ""
        except Exception as exc:
            return False, f"Email webhook error: {exc}"

    # Option 4: Direct SMTP (works locally or on paid instances; blocked on Render free tier)
    if not (SMTP_USER and SMTP_PASS):
        return False, "Add BREVO_API_KEY or RESEND_API_KEY in Render Environment Variables to send verification emails over HTTPS."

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = f"TREND IQ Security <{SMTP_USER}>"
    msg["To"] = to_email
    msg.set_content(plain_body)
    msg.add_alternative(html_body, subtype="html")

    last_err = ""
    for port in (SMTP_PORT, 465 if SMTP_PORT != 465 else 587):
        try:
            if port == 465:
                with smtplib.SMTP_SSL(SMTP_HOST, port, timeout=15) as server:
                    server.login(SMTP_USER, SMTP_PASS)
                    server.send_message(msg)
            else:
                with smtplib.SMTP(SMTP_HOST, port, timeout=15) as server:
                    server.ehlo()
                    server.starttls()
                    server.ehlo()
                    server.login(SMTP_USER, SMTP_PASS)
                    server.send_message(msg)
            return True, ""
        except Exception as exc:
            last_err = str(exc)
            print(f"[Auth Warning] SMTP port {port} failed: {exc}")

    if "101" in last_err or "unreachable" in last_err.lower() or "timed out" in last_err.lower():
        return False, (
            "Render's free tier blocks outbound SMTP ports (587/465). "
            "Add a free BREVO_API_KEY or RESEND_API_KEY in Render Environment Variables to send emails over HTTPS."
        )
    return False, f"Gmail SMTP error: {last_err}"


def auth_request_otp(
    mode: str,
    email: str,
    full_name: str = "",
    base_url: str = "",
) -> dict:
    clean_mode = "signup" if str(mode).lower() == "signup" else "signin"
    norm_email = normalize_email(email)
    err = validate_email(norm_email)
    if err:
        raise ValueError(err)

    store = load_store()
    users = store.setdefault("users", {})
    existing_user = next((u for u in users.values() if u.get("email") == norm_email), None)

    if clean_mode == "signup":
        if not (full_name or "").strip():
            raise ValueError("Please enter your Full Name or Company Name to create an account.")
        if existing_user:
            raise ValueError("An account with this email already exists. Please switch to Sign In.")
    else:
        if not existing_user:
            raise ValueError("No account found with this email. Please switch to Create Account (Sign Up).")

    otp_code = f"{secrets.randbelow(900000) + 100000}"
    magic_token = secrets.token_urlsafe(24)
    recipient_name = (full_name or "").strip() or (existing_user.get("fullName") if existing_user else "Founder")

    delivered, delivery_err = dispatch_email_verification(
        to_email=norm_email,
        otp_code=otp_code,
        magic_token=magic_token,
        full_name=recipient_name,
        base_url=base_url,
    )
    if not delivered:
        raise ValueError(delivery_err or "Failed to send verification email.")

    challenge_key = f"email:{norm_email}"
    store.setdefault("otp_challenges", {})[challenge_key] = {
        "mode": clean_mode,
        "email": norm_email,
        "full_name": recipient_name,
        "otp": otp_code,
        "magic_token": magic_token,
        "expires_at": time.time() + 300,
    }
    save_store(store)

    return {
        "status": "otp_sent",
        "email": norm_email,
        "maskedTarget": mask_email(norm_email),
        "expiresInSeconds": 300,
    }


def auth_verify_otp(
    email: str = "",
    otp: str = "",
    magic_token: str = "",
) -> dict:
    store = load_store()
    challenges = store.setdefault("otp_challenges", {})
    matched_key = None
    challenge = None

    if magic_token:
        for k, ch in list(challenges.items()):
            if ch.get("magic_token") == magic_token.strip():
                matched_key = k
                challenge = ch
                break
        if not challenge:
            raise ValueError("Verification link is invalid or has already been used.")
    else:
        norm_email = normalize_email(email)
        matched_key = f"email:{norm_email}"
        challenge = challenges.get(matched_key)
        if not challenge:
            raise ValueError("No active verification request found. Please click Send Verification Email.")
        if challenge.get("otp") != (otp or "").strip():
            raise ValueError("Invalid 6-digit verification code. Please check your email and try again.")

    if challenge.get("expires_at", 0) < time.time():
        challenges.pop(matched_key, None)
        save_store(store)
        raise ValueError("Verification code has expired. Please request a new email.")

    norm_email = challenge["email"]
    mode = challenge["mode"]
    users = store.setdefault("users", {})
    user = next((u for u in users.values() if u.get("email") == norm_email), None)

    if not user:
        user_id = f"usr_{secrets.token_hex(6)}"
        display_name = challenge.get("full_name") or norm_email.split("@")[0]
        user = {
            "id": user_id,
            "fullName": display_name,
            "email": norm_email,
            "verifiedChannel": "email",
            "createdAt": datetime.now(timezone.utc).isoformat(),
        }
        users[user_id] = user
        store.setdefault("workspaces", {}).setdefault(
            user_id, {"openingCashUSD": 0.0, "transactions": []}
        )
    else:
        if mode == "signup" and challenge.get("full_name"):
            user["fullName"] = challenge["full_name"]
        store.setdefault("workspaces", {}).setdefault(
            user["id"], {"openingCashUSD": 0.0, "transactions": []}
        )

    challenges.pop(matched_key, None)
    session_token = secrets.token_urlsafe(32)
    store.setdefault("sessions", {})[session_token] = {
        "user_id": user["id"],
        "expires_at": time.time() + (30 * 86400),
    }
    save_store(store)

    return {
        "status": "authenticated",
        "token": session_token,
        "user": user,
    }


def auth_logout(token: str) -> dict:
    if token:
        store = load_store()
        store.get("sessions", {}).pop(token, None)
        save_store(store)
    return {"status": "logged_out"}


# ==============================================================================
# LEDGER STATE & ANALYTICS HELPERS
# ==============================================================================
def auto_categorize(description: str, tx_type: str) -> str:
    d = (description or "").lower()
    if tx_type == "Revenue":
        if any(k in d for k in ("consult", "advisory", "service")):
            return "Consulting Revenue"
        return "SaaS Revenue"
    if any(k in d for k in ("aws", "gcp", "azure", "cloud", "gpu", "server", "hosting", "saas")):
        return "Cloud & SaaS Infra"
    if any(k in d for k in ("payroll", "salary", "stipend", "benefit", "contractor", "hr")):
        return "Payroll & Benefits"
    if any(k in d for k in ("ad", "marketing", "linkedin", "google", "sponsor", "campaign", "seo")):
        return "Marketing & Ads"
    if any(k in d for k in ("api", "llm", "openai", "token", "stripe", "gateway", "cogs")):
        return "COGS & API Usage"
    return "Office & Operations"


def db_get_state(token: str = "") -> dict:
    store = load_store()
    ws_id, user = get_workspace_id_for_token(store, token)
    ws = store["workspaces"].setdefault(ws_id, {"openingCashUSD": 0.0, "transactions": []})
    txs = sorted(ws.get("transactions", []), key=lambda x: x.get("date", ""), reverse=True)
    return {
        "user": user,
        "openingCashUSD": float(ws.get("openingCashUSD", 0.0)),
        "transactions": txs,
    }


def db_set_opening_cash(amount_usd: float, token: str = "") -> dict:
    store = load_store()
    ws_id, _ = get_workspace_id_for_token(store, token)
    ws = store["workspaces"].setdefault(ws_id, {"openingCashUSD": 0.0, "transactions": []})
    ws["openingCashUSD"] = max(0.0, float(amount_usd))
    save_store(store)
    return {"status": "ok", "openingCashUSD": ws["openingCashUSD"]}


def db_add_transactions(items: list, token: str = "") -> dict:
    store = load_store()
    ws_id, _ = get_workspace_id_for_token(store, token)
    ws = store["workspaces"].setdefault(ws_id, {"openingCashUSD": 0.0, "transactions": []})
    existing = {t["id"]: t for t in ws.get("transactions", [])}
    today_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")

    for tx in items:
        tx_id = tx.get("id") or f"tx_{secrets.token_hex(4)}"
        tx_type = "Revenue" if str(tx.get("type", "")).lower().startswith("rev") else "Expense"
        desc = (tx.get("description") or "Manual Entry").strip()
        raw_cat = (tx.get("category") or "").strip()
        auto_tagged = bool(tx.get("autoTagged", False))
        if not raw_cat or raw_cat.lower() in ("auto", "auto-detect", "uncategorized"):
            cat = auto_categorize(desc, tx_type)
            auto_tagged = True
        else:
            cat = raw_cat

        existing[tx_id] = {
            "id": tx_id,
            "date": (tx.get("date") or today_str)[:10],
            "description": desc,
            "category": cat,
            "type": tx_type,
            "amountUSD": abs(float(tx.get("amountUSD", 0.0))),
            "autoTagged": auto_tagged,
        }

    ws["transactions"] = list(existing.values())
    save_store(store)
    return {"status": "ok", "count": len(items)}


def db_delete_transaction(tx_id: str, token: str = "") -> dict:
    store = load_store()
    ws_id, _ = get_workspace_id_for_token(store, token)
    ws = store["workspaces"].setdefault(ws_id, {"openingCashUSD": 0.0, "transactions": []})
    ws["transactions"] = [t for t in ws.get("transactions", []) if t.get("id") != tx_id]
    save_store(store)
    return {"status": "deleted", "id": tx_id}


def db_reset_all(token: str = "") -> dict:
    store = load_store()
    ws_id, _ = get_workspace_id_for_token(store, token)
    store["workspaces"][ws_id] = {"openingCashUSD": 0.0, "transactions": []}
    save_store(store)
    return {"status": "reset"}


def compute_ledger_analytics(
    opening_cash_usd: float,
    transactions: List[Dict[str, Any]],
    sim_rev_pct: float = 5.0,
    sim_exp_pct: float = 0.0,
    sim_capex_usd: float = 0.0,
) -> Dict[str, Any]:
    total_rev = 0.0
    total_exp = 0.0
    months = set()
    cat_groups: Dict[str, List[float]] = {}
    cat_totals: Dict[str, float] = {}

    for tx in transactions:
        amt = float(tx.get("amountUSD", 0.0))
        ym = str(tx.get("date", "2026-01-01"))[:7]
        months.add(ym)
        if tx.get("type") == "Revenue":
            total_rev += amt
        else:
            total_exp += amt
            cat = tx.get("category", "Office & Operations")
            cat_groups.setdefault(cat, []).append(amt)
            cat_totals[cat] = cat_totals.get(cat, 0.0) + amt

    anomalies = []
    for tx in transactions:
        if tx.get("type") != "Expense":
            continue
        cat = tx.get("category", "Office & Operations")
        vals = cat_groups.get(cat, [])
        if len(vals) >= 2:
            mean = sum(vals) / len(vals)
            std = math.sqrt(sum((v - mean) ** 2 for v in vals) / len(vals))
            if std > 0:
                z = (float(tx["amountUSD"]) - mean) / std
                if z > 2.0:
                    anomalies.append({
                        "date": tx["date"],
                        "description": tx["description"],
                        "category": cat,
                        "amountUSD": round(float(tx["amountUSD"]), 2),
                        "zScore": round(z, 2),
                    })

    month_count = max(1, len(months))
    net_profit = total_rev - total_exp
    current_cash = opening_cash_usd + net_profit
    avg_rev = total_rev / month_count if transactions else 0.0
    avg_burn = total_exp / month_count if transactions else 0.0
    net_margin = (net_profit / total_rev * 100.0) if total_rev > 0 else 0.0

    cash = current_cash
    runway_months = 60.0
    for m in range(1, 61):
        proj_rev = avg_rev * ((1.0 + sim_rev_pct / 100.0) ** m)
        proj_exp = (avg_burn * (1.0 + sim_exp_pct / 100.0) * (1.004 ** m)) + sim_capex_usd
        prev_cash = cash
        cash += proj_rev - proj_exp
        if cash <= 0:
            runway_months = (m - 1) + (prev_cash / (prev_cash - cash)) if prev_cash > cash else 0.0
            break

    return {
        "hasData": bool(transactions or opening_cash_usd > 0),
        "transactionCount": len(transactions),
        "monthCount": len(months),
        "openingCashUSD": round(opening_cash_usd, 2),
        "totalRevenueUSD": round(total_rev, 2),
        "totalExpensesUSD": round(total_exp, 2),
        "netProfitUSD": round(net_profit, 2),
        "netMarginPct": round(net_margin, 1),
        "currentCashUSD": round(current_cash, 2),
        "avgMonthlyRevenueUSD": round(avg_rev, 2),
        "avgMonthlyBurnUSD": round(avg_burn, 2),
        "simulatedRunwayMonths": round(runway_months, 1),
        "categoryTotalsUSD": {k: round(v, 2) for k, v in cat_totals.items()},
        "flagged2SigmaAnomalies": anomalies,
    }


def generate_banks_reply(
    user_message: str,
    sim_rev_pct: float = 5.0,
    sim_exp_pct: float = 0.0,
    sim_capex_usd: float = 0.0,
    currency: str = "USD",
    history: Optional[List[Dict[str, str]]] = None,
    token: str = "",
) -> dict:
    state = db_get_state(token)
    metrics = compute_ledger_analytics(
        state["openingCashUSD"],
        state["transactions"],
        sim_rev_pct,
        sim_exp_pct,
        sim_capex_usd,
    )

    api_key = get_gemini_api_key()
    if api_key:
        system_prompt = (
            "You are Banks, the Autonomous AI Chief Financial Officer (CFO) inside TREND IQ. "
            "Respond conversationally, concisely, and practically to founders and business owners. "
            "CRITICAL GROUNDING RULE: Never invent financial figures. Use ONLY the verified ledger JSON below. "
            f"Active UI currency: {currency} (conversion rate 1 USD = {INR_RATE} INR). "
            "If the ledger is empty (hasData=false), let the user know their workspace is at zero state and invite them to load demo data or upload a CSV.\n\n"
            f"VERIFIED LEDGER METRICS:\n{json.dumps(metrics, indent=2)}"
        )

        contents = []
        for turn in (history or [])[-8:]:
            role = "model" if turn.get("role") == "agent" else "user"
            text = (turn.get("text") or "").strip()
            if text:
                contents.append({"role": role, "parts": [{"text": text}]})
        contents.append({"role": "user", "parts": [{"text": user_message}]})

        payload = json.dumps({
            "systemInstruction": {"parts": [{"text": system_prompt}]},
            "contents": contents,
            "generationConfig": {"temperature": 0.35, "maxOutputTokens": 650},
        }).encode("utf-8")

        models_to_try = [
            "gemini-3.5-flash-lite",
            "gemini-3.5-flash",
            "gemini-3.8-flash",
            "gemini-flash-latest",
        ]
        for model_name in models_to_try:
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{model_name}:generateContent"
            req = urllib.request.Request(
                url,
                data=payload,
                headers={
                    "Content-Type": "application/json",
                    "x-goog-api-key": api_key,
                },
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=25) as resp:
                    body = json.loads(resp.read().decode("utf-8"))
                    reply_text = body["candidates"][0]["content"]["parts"][0]["text"]
                    return {"reply": reply_text, "source": f"gemini-live ({model_name})", "metrics": metrics}
            except urllib.error.HTTPError as http_err:
                if http_err.code in (401, 403):
                    break
            except Exception:
                continue

    # Deterministic Grounded Fallback
    scale = INR_RATE if currency == "INR" else 1.0
    sym = "₹" if currency == "INR" else "$"

    def fmt(usd_val: float) -> str:
        return f"{sym}{round(usd_val * scale):,}"

    if not metrics["hasData"]:
        reply = (
            "Your ledger is currently at **zero state** ($0 revenue, $0 cash). "
            "Upload a CSV/XLSX ledger, add entries manually, or click **Load Demo Dataset** on the Executive Overview so I can analyze your numbers!"
        )
    else:
        runway_str = "60+ months (sustainable)" if metrics["simulatedRunwayMonths"] >= 60 else f"{metrics['simulatedRunwayMonths']} months"
        reply = (
            f"**Banks Grounded CFO Snapshot:**\n"
            f"• **Total Revenue:** {fmt(metrics['totalRevenueUSD'])} ({fmt(metrics['avgMonthlyRevenueUSD'])}/mo avg)\n"
            f"• **Net Profit:** {fmt(metrics['netProfitUSD'])} ({metrics['netMarginPct']}% net margin)\n"
            f"• **Cash Reserves:** {fmt(metrics['currentCashUSD'])} supporting **{runway_str}** runway\n"
            f"• **2σ Anomalies Flagged:** {len(metrics['flagged2SigmaAnomalies'])} outlier transactions"
        )
    return {"reply": reply, "source": "deterministic-grounded-fallback", "metrics": metrics}


# ==============================================================================
# FASTAPI APPLICATION (FOR RENDER / UVICORN)
# ==============================================================================
if HAS_FASTAPI:
    app = FastAPI(title="TREND IQ — AI CFO Backend")
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    class OpeningCashPayload(BaseModel):
        openingCashUSD: float

    class BatchTxPayload(BaseModel):
        transactions: List[Dict[str, Any]]

    class ChatPayload(BaseModel):
        message: str
        simRevGrowthPct: float = 5.0
        simExpAdjPct: float = 0.0
        simCapexUSD: float = 0.0
        currency: str = "USD"
        history: List[Dict[str, str]] = []

    class AuthRequestOtpPayload(BaseModel):
        mode: str = "signin"
        email: str = ""
        identifier: str = ""
        fullName: str = ""
        baseUrl: str = ""

    class AuthVerifyOtpPayload(BaseModel):
        email: str = ""
        identifier: str = ""
        otp: str = ""
        magicToken: str = ""

    @app.get("/")
    def serve_frontend():
        html_path = resolve_frontend_file()
        if html_path.is_file():
            return FileResponse(str(html_path), media_type="text/html")
        return JSONResponse(status_code=404, content={"detail": "Frontend HTML file not found."})

    @app.get("/healthz")
    def health_check():
        return {"status": "ok", "service": "TREND IQ"}

    @app.post("/api/auth/request-otp")
    def api_request_otp(payload: AuthRequestOtpPayload):
        try:
            target_email = payload.email or payload.identifier
            return auth_request_otp(
                mode=payload.mode,
                email=target_email,
                full_name=payload.fullName,
                base_url=payload.baseUrl,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/api/auth/verify-otp")
    def api_verify_otp(payload: AuthVerifyOtpPayload):
        try:
            target_email = payload.email or payload.identifier
            return auth_verify_otp(
                email=target_email,
                otp=payload.otp,
                magic_token=payload.magicToken,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/api/auth/logout")
    def api_logout(authorization: Optional[str] = Header(default=None)):
        token = extract_bearer_token(authorization)
        return auth_logout(token)

    @app.get("/api/state")
    def api_get_state(authorization: Optional[str] = Header(default=None)):
        token = extract_bearer_token(authorization)
        return db_get_state(token)

    @app.post("/api/opening-cash")
    def api_set_opening_cash(payload: OpeningCashPayload, authorization: Optional[str] = Header(default=None)):
        token = extract_bearer_token(authorization)
        return db_set_opening_cash(payload.openingCashUSD, token)

    @app.post("/api/transactions/batch")
    def api_batch_transactions(payload: BatchTxPayload, authorization: Optional[str] = Header(default=None)):
        token = extract_bearer_token(authorization)
        return db_add_transactions(payload.transactions, token)

    @app.delete("/api/transactions/{tx_id}")
    def api_delete_transaction(tx_id: str, authorization: Optional[str] = Header(default=None)):
        token = extract_bearer_token(authorization)
        return db_delete_transaction(tx_id, token)

    @app.post("/api/reset")
    def api_reset(authorization: Optional[str] = Header(default=None)):
        token = extract_bearer_token(authorization)
        return db_reset_all(token)

    @app.post("/api/banks/chat")
    def api_banks_chat(payload: ChatPayload, authorization: Optional[str] = Header(default=None)):
        token = extract_bearer_token(authorization)
        return generate_banks_reply(
            user_message=payload.message,
            sim_rev_pct=payload.simRevGrowthPct,
            sim_exp_pct=payload.simExpAdjPct,
            sim_capex_usd=payload.simCapexUSD,
            currency=payload.currency,
            history=payload.history,
            token=token,
        )


# ==============================================================================
# BUILT-IN PYTHON SERVER FALLBACK (ZERO EXTERNAL DEPENDENCIES)
# ==============================================================================
class BuiltinTrendIQHandler(BaseHTTPRequestHandler):
    def _send_json(self, status_code: int, payload: dict):
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length", 0))
        if length <= 0:
            return {}
        return json.loads(self.rfile.read(length).decode("utf-8"))

    def do_OPTIONS(self):
        self._send_json(200, {"status": "ok"})

    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        token = extract_bearer_token(self.headers.get("Authorization"))
        if path in ("/", "/index.html"):
            html_path = resolve_frontend_file()
            if html_path.is_file():
                raw = html_path.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
            else:
                self._send_json(404, {"detail": "Frontend HTML file not found."})
        elif path == "/healthz":
            self._send_json(200, {"status": "ok"})
        elif path == "/api/state":
            self._send_json(200, db_get_state(token))
        else:
            self._send_json(404, {"detail": "Not found"})

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        token = extract_bearer_token(self.headers.get("Authorization"))
        body = self._read_json()
        try:
            if path == "/api/auth/request-otp":
                res = auth_request_otp(
                    mode=body.get("mode", "signin"),
                    email=body.get("email") or body.get("identifier", ""),
                    full_name=body.get("fullName", ""),
                    base_url=body.get("baseUrl", ""),
                )
                self._send_json(200, res)
            elif path == "/api/auth/verify-otp":
                res = auth_verify_otp(
                    email=body.get("email") or body.get("identifier", ""),
                    otp=body.get("otp", ""),
                    magic_token=body.get("magicToken", ""),
                )
                self._send_json(200, res)
            elif path == "/api/auth/logout":
                self._send_json(200, auth_logout(token))
            elif path == "/api/opening-cash":
                self._send_json(200, db_set_opening_cash(body.get("openingCashUSD", 0.0), token))
            elif path == "/api/transactions/batch":
                self._send_json(200, db_add_transactions(body.get("transactions", []), token))
            elif path == "/api/reset":
                self._send_json(200, db_reset_all(token))
            elif path == "/api/banks/chat":
                res = generate_banks_reply(
                    user_message=body.get("message", ""),
                    sim_rev_pct=float(body.get("simRevGrowthPct", 5.0)),
                    sim_exp_pct=float(body.get("simExpAdjPct", 0.0)),
                    sim_capex_usd=float(body.get("simCapexUSD", 0.0)),
                    currency=body.get("currency", "USD"),
                    history=body.get("history", []),
                    token=token,
                )
                self._send_json(200, res)
            else:
                self._send_json(404, {"detail": "Not found"})
        except ValueError as exc:
            self._send_json(400, {"detail": str(exc)})

    def do_DELETE(self):
        path = urllib.parse.urlparse(self.path).path
        token = extract_bearer_token(self.headers.get("Authorization"))
        if path.startswith("/api/transactions/"):
            tx_id = path.rsplit("/", 1)[-1]
            self._send_json(200, db_delete_transaction(tx_id, token))
        else:
            self._send_json(404, {"detail": "Not found"})


if __name__ == "__main__":
    port = int(os.getenv("PORT", "8000"))
    print(f"TREND IQ Server starting at http://localhost:{port} ...")
    print(f"Serving frontend: {resolve_frontend_file()}")
    if HAS_FASTAPI:
        import uvicorn

        uvicorn.run(app, host="0.0.0.0", port=port)
    else:
        server = ThreadingHTTPServer(("0.0.0.0", port), BuiltinTrendIQHandler)
        print(f"Running with Python built-in server on http://localhost:{port} (Press Ctrl+C to stop)")
        server.serve_forever()
