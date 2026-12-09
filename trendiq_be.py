"""
TREND IQ — Autonomous Financial Officer (Full-Stack Backend, Auth & Real AI Server)
-----------------------------------------------------------------------------------
Features:
1. Serves your frontend HTML file directly at http://localhost:8000/
2. Email & Mobile Sign Up / Sign In with 6-digit OTP & Verification Link support
3. Per-user isolated financial workspaces stored in pure-Python JSON (trend_iq_data.json)
4. Deterministic 2-Sigma (2σ) statistical anomaly detection
5. Real AI Copilot ("Banks") powered by Google Gemini API with grounded ledger context
"""

import os
import re
import json
import math
import time
import smtplib
import secrets
import urllib.request
import urllib.parse
import urllib.error
from email.message import EmailMessage
from datetime import datetime
from typing import List, Optional
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

try:
    from fastapi import FastAPI, HTTPException, Header
    from fastapi.middleware.cors import CORSMiddleware
    from fastapi.responses import FileResponse, HTMLResponse
    from pydantic import BaseModel
    HAS_FASTAPI = True
except ImportError:
    HAS_FASTAPI = False

# ---------------------------------------------------------------------------
# 1. APP & ENVIRONMENT CONFIGURATION
# ---------------------------------------------------------------------------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_PATH = os.getenv("DATA_PATH", os.path.join(BASE_DIR, "trend_iq_data.json"))
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite")

# Optional Live Email (SMTP) & SMS (Twilio / Fast2SMS) Credentials
SMTP_HOST = os.getenv("SMTP_HOST", "smtp.gmail.com").strip()
SMTP_PORT = int(os.getenv("SMTP_PORT", "465"))
SMTP_USER = os.getenv("SMTP_USER", "").strip()
SMTP_PASS = os.getenv("SMTP_PASS", "").strip()

TWILIO_ACCOUNT_SID = os.getenv("TWILIO_ACCOUNT_SID", "").strip()
TWILIO_AUTH_TOKEN = os.getenv("TWILIO_AUTH_TOKEN", "").strip()
TWILIO_FROM_NUMBER = os.getenv("TWILIO_FROM_NUMBER", "").strip()
FAST2SMS_API_KEY = os.getenv("FAST2SMS_API_KEY", "").strip()


def resolve_frontend_file() -> str:
    env_file = os.getenv("FRONTEND_FILE", "").strip()
    if env_file:
        if os.path.exists(env_file):
            return env_file
        joined = os.path.join(BASE_DIR, env_file)
        if os.path.exists(joined):
            return joined
    for candidate in ("trend_iq 6.html", "trend_iq_dashboard.html", "index.html"):
        full_path = os.path.join(BASE_DIR, candidate)
        if os.path.exists(full_path):
            return full_path
        if os.path.exists(candidate):
            return candidate
    return os.path.join(BASE_DIR, "trend_iq 6.html")


def get_gemini_api_key() -> str:
    key = os.getenv("GEMINI_API_KEY", "").strip()
    if key:
        return key
    for key_path in (os.path.join(BASE_DIR, "api_key.txt"), "api_key.txt"):
        if os.path.exists(key_path):
            with open(key_path, "r", encoding="utf-8") as f:
                return f.read().strip()
    return ""


# ---------------------------------------------------------------------------
# 2. PURE-PYTHON MULTI-USER JSON DATA STORE
# ---------------------------------------------------------------------------
def load_store() -> dict:
    if not os.path.exists(DATA_PATH):
        default_data = {
            "opening_cash_usd": 0.0,
            "transactions": [],
            "users": {},
            "sessions": {},
            "otp_challenges": {},
        }
        save_store(default_data)
        return default_data
    try:
        with open(DATA_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
            return {
                "opening_cash_usd": float(data.get("opening_cash_usd", 0.0)),
                "transactions": list(data.get("transactions", [])),
                "users": dict(data.get("users", {})),
                "sessions": dict(data.get("sessions", {})),
                "otp_challenges": dict(data.get("otp_challenges", {})),
            }
    except Exception:
        return {
            "opening_cash_usd": 0.0,
            "transactions": [],
            "users": {},
            "sessions": {},
            "otp_challenges": {},
        }


def save_store(data: dict) -> None:
    with open(DATA_PATH, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def get_user_from_token(store: dict, auth_header: Optional[str]) -> Optional[dict]:
    if not auth_header:
        return None
    token = auth_header.replace("Bearer ", "").strip()
    if not token:
        return None
    session = store.get("sessions", {}).get(token)
    if not session:
        return None
    user_id = session.get("user_id")
    return store.get("users", {}).get(user_id)


def get_workspace_bucket(store: dict, user: Optional[dict]) -> dict:
    """Returns the user's isolated financial workspace, or the default guest workspace."""
    if user:
        user.setdefault("workspace", {"opening_cash_usd": 0.0, "transactions": []})
        return user["workspace"]
    return store


load_store()


# ---------------------------------------------------------------------------
# 3. AUTHENTICATION & OTP / VERIFICATION LINK ENGINE (EMAIL + MOBILE)
# ---------------------------------------------------------------------------
def normalize_identifier(channel: str, identifier: str) -> str:
    raw = (identifier or "").strip()
    if channel == "email":
        return raw.lower()
    # Keep leading '+' and digits for mobile numbers
    cleaned = re.sub(r"[^\d+]", "", raw)
    if cleaned and not cleaned.startswith("+"):
        cleaned = "+91" + cleaned if len(cleaned) == 10 else "+" + cleaned
    return cleaned


def validate_identifier(channel: str, norm_id: str) -> Optional[str]:
    if channel == "email":
        if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", norm_id):
            return "Please enter a valid email address (e.g., founder@company.com)."
        return None
    if channel == "mobile":
        digits = re.sub(r"\D", "", norm_id)
        if len(digits) < 10 or len(digits) > 15:
            return "Please enter a valid mobile number with country code (e.g., +919876543210)."
        return None
    return "Unsupported verification channel. Choose 'email' or 'mobile'."


def mask_identifier(channel: str, norm_id: str) -> str:
    if channel == "email":
        parts = norm_id.split("@")
        name = parts[0]
        masked_name = (name[:2] + "***") if len(name) > 2 else (name[:1] + "***")
        return f"{masked_name}@{parts[1]}"
    if len(norm_id) >= 6:
        return f"{norm_id[:4]}****{norm_id[-2:]}"
    return norm_id


def dispatch_email_verification(to_email: str, otp_code: str, magic_token: str, full_name: str, base_url: str) -> bool:
    if not (SMTP_USER and SMTP_PASS):
        return False
    try:
        verify_link = f"{base_url.rstrip('/')}/?verify_token={magic_token}" if base_url else ""
        msg = EmailMessage()
        msg["Subject"] = f"{otp_code} is your TREND IQ Verification Code"
        msg["From"] = f"TREND IQ Security <{SMTP_USER}>"
        msg["To"] = to_email

        plain_body = (
            f"Hi {full_name or 'Founder'},\n\n"
            f"Your TREND IQ one-time verification code is: {otp_code}\n"
            f"This code expires in 5 minutes.\n"
        )
        if verify_link:
            plain_body += f"\nOr click this direct verification link to sign in:\n{verify_link}\n"

        html_body = f"""
        <div style="font-family:Inter,Arial,sans-serif;max-width:480px;margin:auto;padding:24px;border:1px solid #e2e8f0;border-radius:12px;">
          <h2 style="color:#1e3a8a;margin-top:0;">TREND IQ — Account Verification</h2>
          <p style="color:#334155;">Hi <strong>{full_name or 'Founder'}</strong>,</p>
          <p style="color:#334155;">Use the 6-digit verification code below to complete your sign in:</p>
          <div style="background:#f1f5f9;padding:16px;border-radius:10px;text-align:center;font-size:28px;font-weight:800;letter-spacing:6px;color:#0f172a;margin:16px 0;">
            {otp_code}
          </div>
          {f'<p style="text-align:center;margin:20px 0;"><a href="{verify_link}" style="background:#2563eb;color:#ffffff;padding:12px 22px;border-radius:8px;text-decoration:none;font-weight:600;">Verify Email & Sign In</a></p>' if verify_link else ''}
          <p style="color:#64748b;font-size:12px;">This verification code expires in 5 minutes. If you did not request this, safely ignore this email.</p>
        </div>
        """
        msg.set_content(plain_body)
        msg.add_alternative(html_body, subtype="html")

        with smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT, timeout=15) as server:
            server.login(SMTP_USER, SMTP_PASS)
            server.send_message(msg)
        return True
    except Exception as exc:
        print(f"[Auth Warning] SMTP delivery failed: {exc}")
        return False


def dispatch_sms_verification(to_mobile: str, otp_code: str) -> bool:
    # Option A: Twilio SMS
    if TWILIO_ACCOUNT_SID and TWILIO_AUTH_TOKEN and TWILIO_FROM_NUMBER:
        try:
            url = f"https://api.twilio.com/2010-04-01/Accounts/{TWILIO_ACCOUNT_SID}/Messages.json"
            payload = urllib.parse.urlencode({
                "To": to_mobile,
                "From": TWILIO_FROM_NUMBER,
                "Body": f"Your TREND IQ verification OTP is {otp_code}. Valid for 5 minutes.",
            }).encode("utf-8")
            import base64
            auth_b64 = base64.b64encode(f"{TWILIO_ACCOUNT_SID}:{TWILIO_AUTH_TOKEN}".encode("utf-8")).decode("utf-8")
            req = urllib.request.Request(
                url,
                data=payload,
                headers={"Authorization": f"Basic {auth_b64}"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                return 200 <= resp.status < 300
        except Exception as exc:
            print(f"[Auth Warning] Twilio SMS failed: {exc}")

    # Option B: Fast2SMS (India)
    if FAST2SMS_API_KEY:
        try:
            digits_10 = re.sub(r"\D", "", to_mobile)[-10:]
            payload = json.dumps({
                "route": "otp",
                "variables_values": otp_code,
                "numbers": digits_10,
            }).encode("utf-8")
            req = urllib.request.Request(
                "https://www.fast2sms.com/dev/bulkV2",
                data=payload,
                headers={
                    "authorization": FAST2SMS_API_KEY,
                    "Content-Type": "application/json",
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                return 200 <= resp.status < 300
        except Exception as exc:
            print(f"[Auth Warning] Fast2SMS failed: {exc}")

    return False


def auth_request_otp(
    mode: str,
    channel: str,
    identifier: str,
    full_name: str = "",
    base_url: str = "",
) -> dict:
    mode = (mode or "signin").strip().lower()
    channel = (channel or "email").strip().lower()
    norm_id = normalize_identifier(channel, identifier)

    err = validate_identifier(channel, norm_id)
    if err:
        raise ValueError(err)

    store = load_store()
    users = store.setdefault("users", {})
    existing_user = next(
        (u for u in users.values() if u.get(channel) == norm_id),
        None,
    )

    if mode == "signin" and not existing_user:
        raise ValueError(f"No account found for this {channel}. Please switch to Sign Up first.")
    if mode == "signup" and existing_user:
        raise ValueError(f"An account already exists for this {channel}. Please switch to Sign In.")

    otp_code = f"{secrets.randbelow(900000) + 100000}"
    magic_token = secrets.token_urlsafe(24)
    expires_at = time.time() + 300  # 5 minutes

    challenge_key = f"{channel}:{norm_id}"
    store.setdefault("otp_challenges", {})[challenge_key] = {
        "mode": mode,
        "channel": channel,
        "identifier": norm_id,
        "full_name": (full_name or "").strip(),
        "otp": otp_code,
        "magic_token": magic_token,
        "expires_at": expires_at,
    }
    save_store(store)

    sent_live = False
    if channel == "email":
        sent_live = dispatch_email_verification(
            norm_id,
            otp_code,
            magic_token,
            full_name or (existing_user.get("fullName") if existing_user else "Founder"),
            base_url,
        )
    elif channel == "mobile":
        sent_live = dispatch_sms_verification(norm_id, otp_code)

    response = {
        "status": "otp_sent",
        "channel": channel,
        "identifier": norm_id,
        "maskedTarget": mask_identifier(channel, norm_id),
        "expiresInSeconds": 300,
        "deliveryMode": ("live_email" if channel == "email" else "live_sms") if sent_live else "sandbox_preview",
        "magicToken": magic_token,
    }
    # When live SMTP / SMS credentials aren't configured yet, include sandbox OTP so testing never blocks
    if not sent_live:
        response["sandboxOtp"] = otp_code
    return response


def auth_verify_otp(
    channel: str,
    identifier: str = "",
    otp: str = "",
    magic_token: str = "",
) -> dict:
    store = load_store()
    challenges = store.setdefault("otp_challenges", {})
    now_ts = time.time()

    matched_key = None
    challenge = None

    if magic_token:
        for k, ch in challenges.items():
            if ch.get("magic_token") == magic_token.strip():
                matched_key = k
                challenge = ch
                break
        if not challenge:
            raise ValueError("Invalid or already used verification link.")
    else:
        channel = (channel or "email").strip().lower()
        norm_id = normalize_identifier(channel, identifier)
        matched_key = f"{channel}:{norm_id}"
        challenge = challenges.get(matched_key)
        if not challenge:
            raise ValueError("No active verification request found. Please request a new OTP.")
        if challenge.get("otp") != (otp or "").strip():
            raise ValueError("Incorrect 6-digit OTP code. Please check and try again.")

    if now_ts > float(challenge.get("expires_at", 0)):
        challenges.pop(matched_key, None)
        save_store(store)
        raise ValueError("This verification code has expired. Please request a new OTP.")

    ch_channel = challenge["channel"]
    ch_id = challenge["identifier"]
    users = store.setdefault("users", {})
    user = next((u for u in users.values() if u.get(ch_channel) == ch_id), None)

    if not user:
        user_id = f"usr_{secrets.token_hex(6)}"
        display_name = challenge.get("full_name") or (
            ch_id.split("@")[0].replace(".", " ").title() if ch_channel == "email" else f"Founder {ch_id[-4:]}"
        )
        user = {
            "id": user_id,
            "fullName": display_name,
            "email": ch_id if ch_channel == "email" else "",
            "mobile": ch_id if ch_channel == "mobile" else "",
            "verifiedChannel": ch_channel,
            "createdAt": datetime.utcnow().isoformat(),
            "workspace": {
                "opening_cash_usd": 0.0,
                "transactions": [],
            },
        }
        users[user_id] = user
    else:
        if challenge.get("full_name") and not user.get("fullName"):
            user["fullName"] = challenge["full_name"]

    # Consume OTP challenge and create session token
    challenges.pop(matched_key, None)
    session_token = secrets.token_hex(24)
    store.setdefault("sessions", {})[session_token] = {
        "user_id": user["id"],
        "created_at": datetime.utcnow().isoformat(),
    }
    save_store(store)

    return {
        "status": "authenticated",
        "token": session_token,
        "user": {
            "id": user["id"],
            "fullName": user["fullName"],
            "email": user.get("email", ""),
            "mobile": user.get("mobile", ""),
            "verifiedChannel": user.get("verifiedChannel", ch_channel),
        },
    }


def auth_logout(auth_header: Optional[str]) -> dict:
    if auth_header:
        token = auth_header.replace("Bearer ", "").strip()
        store = load_store()
        if token in store.get("sessions", {}):
            store["sessions"].pop(token, None)
            save_store(store)
    return {"status": "logged_out"}


# ---------------------------------------------------------------------------
# 4. DETERMINISTIC ANALYTICS & 2-SIGMA ANOMALY ENGINE
# ---------------------------------------------------------------------------
def compute_grounded_analytics(
    rev_growth_pct: float = 5.0,
    exp_adj_pct: float = 0.0,
    capex_usd: float = 0.0,
    auth_header: Optional[str] = None,
) -> dict:
    """Computes exact financial ratios, 2-sigma anomalies, and runway from active workspace."""
    store = load_store()
    user = get_user_from_token(store, auth_header)
    bucket = get_workspace_bucket(store, user)

    opening_cash = float(bucket.get("opening_cash_usd", 0.0))
    rows = sorted(
        bucket.get("transactions", []),
        key=lambda r: r.get("date", ""),
        reverse=True,
    )

    total_rev = 0.0
    total_exp = 0.0
    months_seen = set()
    cat_expenses = {}
    cat_totals = {}

    for tx in rows:
        ym = (tx.get("date") or "2026-01-01")[:7]
        months_seen.add(ym)
        amt = float(tx.get("amount_usd", tx.get("amountUSD", 0.0)))
        if tx.get("type") == "Revenue":
            total_rev += amt
        else:
            total_exp += amt
            cat = tx.get("category", "Office & Operations")
            cat_expenses.setdefault(cat, []).append(amt)
            cat_totals[cat] = cat_totals.get(cat, 0.0) + amt

    cat_stats = {}
    for cat, vals in cat_expenses.items():
        mean_val = sum(vals) / len(vals)
        variance = sum((v - mean_val) ** 2 for v in vals) / len(vals)
        std_val = math.sqrt(variance)
        cat_stats[cat] = (mean_val, std_val)

    anomalies = []
    enriched_txs = []
    for tx in rows:
        amt = float(tx.get("amount_usd", tx.get("amountUSD", 0.0)))
        is_anomaly = False
        z_score = 0.0
        cat = tx.get("category", "Office & Operations")
        if tx.get("type") == "Expense" and cat in cat_stats:
            mean_val, std_val = cat_stats[cat]
            if std_val > 0:
                z_score = (amt - mean_val) / std_val
                if z_score > 2.0:
                    is_anomaly = True
                    anomalies.append({
                        "date": tx.get("date", ""),
                        "description": tx.get("description", ""),
                        "category": cat,
                        "amountUSD": round(amt, 2),
                        "zScore": round(z_score, 2),
                    })
        enriched_txs.append({
            "id": tx.get("id", ""),
            "date": tx.get("date", ""),
            "description": tx.get("description", ""),
            "category": cat,
            "type": tx.get("type", "Expense"),
            "amountUSD": amt,
            "autoTagged": bool(tx.get("auto_tagged", tx.get("autoTagged", False))),
            "isAnomaly": is_anomaly,
            "zScore": round(z_score, 2),
        })

    month_count = max(1, len(months_seen))
    net_profit = total_rev - total_exp
    current_cash = opening_cash + net_profit
    avg_monthly_rev = total_rev / month_count if rows else 0.0
    avg_monthly_burn = total_exp / month_count if rows else 0.0
    net_margin_pct = (net_profit / total_rev * 100.0) if total_rev > 0 else 0.0

    cash_sim = current_cash
    runway_months = 0.0
    if rows or opening_cash > 0:
        for m in range(1, 61):
            proj_rev = avg_monthly_rev * ((1 + rev_growth_pct / 100.0) ** m)
            proj_exp = (avg_monthly_burn * (1 + exp_adj_pct / 100.0) * (1.004 ** m)) + capex_usd
            prev_cash = cash_sim
            cash_sim += (proj_rev - proj_exp)
            if cash_sim <= 0:
                if prev_cash > 0 and (prev_cash - cash_sim) > 0:
                    runway_months = (m - 1) + (prev_cash / (prev_cash - cash_sim))
                else:
                    runway_months = 0.0
                break
        else:
            runway_months = 60.0

    return {
        "user": {
            "id": user["id"],
            "fullName": user["fullName"],
            "email": user.get("email", ""),
            "mobile": user.get("mobile", ""),
            "verifiedChannel": user.get("verifiedChannel", "email"),
        } if user else None,
        "openingCashUSD": round(opening_cash, 2),
        "totalRevenueUSD": round(total_rev, 2),
        "totalExpensesUSD": round(total_exp, 2),
        "netProfitUSD": round(net_profit, 2),
        "netMarginPct": round(net_margin_pct, 2),
        "currentCashUSD": round(current_cash, 2),
        "avgMonthlyRevenueUSD": round(avg_monthly_rev, 2),
        "avgMonthlyBurnUSD": round(avg_monthly_burn, 2),
        "simulatedRunwayMonths": round(runway_months, 1),
        "categoryTotalsUSD": {k: round(v, 2) for k, v in cat_totals.items()},
        "anomalies": anomalies,
        "transactions": enriched_txs,
    }


# ---------------------------------------------------------------------------
# 5. WORKSPACE STORAGE & REAL AI ("BANKS") HANDLERS
# ---------------------------------------------------------------------------
def db_update_opening_cash(opening_cash_usd: float, auth_header: Optional[str] = None) -> dict:
    store = load_store()
    user = get_user_from_token(store, auth_header)
    bucket = get_workspace_bucket(store, user)
    bucket["opening_cash_usd"] = max(0.0, float(opening_cash_usd))
    save_store(store)
    return {"status": "ok", "openingCashUSD": bucket["opening_cash_usd"]}


def db_add_transactions_batch(transactions: List[dict], auth_header: Optional[str] = None) -> dict:
    store = load_store()
    user = get_user_from_token(store, auth_header)
    bucket = get_workspace_bucket(store, user)
    existing_map = {t["id"]: t for t in bucket["transactions"] if "id" in t}
    now_iso = datetime.utcnow().isoformat()
    for tx in transactions:
        tx_id = tx.get("id") or f"tx_{os.urandom(4).hex()}"
        existing_map[tx_id] = {
            "id": tx_id,
            "date": tx.get("date", datetime.utcnow().strftime("%Y-%m-%d")),
            "description": tx.get("description", "Manual Entry"),
            "category": tx.get("category", "Office & Operations"),
            "type": tx.get("type", "Expense"),
            "amount_usd": abs(float(tx.get("amountUSD", tx.get("amount_usd", 0.0)))),
            "auto_tagged": bool(tx.get("autoTagged", tx.get("auto_tagged", False))),
            "created_at": now_iso,
        }
    bucket["transactions"] = list(existing_map.values())
    save_store(store)
    return {"status": "ok", "inserted": len(transactions)}


def db_edit_transaction(tx_id: str, tx: dict, auth_header: Optional[str] = None) -> bool:
    store = load_store()
    user = get_user_from_token(store, auth_header)
    bucket = get_workspace_bucket(store, user)
    updated = False
    for item in bucket["transactions"]:
        if item.get("id") == tx_id:
            item["date"] = tx.get("date", item.get("date"))
            item["description"] = tx.get("description", item.get("description"))
            item["category"] = tx.get("category", item.get("category"))
            item["type"] = tx.get("type", item.get("type"))
            item["amount_usd"] = abs(float(tx.get("amountUSD", item.get("amount_usd", 0.0))))
            item["auto_tagged"] = bool(tx.get("autoTagged", item.get("auto_tagged", False)))
            updated = True
            break
    if updated:
        save_store(store)
    return updated


def db_delete_transaction(tx_id: str, auth_header: Optional[str] = None) -> dict:
    store = load_store()
    user = get_user_from_token(store, auth_header)
    bucket = get_workspace_bucket(store, user)
    bucket["transactions"] = [t for t in bucket["transactions"] if t.get("id") != tx_id]
    save_store(store)
    return {"status": "ok", "deleted": tx_id}


def db_reset_all_data(auth_header: Optional[str] = None) -> dict:
    store = load_store()
    user = get_user_from_token(store, auth_header)
    bucket = get_workspace_bucket(store, user)
    bucket["opening_cash_usd"] = 0.0
    bucket["transactions"] = []
    save_store(store)
    return {"status": "ok", "message": "Workspace reset to zero state"}


def generate_banks_reply(
    message: str,
    sim_rev_growth_pct: float = 5.0,
    sim_exp_adj_pct: float = 0.0,
    sim_capex_usd: float = 0.0,
    currency: str = "USD",
    history: Optional[List[dict]] = None,
    auth_header: Optional[str] = None,
) -> dict:
    metrics = compute_grounded_analytics(
        rev_growth_pct=sim_rev_growth_pct,
        exp_adj_pct=sim_exp_adj_pct,
        capex_usd=sim_capex_usd,
        auth_header=auth_header,
    )
    api_key = get_gemini_api_key()
    if not api_key:
        return {
            "reply": (
                "Banks is connected to your Python server, but <strong>GEMINI_API_KEY</strong> is not set yet. "
                f"(Verified Cash Balance: ${metrics['currentCashUSD']:,.2f} | Runway: {metrics['simulatedRunwayMonths']} months)"
            )
        }

    founder_name = metrics["user"]["fullName"] if metrics.get("user") else "Founder"
    system_instruction = (
        "You are Banks, the Autonomous AI Chief Financial Officer (CFO) inside TREND IQ. "
        f"You are advising {founder_name} in a friendly, sharp, executive tone. "
        "If the user greets you casually (like 'yo' or 'hi'), greet them back briefly by name as Banks and offer a quick, specific insight from their verified numbers. "
        "CRITICAL RULE: Never invent numbers. Base every financial figure strictly on the verified ledger metrics JSON below. "
        f"Active display currency preference: {currency} (1 USD = 83 INR if converting).\n\n"
        f"VERIFIED LEDGER METRICS:\n{json.dumps(metrics, indent=2)}"
    )

    contents = []
    for turn in (history or [])[-8:]:
        role = "model" if turn.get("role") == "agent" else "user"
        text = str(turn.get("text", "")).strip()
        if text:
            contents.append({"role": role, "parts": [{"text": text}]})
    contents.append({"role": "user", "parts": [{"text": message}]})

    body = {
        "systemInstruction": {"parts": [{"text": system_instruction}]},
        "contents": contents,
        "generationConfig": {"temperature": 0.35, "maxOutputTokens": 650},
    }

    models_to_try = [
        GEMINI_MODEL,
        "gemini-3.5-flash-lite",
        "gemini-3.5-flash",
        "gemini-3.8-flash",
        "gemini-flash-latest",
    ]
    last_error = ""

    def try_call_model(model_name: str):
        clean_name = model_name.replace("models/", "")
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{clean_name}:generateContent"
        http_req = urllib.request.Request(
            url,
            data=json.dumps(body).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "x-goog-api-key": api_key,
            },
            method="POST",
        )
        with urllib.request.urlopen(http_req, timeout=25) as resp:
            result = json.loads(resp.read().decode("utf-8"))
            reply_text = result["candidates"][0]["content"]["parts"][0]["text"]
            return {"reply": reply_text, "groundedMetrics": metrics, "model": clean_name}

    for model_name in dict.fromkeys(models_to_try):
        try:
            return try_call_model(model_name)
        except urllib.error.HTTPError as e:
            last_error = e.read().decode("utf-8", errors="ignore")
            if e.code in (400, 401, 403):
                raise RuntimeError(f"Gemini API rejected request: {last_error}")
        except Exception as exc:
            last_error = str(exc)

    raise RuntimeError(f"Gemini API rejected request: {last_error}")


# ---------------------------------------------------------------------------
# 6. FASTAPI ROUTES (FOR PRODUCTION DEPLOYMENT ON RENDER)
# ---------------------------------------------------------------------------
if HAS_FASTAPI:
    app = FastAPI(title="TREND IQ — Autonomous Financial Officer API", version="2.0.0")
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    class OtpRequestIn(BaseModel):
        mode: str = "signin"
        channel: str = "email"
        identifier: str
        fullName: Optional[str] = ""
        baseUrl: Optional[str] = ""

    class OtpVerifyIn(BaseModel):
        channel: str = "email"
        identifier: Optional[str] = ""
        otp: Optional[str] = ""
        magicToken: Optional[str] = ""

    class TransactionIn(BaseModel):
        id: Optional[str] = None
        date: str
        description: str
        category: str
        type: str
        amountUSD: float
        autoTagged: bool = False

    class BatchTransactionsIn(BaseModel):
        transactions: List[TransactionIn]

    class OpeningCashIn(BaseModel):
        openingCashUSD: float

    class ChatRequest(BaseModel):
        message: str
        simRevGrowthPct: float = 5.0
        simExpAdjPct: float = 0.0
        simCapexUSD: float = 0.0
        currency: str = "USD"
        history: Optional[List[dict]] = None

    @app.get("/", response_class=HTMLResponse)
    def serve_frontend():
        html_path = resolve_frontend_file()
        if os.path.exists(html_path):
            return FileResponse(html_path)
        return HTMLResponse("<h3>TREND IQ Backend is running!</h3>")

    # Auth Endpoints
    @app.post("/api/auth/request-otp")
    def request_otp(payload: OtpRequestIn):
        try:
            return auth_request_otp(
                payload.mode,
                payload.channel,
                payload.identifier,
                payload.fullName or "",
                payload.baseUrl or "",
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/api/auth/verify-otp")
    def verify_otp(payload: OtpVerifyIn):
        try:
            return auth_verify_otp(
                payload.channel,
                payload.identifier or "",
                payload.otp or "",
                payload.magicToken or "",
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.get("/api/auth/me")
    def get_current_user(authorization: Optional[str] = Header(default=None)):
        store = load_store()
        user = get_user_from_token(store, authorization)
        if not user:
            return {"authenticated": False, "user": None}
        return {
            "authenticated": True,
            "user": {
                "id": user["id"],
                "fullName": user["fullName"],
                "email": user.get("email", ""),
                "mobile": user.get("mobile", ""),
                "verifiedChannel": user.get("verifiedChannel", "email"),
            },
        }

    @app.post("/api/auth/logout")
    def logout_user(authorization: Optional[str] = Header(default=None)):
        return auth_logout(authorization)

    # Workspace & Ledger Endpoints
    @app.get("/api/state")
    def get_workspace_state(authorization: Optional[str] = Header(default=None)):
        return compute_grounded_analytics(auth_header=authorization)

    @app.post("/api/opening-cash")
    def update_opening_cash(payload: OpeningCashIn, authorization: Optional[str] = Header(default=None)):
        return db_update_opening_cash(payload.openingCashUSD, auth_header=authorization)

    @app.post("/api/transactions/batch")
    def add_transactions_batch(payload: BatchTransactionsIn, authorization: Optional[str] = Header(default=None)):
        return db_add_transactions_batch([t.dict() for t in payload.transactions], auth_header=authorization)

    @app.put("/api/transactions/{tx_id}")
    def edit_transaction(tx_id: str, payload: TransactionIn, authorization: Optional[str] = Header(default=None)):
        if not db_edit_transaction(tx_id, payload.dict(), auth_header=authorization):
            raise HTTPException(status_code=404, detail="Transaction not found")
        return {"status": "ok", "id": tx_id}

    @app.delete("/api/transactions/{tx_id}")
    def delete_transaction(tx_id: str, authorization: Optional[str] = Header(default=None)):
        return db_delete_transaction(tx_id, auth_header=authorization)

    @app.post("/api/reset")
    def reset_all_data(authorization: Optional[str] = Header(default=None)):
        return db_reset_all_data(auth_header=authorization)

    @app.post("/api/banks/chat")
    def chat_with_banks(req: ChatRequest, authorization: Optional[str] = Header(default=None)):
        try:
            return generate_banks_reply(
                req.message,
                req.simRevGrowthPct,
                req.simExpAdjPct,
                req.simCapexUSD,
                req.currency,
                req.history,
                auth_header=authorization,
            )
        except Exception as exc:
            raise HTTPException(status_code=500, detail=str(exc))


# ---------------------------------------------------------------------------
# 7. ZERO-DEPENDENCY BUILT-IN SERVER (RUNS VIA VS CODE PLAY BUTTON)
# ---------------------------------------------------------------------------
class BuiltinTrendIQHandler(BaseHTTPRequestHandler):
    def _send_json(self, status_code: int, payload: dict):
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length", 0))
        if length <= 0:
            return {}
        return json.loads(self.rfile.read(length).decode("utf-8"))

    def do_GET(self):
        path = urlparse(self.path).path
        auth_header = self.headers.get("Authorization")
        if path == "/":
            html_path = resolve_frontend_file()
            if os.path.exists(html_path):
                with open(html_path, "rb") as f:
                    content = f.read()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(content)))
                self.end_headers()
                self.wfile.write(content)
            else:
                self._send_json(404, {"error": f"Frontend file '{html_path}' not found"})
        elif path == "/api/auth/me":
            store = load_store()
            user = get_user_from_token(store, auth_header)
            if not user:
                self._send_json(200, {"authenticated": False, "user": None})
            else:
                self._send_json(200, {
                    "authenticated": True,
                    "user": {
                        "id": user["id"],
                        "fullName": user["fullName"],
                        "email": user.get("email", ""),
                        "mobile": user.get("mobile", ""),
                        "verifiedChannel": user.get("verifiedChannel", "email"),
                    },
                })
        elif path == "/api/state":
            self._send_json(200, compute_grounded_analytics(auth_header=auth_header))
        else:
            self._send_json(404, {"error": "Not found"})

    def do_POST(self):
        path = urlparse(self.path).path
        auth_header = self.headers.get("Authorization")
        body = self._read_json()

        if path == "/api/auth/request-otp":
            try:
                res = auth_request_otp(
                    body.get("mode", "signin"),
                    body.get("channel", "email"),
                    body.get("identifier", ""),
                    body.get("fullName", ""),
                    body.get("baseUrl", ""),
                )
                self._send_json(200, res)
            except ValueError as exc:
                self._send_json(400, {"detail": str(exc)})
        elif path == "/api/auth/verify-otp":
            try:
                res = auth_verify_otp(
                    body.get("channel", "email"),
                    body.get("identifier", ""),
                    body.get("otp", ""),
                    body.get("magicToken", ""),
                )
                self._send_json(200, res)
            except ValueError as exc:
                self._send_json(400, {"detail": str(exc)})
        elif path == "/api/auth/logout":
            self._send_json(200, auth_logout(auth_header))
        elif path == "/api/opening-cash":
            self._send_json(200, db_update_opening_cash(body.get("openingCashUSD", 0.0), auth_header=auth_header))
        elif path == "/api/transactions/batch":
            self._send_json(200, db_add_transactions_batch(body.get("transactions", []), auth_header=auth_header))
        elif path == "/api/reset":
            self._send_json(200, db_reset_all_data(auth_header=auth_header))
        elif path == "/api/banks/chat":
            try:
                res = generate_banks_reply(
                    body.get("message", ""),
                    float(body.get("simRevGrowthPct", 5.0)),
                    float(body.get("simExpAdjPct", 0.0)),
                    float(body.get("simCapexUSD", 0.0)),
                    body.get("currency", "USD"),
                    body.get("history", []),
                    auth_header=auth_header,
                )
                self._send_json(200, res)
            except Exception as exc:
                self._send_json(500, {"detail": str(exc)})
        else:
            self._send_json(404, {"error": "Not found"})

    def do_PUT(self):
        path = urlparse(self.path).path
        auth_header = self.headers.get("Authorization")
        if path.startswith("/api/transactions/"):
            tx_id = path.split("/")[-1]
            body = self._read_json()
            if db_edit_transaction(tx_id, body, auth_header=auth_header):
                self._send_json(200, {"status": "ok", "id": tx_id})
            else:
                self._send_json(404, {"detail": "Transaction not found"})

    def do_DELETE(self):
        path = urlparse(self.path).path
        auth_header = self.headers.get("Authorization")
        if path.startswith("/api/transactions/"):
            tx_id = path.split("/")[-1]
            self._send_json(200, db_delete_transaction(tx_id, auth_header=auth_header))


if __name__ == "__main__":
    print("TREND IQ Server starting at http://localhost:8000 ...")
    print(f"Serving frontend: {resolve_frontend_file()}")
    if HAS_FASTAPI:
        import uvicorn
        uvicorn.run(app, host="127.0.0.1", port=8000)
    else:
        server = ThreadingHTTPServer(("127.0.0.1", 8000), BuiltinTrendIQHandler)
        print("Running with Python built-in server on http://localhost:8000 (Press Ctrl+C to stop)")
        server.serve_forever()
