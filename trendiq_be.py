# ... existing code ...
# Optional Live Email (SMTP / Brevo) & SMS (Twilio / Fast2SMS) Credentials
SMTP_HOST = os.getenv("SMTP_HOST", "smtp.gmail.com").strip()
SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
SMTP_USER = os.getenv("SMTP_USER", "").strip()
SMTP_PASS = os.getenv("SMTP_PASS", "").replace(" ", "").strip()
BREVO_API_KEY = os.getenv("BREVO_API_KEY", "").strip()

TWILIO_ACCOUNT_SID = os.getenv("TWILIO_ACCOUNT_SID", "").strip()
TWILIO_AUTH_TOKEN = os.getenv("TWILIO_AUTH_TOKEN", "").strip()
TWILIO_FROM_NUMBER = os.getenv("TWILIO_FROM_NUMBER", "").strip()
FAST2SMS_API_KEY = os.getenv("FAST2SMS_API_KEY", "").strip()
ALLOW_SANDBOX_OTP = os.getenv("ALLOW_SANDBOX_OTP", "false").strip().lower() == "true"
# ... existing code ...
def dispatch_email_verification(to_email: str, otp_code: str, magic_token: str, full_name: str, base_url: str) -> tuple[bool, str]:
    verify_link = f"{base_url.rstrip('/')}/?verify_token={magic_token}" if base_url else ""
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

    # Option 1: Brevo HTTP Email API (works over HTTPS port 443, never blocked by cloud hosts)
    if BREVO_API_KEY and SMTP_USER:
        try:
            payload = json.dumps({
                "sender": {"name": "TREND IQ Security", "email": SMTP_USER},
                "to": [{"email": to_email, "name": full_name or "Founder"}],
                "subject": f"{otp_code} is your TREND IQ Verification Code",
                "htmlContent": html_body,
            }).encode("utf-8")
            req = urllib.request.Request(
                "https://api.brevo.com/v3/smtp/email",
                data=payload,
                headers={
                    "api-key": BREVO_API_KEY,
                    "Content-Type": "application/json",
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                if 200 <= resp.status < 300:
                    return True, ""
        except Exception as exc:
            print(f"[Auth Warning] Brevo API failed: {exc}")

    # Option 2: Gmail / Standard SMTP (tries STARTTLS on 587 first, then SSL on 465)
    if not (SMTP_USER and SMTP_PASS):
        return False, "Email delivery is not configured yet. Add SMTP_USER and SMTP_PASS (Gmail App Password) in Render Environment Variables."

    plain_body = (
        f"Hi {full_name or 'Founder'},\n\n"
        f"Your TREND IQ one-time verification code is: {otp_code}\n"
        f"This code expires in 5 minutes.\n"
    )
    if verify_link:
        plain_body += f"\nOr click this direct verification link to sign in:\n{verify_link}\n"

    msg = EmailMessage()
    msg["Subject"] = f"{otp_code} is your TREND IQ Verification Code"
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

    return False, f"Gmail SMTP error: {last_err}. Make sure you used a 16-character Google App Password."


def dispatch_sms_verification(to_mobile: str, otp_code: str) -> tuple[bool, str]:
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
                if 200 <= resp.status < 300:
                    return True, ""
        except Exception as exc:
            return False, f"Twilio SMS error: {exc}"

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
                if 200 <= resp.status < 300:
                    return True, ""
        except Exception as exc:
            return False, f"Fast2SMS error: {exc}"

    return False, "Mobile SMS gateway is not configured yet. Add FAST2SMS_API_KEY or TWILIO credentials in Render, or verify using Email Address."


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

    sent_live = False
    delivery_err = ""
    if channel == "email":
        sent_live, delivery_err = dispatch_email_verification(
            norm_id,
            otp_code,
            magic_token,
            full_name or (existing_user.get("fullName") if existing_user else "Founder"),
            base_url,
        )
    elif channel == "mobile":
        sent_live, delivery_err = dispatch_sms_verification(norm_id, otp_code)

    if not sent_live and not ALLOW_SANDBOX_OTP:
        raise ValueError(delivery_err)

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

    response = {
        "status": "otp_sent",
        "channel": channel,
        "identifier": norm_id,
        "maskedTarget": mask_identifier(channel, norm_id),
        "expiresInSeconds": 300,
        "deliveryMode": ("live_email" if channel == "email" else "live_sms") if sent_live else "sandbox_preview",
    }
    if not sent_live and ALLOW_SANDBOX_OTP:
        response["sandboxOtp"] = otp_code
    return response
# ... existing code ...
