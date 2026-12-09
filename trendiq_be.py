"""
TREND IQ — Autonomous Financial Officer (Full-Stack Backend & Real AI Server)
-----------------------------------------------------------------------------
Features:
1. Serves your frontend HTML file directly at http://localhost:8000/
2. Pure-Python JSON persistence (trend_iq_data.json) — zero blocked DLLs
3. Deterministic 2-Sigma (2σ) statistical anomaly detection
4. Real AI Copilot ("Banks") powered by Google Gemini API with grounded ledger context
"""

import os
import json
import math
import urllib.request
import urllib.error
from datetime import datetime
from typing import List, Optional
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

try:
    from fastapi import FastAPI, HTTPException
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
# 2. PURE-PYTHON JSON DATA STORE (Zero-DLL / Windows App Control Safe)
# ---------------------------------------------------------------------------
def load_store() -> dict:
    if not os.path.exists(DATA_PATH):
        default_data = {"opening_cash_usd": 0.0, "transactions": []}
        save_store(default_data)
        return default_data
    try:
        with open(DATA_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
            return {
                "opening_cash_usd": float(data.get("opening_cash_usd", 0.0)),
                "transactions": list(data.get("transactions", [])),
            }
    except Exception:
        return {"opening_cash_usd": 0.0, "transactions": []}


def save_store(data: dict) -> None:
    with open(DATA_PATH, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


load_store()


# ---------------------------------------------------------------------------
# 3. DETERMINISTIC ANALYTICS & 2-SIGMA ANOMALY ENGINE
# ---------------------------------------------------------------------------
def compute_grounded_analytics(
    rev_growth_pct: float = 5.0,
    exp_adj_pct: float = 0.0,
    capex_usd: float = 0.0
) -> dict:
    """Computes exact financial ratios, 2-sigma anomalies, and runway from store."""
    store = load_store()
    opening_cash = float(store.get("opening_cash_usd", 0.0))
    rows = sorted(
        store.get("transactions", []),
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

    # 2-Sigma statistical outlier detection per category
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

    # Month-by-month runway simulation (up to 60 months)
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
# 4. SHARED STORAGE & REAL AI ("BANKS") HANDLERS
# ---------------------------------------------------------------------------
def db_update_opening_cash(opening_cash_usd: float) -> dict:
    store = load_store()
    store["opening_cash_usd"] = max(0.0, float(opening_cash_usd))
    save_store(store)
    return {"status": "ok", "openingCashUSD": store["opening_cash_usd"]}


def db_add_transactions_batch(transactions: List[dict]) -> dict:
    store = load_store()
    existing_map = {t["id"]: t for t in store["transactions"] if "id" in t}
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
    store["transactions"] = list(existing_map.values())
    save_store(store)
    return {"status": "ok", "inserted": len(transactions)}


def db_edit_transaction(tx_id: str, tx: dict) -> bool:
    store = load_store()
    updated = False
    for item in store["transactions"]:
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


def db_delete_transaction(tx_id: str) -> dict:
    store = load_store()
    store["transactions"] = [t for t in store["transactions"] if t.get("id") != tx_id]
    save_store(store)
    return {"status": "ok", "deleted": tx_id}


def db_reset_all_data() -> dict:
    save_store({"opening_cash_usd": 0.0, "transactions": []})
    return {"status": "ok", "message": "Workspace reset to zero state"}


def generate_banks_reply(
    message: str,
    sim_rev_growth_pct: float = 5.0,
    sim_exp_adj_pct: float = 0.0,
    sim_capex_usd: float = 0.0,
    currency: str = "USD",
    history: Optional[List[dict]] = None,
) -> dict:
    metrics = compute_grounded_analytics(
        rev_growth_pct=sim_rev_growth_pct,
        exp_adj_pct=sim_exp_adj_pct,
        capex_usd=sim_capex_usd,
    )
    api_key = get_gemini_api_key()
    if not api_key:
        return {
            "reply": (
                "Banks is connected to your Python server, but <strong>GEMINI_API_KEY</strong> is not set yet. "
                "Create a file named <code>api_key.txt</code> in your project folder containing your Gemini API key, "
                "or set <code>$env:GEMINI_API_KEY</code> in PowerShell. "
                f"(Verified Cash Balance: ${metrics['currentCashUSD']:,.2f} | Runway: {metrics['simulatedRunwayMonths']} months)"
            )
        }

    system_instruction = (
        "You are Banks, the Autonomous AI Chief Financial Officer (CFO) inside TREND IQ. "
        "You advise startup founders and small business owners in a friendly, sharp, executive tone. "
        "If the user greets you casually (like 'yo' or 'hi'), greet them back briefly as Banks and offer a quick, specific insight from their verified numbers. "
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

    # Auto-discover any available generateContent model on this API key if all defaults 404
    try:
        list_req = urllib.request.Request(
            "https://generativelanguage.googleapis.com/v1beta/models",
            headers={"x-goog-api-key": api_key},
            method="GET",
        )
        with urllib.request.urlopen(list_req, timeout=15) as resp:
            models_data = json.loads(resp.read().decode("utf-8")).get("models", [])
            valid_models = [
                m["name"] for m in models_data
                if "generateContent" in m.get("supportedGenerationMethods", [])
            ]
            flash_models = [m for m in valid_models if "flash" in m.lower()]
            for candidate in (flash_models + valid_models)[:3]:
                try:
                    return try_call_model(candidate)
                except Exception:
                    continue
    except Exception:
        pass

    raise RuntimeError(f"Gemini API rejected request: {last_error}")


# ---------------------------------------------------------------------------
# 5. FASTAPI ROUTES (FOR PRODUCTION DEPLOYMENT)
# ---------------------------------------------------------------------------
if HAS_FASTAPI:
    app = FastAPI(title="TREND IQ — Autonomous Financial Officer API", version="1.0.0")
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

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

    @app.get("/api/state")
    def get_workspace_state():
        return compute_grounded_analytics()

    @app.post("/api/opening-cash")
    def update_opening_cash(payload: OpeningCashIn):
        return db_update_opening_cash(payload.openingCashUSD)

    @app.post("/api/transactions/batch")
    def add_transactions_batch(payload: BatchTransactionsIn):
        return db_add_transactions_batch([t.dict() for t in payload.transactions])

    @app.put("/api/transactions/{tx_id}")
    def edit_transaction(tx_id: str, payload: TransactionIn):
        if not db_edit_transaction(tx_id, payload.dict()):
            raise HTTPException(status_code=404, detail="Transaction not found")
        return {"status": "ok", "id": tx_id}

    @app.delete("/api/transactions/{tx_id}")
    def delete_transaction(tx_id: str):
        return db_delete_transaction(tx_id)

    @app.post("/api/reset")
    def reset_all_data():
        return db_reset_all_data()

    @app.post("/api/banks/chat")
    def chat_with_banks(req: ChatRequest):
        try:
            return generate_banks_reply(
                req.message,
                req.simRevGrowthPct,
                req.simExpAdjPct,
                req.simCapexUSD,
                req.currency,
                req.history,
            )
        except Exception as exc:
            raise HTTPException(status_code=500, detail=str(exc))


# ---------------------------------------------------------------------------
# 6. ZERO-DEPENDENCY BUILT-IN SERVER (RUNS VIA VS CODE PLAY BUTTON)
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
        elif path == "/api/state":
            self._send_json(200, compute_grounded_analytics())
        else:
            self._send_json(404, {"error": "Not found"})

    def do_POST(self):
        path = urlparse(self.path).path
        body = self._read_json()
        if path == "/api/opening-cash":
            self._send_json(200, db_update_opening_cash(body.get("openingCashUSD", 0.0)))
        elif path == "/api/transactions/batch":
            self._send_json(200, db_add_transactions_batch(body.get("transactions", [])))
        elif path == "/api/reset":
            self._send_json(200, db_reset_all_data())
        elif path == "/api/banks/chat":
            try:
                res = generate_banks_reply(
                    body.get("message", ""),
                    float(body.get("simRevGrowthPct", 5.0)),
                    float(body.get("simExpAdjPct", 0.0)),
                    float(body.get("simCapexUSD", 0.0)),
                    body.get("currency", "USD"),
                    body.get("history", []),
                )
                self._send_json(200, res)
            except Exception as exc:
                self._send_json(500, {"detail": str(exc)})
        else:
            self._send_json(404, {"error": "Not found"})

    def do_PUT(self):
        path = urlparse(self.path).path
        if path.startswith("/api/transactions/"):
            tx_id = path.split("/")[-1]
            body = self._read_json()
            if db_edit_transaction(tx_id, body):
                self._send_json(200, {"status": "ok", "id": tx_id})
            else:
                self._send_json(404, {"detail": "Transaction not found"})

    def do_DELETE(self):
        path = urlparse(self.path).path
        if path.startswith("/api/transactions/"):
            tx_id = path.split("/")[-1]
            self._send_json(200, db_delete_transaction(tx_id))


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