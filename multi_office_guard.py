import asyncio
import ipaddress
import re
import socket
import sqlite3
import threading
from datetime import datetime
from urllib.parse import urlparse

import httpx
import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse

DB_PATH = "multi_office_guard.db"

# تعريف المكاتب الخمسة وصلاحيات كل مكتب (Least Privilege)
OFFICES = {
    "office-1-admin": {
        "name": "مكتب الإدارة (Admin)",
        "port": 8081,
        "allowed_methods": ["GET"],
        "allowed_domains": ["jsonplaceholder.typicode.com", "httpbin.org"],
    },
    "office-2-dev": {
        "name": "مكتب التطوير (Engineering)",
        "port": 8082,
        "allowed_methods": ["GET", "POST"],
        "allowed_domains": ["jsonplaceholder.typicode.com", "httpbin.org"],
    },
    "office-3-finance": {
        "name": "مكتب المالية (Finance)",
        "port": 8083,
        "allowed_methods": ["GET"],
        "allowed_domains": ["httpbin.org"],
    },
    "office-4-support": {
        "name": "مكتب الدعم والمبيعات (Support)",
        "port": 8084,
        "allowed_methods": ["GET", "POST"],
        "allowed_domains": ["jsonplaceholder.typicode.com"],
    },
    "office-5-infra": {
        "name": "مكتب البنية التحتية (Infrastructure)",
        "port": 8085,
        "allowed_methods": ["GET"],
        "allowed_domains": ["httpbin.org"],
    },
}

BLOCKED_KEYWORDS = ["DROP TABLE", "UNION SELECT", "rm -rf", "/etc/passwd", "cmd.exe"]
DLP_PATTERNS = {
    "aws_key": r"AKIA[0-9A-Z]{16}",
    "github_token": r"gh[pousr]_[A-Za-z0-9_]{20,}",
    "openai_key": r"sk-[A-Za-z0-9]{20,}",
}


def init_db():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS traffic_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            office_id TEXT,
            office_name TEXT,
            method TEXT,
            domain TEXT,
            target_url TEXT,
            status TEXT,
            reason TEXT
        )
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS meta_guard_alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            severity TEXT,
            affected_offices TEXT,
            summary TEXT
        )
    """)
    conn.commit()
    conn.close()


def log_office_event(office_id, office_name, method, domain, target_url, status, reason):
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    c = conn.cursor()
    c.execute(
        """
        INSERT INTO traffic_logs
        (timestamp, office_id, office_name, method, domain, target_url, status, reason)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            office_id,
            office_name,
            method,
            domain,
            target_url,
            status,
            reason,
        ),
    )
    conn.commit()
    conn.close()


def check_ssrf(target_url: str):
    parsed = urlparse(target_url)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").strip().lower()

    if scheme not in ("http", "https"):
        return False, host or target_url, f"SSRF Blocked: scheme '{scheme or 'none'}'"

    if not host or host in {"localhost", "127.0.0.1", "0.0.0.0", "::1", "metadata.google.internal"}:
        return False, host or target_url, f"SSRF Blocked: local/internal host '{host}'"

    if host.endswith(".localhost") or host.endswith(".local"):
        return False, host, f"SSRF Blocked: internal domain '{host}'"

    ips = set()
    try:
        ips.add(ipaddress.ip_address(host))
    except ValueError:
        try:
            for info in socket.getaddrinfo(host, None):
                ip_str = info[4][0].split("%")[0]
                ips.add(ipaddress.ip_address(ip_str))
        except socket.gaierror:
            pass

    for ip_obj in ips:
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        ):
            return False, host, f"SSRF Blocked: non-public IP ({ip_obj})"

    return True, host, "SSRF OK"


def evaluate_office_request(office_cfg: dict, method: str, target_url: str, payload: str):
    parsed = urlparse(target_url)
    domain = parsed.netloc or (parsed.hostname or "")
    host_only = (parsed.hostname or "").lower()

    ssrf_ok, _, ssrf_reason = check_ssrf(target_url)
    if not ssrf_ok:
        return False, domain, ssrf_reason

    if method.upper() not in office_cfg["allowed_methods"]:
        return False, domain, f"Least-Privilege Violation: method {method} not allowed for office"

    allowed_domains = [d.lower() for d in office_cfg["allowed_domains"]]
    if not any(host_only == d or host_only.endswith("." + d) for d in allowed_domains):
        return False, domain, f"Domain Not Allowlisted for Office: {domain}"

    for kw in BLOCKED_KEYWORDS:
        if kw.lower() in payload.lower() or kw.lower() in target_url.lower():
            return False, domain, f"Malicious Pattern Detected: {kw}"

    for rule_name, pattern in DLP_PATTERNS.items():
        if re.search(pattern, payload) or re.search(pattern, target_url):
            return False, domain, f"DLP Violation ({rule_name})"

    return True, domain, "Allowed by Office Gatekeeper"


# إنشاء تطبيق حارس خاص بكل مكتب من المكاتب الخمسة
def create_gatekeeper_app(office_id: str, office_cfg: dict) -> FastAPI:
    app = FastAPI(title=f"Gatekeeper - {office_id}")

    @app.api_route("/{full_path:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH"])
    async def gatekeeper_handler(request: Request, full_path: str):
        target_url = request.query_params.get("target_url", str(request.url))
        method = request.method
        body_bytes = await request.body()
        payload = body_bytes.decode("utf-8", errors="ignore")

        allowed, domain, reason = evaluate_office_request(office_cfg, method, target_url, payload)

        if not allowed:
            log_office_event(
                office_id, office_cfg["name"], method, domain, target_url, "BLOCKED", reason
            )
            return JSONResponse(
                status_code=403,
                content={
                    "gatekeeper": office_id,
                    "supervisor": "Aegis-Meta-Guard",
                    "status": "BLOCKED",
                    "reason": reason,
                },
            )

        log_office_event(
            office_id, office_cfg["name"], method, domain, target_url, "ALLOWED", reason
        )
        async with httpx.AsyncClient(follow_redirects=False, timeout=10.0) as client:
            try:
                resp = await client.request(method=method, url=target_url, content=body_bytes)
                return JSONResponse(status_code=resp.status_code, content={"data": resp.text[:400]})
            except Exception as exc:
                return JSONResponse(status_code=502, content={"error": str(exc)})

    return app


# الوكيل الحارس الأعلى (Meta-Guard Supervisor): يراقب المكاتب الخمسة ويربط الأنماط
async def meta_guard_loop():
    last_evaluated_id = 0
    while True:
        await asyncio.sleep(3)
        conn = sqlite3.connect(DB_PATH, check_same_thread=False)
        c = conn.cursor()
        c.execute(
            "SELECT id, timestamp, office_id, office_name, status, reason FROM traffic_logs WHERE id > ? ORDER BY id ASC",
            (last_evaluated_id,),
        )
        new_rows = c.fetchall()

        if new_rows:
            last_evaluated_id = new_rows[-1][0]
            blocked_events = [r for r in new_rows if r[4] == "BLOCKED"]
            distinct_offices = sorted({r[3] for r in blocked_events})

            if len(distinct_offices) >= 2:
                c.execute(
                    "INSERT INTO meta_guard_alerts (timestamp, severity, affected_offices, summary) VALUES (?, ?, ?, ?)",
                    (
                        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                        "HIGH (Coordinated Activity)",
                        ", ".join(distinct_offices),
                        f"رصد الوكيل الأعلى محاولات محظورة عبر {len(distinct_offices)} مكاتب في نفس النافذة الزمنية.",
                    ),
                )
                conn.commit()
            elif len(blocked_events) >= 2:
                c.execute(
                    "INSERT INTO meta_guard_alerts (timestamp, severity, affected_offices, summary) VALUES (?, ?, ?, ?)",
                    (
                        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                        "MEDIUM (Repeated Block)",
                        blocked_events[0][3],
                        f"رصد الوكيل الأعلى تكراراً لمحاولات محظورة ({len(blocked_events)} أحداث) في {blocked_events[0][3]}.",
                    ),
                )
                conn.commit()

        conn.close()


# لوحة تحكم الوكيل الأعلى على المنفذ 8080
supervisor_app = FastAPI(title="Aegis Meta-Guard Supervisor")


@supervisor_app.on_event("startup")
async def on_startup():
    asyncio.create_task(meta_guard_loop())


@supervisor_app.get("/", response_class=HTMLResponse)
async def central_dashboard():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    c = conn.cursor()
    c.execute("SELECT timestamp, office_name, method, domain, status, reason FROM traffic_logs ORDER BY id DESC LIMIT 40")
    logs = c.fetchall()

    c.execute("SELECT timestamp, severity, affected_offices, summary FROM meta_guard_alerts ORDER BY id DESC LIMIT 10")
    alerts = c.fetchall()
    conn.close()

    office_cards = ""
    for oid, cfg in OFFICES.items():
        o_blocked = sum(1 for r in logs if r[1] == cfg["name"] and r[4] == "BLOCKED")
        o_allowed = sum(1 for r in logs if r[1] == cfg["name"] and r[4] == "ALLOWED")
        state_color = "#ff4d4d" if o_blocked > 0 else "#00e676"
        state_text = "ALERT / BLOCKED" if o_blocked > 0 else "GUARDED / NORMAL"
        office_cards += f"""
        <div class="card">
            <div style="font-size:12px;color:#8b949e;">Port {cfg['port']}</div>
            <h3 style="margin:6px 0;color:#e6edf3;">{cfg['name']}</h3>
            <div style="color:{state_color};font-weight:bold;font-size:13px;">{state_text}</div>
            <div style="margin-top:8px;font-size:13px;">Allowed: <b style="color:#00e676;">{o_allowed}</b> | Blocked: <b style="color:#ff4d4d;">{o_blocked}</b></div>
        </div>
        """

    alert_items = "".join(
        f"<div class='alert-box'><b>[{a[1]}]</b> {a[0]} — <u>{a[2]}</u>: {a[3]}</div>"
        for a in alerts
    ) or "<div class='alert-box' style='border-color:#238636;'>لا توجد تنبيهات مرتفعة حالياً من الوكيل الأعلى.</div>"

    log_rows = "".join(
        f"<tr><td>{r[0]}</td><td>{r[1]}</td><td><b>{r[2]}</b></td><td>{r[3]}</td>"
        f"<td style='color:{'#ff4d4d' if r[4]=='BLOCKED' else '#00e676'};font-weight:bold;'>{r[4]}</td>"
        f"<td>{r[5]}</td></tr>"
        for r in logs
    )

    return f"""
    <!DOCTYPE html>
    <html lang="ar" dir="rtl">
    <head>
        <meta charset="UTF-8">
        <meta http-equiv="refresh" content="4">
        <title>Aegis Meta-Guard — 5 Offices Supervisor</title>
        <style>
            body {{ font-family: 'Segoe UI', Tahoma, sans-serif; background: #0d1117; color: #c9d1d9; padding: 24px; }}
            h1 {{ color: #58a6ff; margin-bottom: 6px; }}
            .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 14px; margin: 20px 0; }}
            .card {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 16px; }}
            .alert-box {{ background: #1c1416; border-right: 4px solid #f85149; padding: 10px 14px; margin-bottom: 8px; border-radius: 4px; font-size: 14px; }}
            table {{ width: 100%; border-collapse: collapse; background: #161b22; border-radius: 8px; overflow: hidden; margin-top: 16px; }}
            th, td {{ padding: 10px 12px; border-bottom: 1px solid #30363d; text-align: right; font-size: 13px; }}
            th {{ background: #21262d; color: #58a6ff; }}
        </style>
    </head>
    <body>
        <h1>🛡️ الوكيل الحارس الأعلى (Aegis Meta-Guard) — مراقبة 5 مكاتب</h1>
        <p style="color:#8b949e;margin-top:0;">5 حراس أبواب للمكاتب + وكيل مركزي أعلى يربط السلوك والتنبيهات عبر الشبكة</p>
        <div class="grid">{office_cards}</div>
        <h3>🚨 قرارات وتنبيهات الوكيل الأعلى</h3>
        {alert_items}
        <h3>📋 سجل حركة المكاتب الخمسة</h3>
        <table>
            <thead>
                <tr><th>الوقت</th><th>المكتب</th><th>الطريقة</th><th>الوجهة</th><th>القرار</th><th>السبب</th></tr>
            </thead>
            <tbody>{log_rows}</tbody>
        </table>
    </body>
    </html>
    """


def run_server(app_instance: FastAPI, port: int):
    config = uvicorn.Config(app_instance, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    server.run()


def main():
    init_db()
    threads = []

    for office_id, cfg in OFFICES.items():
        gate_app = create_gatekeeper_app(office_id, cfg)
        t = threading.Thread(target=run_server, args=(gate_app, cfg["port"]), daemon=True)
        t.start()
        threads.append(t)

    print("5 Office Gatekeepers running on ports 8081..8085")
    print("Meta-Guard Supervisor Dashboard running on http://127.0.0.1:8080")
    run_server(supervisor_app, 8080)


if __name__ == "__main__":
    main()
