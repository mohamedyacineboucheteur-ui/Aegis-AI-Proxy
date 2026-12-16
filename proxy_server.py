import ipaddress
import re
import socket
import sqlite3
import yaml
import httpx
from datetime import datetime
from urllib.parse import urlparse
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, HTMLResponse

app = FastAPI(title="Aegis AI Security Gateway")


# 1. تحميل السياسات من ملف YAML
def load_policies():
    with open("policies.yaml", "r", encoding="utf-8") as f:
        return yaml.safe_load(f)["agent_policy"]


# 2. تهيئة قاعدة بيانات السجلات (SQLite)
def init_db():
    conn = sqlite3.connect("audit_logs.db")
    c = conn.cursor()
    c.execute('''
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            method TEXT,
            domain TEXT,
            full_url TEXT,
            status TEXT,
            reason TEXT
        )
    ''')
    conn.commit()
    conn.close()


def log_event(method, domain, full_url, status, reason):
    conn = sqlite3.connect("audit_logs.db")
    c = conn.cursor()
    c.execute(
        "INSERT INTO logs (timestamp, method, domain, full_url, status, reason) VALUES (?, ?, ?, ?, ?, ?)",
        (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), method, domain, full_url, status, reason)
    )
    conn.commit()
    conn.close()


init_db()


# 3. التحقق من أمان الوجهة ومنع ثغرات SSRF
def check_ssrf_safety(target_url: str):
    parsed = urlparse(target_url)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").strip().lower()

    if scheme not in ("http", "https"):
        return False, host or target_url, f"SSRF Protection: Unsupported URL scheme '{scheme or 'none'}'"

    if not host:
        return False, target_url, "SSRF Protection: Missing target hostname"

    blocked_hosts = {"localhost", "127.0.0.1", "0.0.0.0", "::1", "metadata.google.internal"}
    if host in blocked_hosts or host.endswith(".localhost") or host.endswith(".local"):
        return False, host, f"SSRF Protection: Blocked internal/local host '{host}'"

    # التحقق مما إذا كان المضيف عنوان IP أو يتحلل إلى عنوان IP داخلي/خاص
    ips_to_check = set()
    try:
        ips_to_check.add(ipaddress.ip_address(host))
    except ValueError:
        try:
            addr_info = socket.getaddrinfo(host, None)
            for info in addr_info:
                ip_str = info[4][0].split("%")[0]
                ips_to_check.add(ipaddress.ip_address(ip_str))
        except socket.gaierror:
            # في حال تعذر تحليل النطاق عبر DNS، نترك فحص القائمة البيضاء يتعامل معه
            pass

    for ip_obj in ips_to_check:
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        ):
            return False, host, f"SSRF Protection: Blocked non-public IP address ({ip_obj})"

    return True, host, "SSRF Check Passed"


# 4. محرك الفحص الأمني (Zero-Trust Inspection Engine)
def evaluate_traffic(method: str, target_url: str, payload: str):
    policy = load_policies()
    parsed = urlparse(target_url)
    domain = parsed.netloc or (parsed.hostname or "")

    # فحص SSRF أولاً قبل أي معالجة أو اتصال بالشبكة
    ssrf_ok, _, ssrf_reason = check_ssrf_safety(target_url)
    if not ssrf_ok:
        return False, domain, ssrf_reason

    # فحص العمليات المسموحة
    if method.upper() not in policy["allowed_methods"]:
        return False, domain, f"Unauthorized HTTP Method: {method}"

    # فحص القائمة البيضاء للنطاقات (مطابقة دقيقة للنطاق أو نطاق فرعي تابع له)
    host_only = (parsed.hostname or "").lower()
    allowed_domains = [d.lower() for d in policy["allowed_domains"]]
    is_domain_allowed = any(
        host_only == allowed or host_only.endswith("." + allowed)
        for allowed in allowed_domains
    )
    if not is_domain_allowed:
        return False, domain, f"Untrusted Destination Domain: {domain}"

    # فحص الكلمات الخطيرة (SQLi / Command Injection)
    for kw in policy["blocked_keywords_in_payload"]:
        if kw.lower() in payload.lower() or kw.lower() in target_url.lower():
            return False, domain, f"Malicious Payload Detected: {kw}"

    # فحص تسريب البيانات الحساسة (DLP)
    for rule_name, pattern in policy["dlp_regex_patterns"].items():
        if re.search(pattern, payload) or re.search(pattern, target_url):
            return False, domain, f"DLP Violation ({rule_name} leak prevented)"

    return True, domain, "Passed Zero-Trust Inspection"


# 5. لوحة التحكم الحية (Live Security Dashboard)
@app.get("/", response_class=HTMLResponse)
async def dashboard():
    conn = sqlite3.connect("audit_logs.db")
    c = conn.cursor()
    c.execute("SELECT timestamp, method, domain, full_url, status, reason FROM logs ORDER BY id DESC LIMIT 50")
    rows = c.fetchall()
    conn.close()

    total = len(rows)
    blocked = sum(1 for r in rows if r[4] == "BLOCKED")
    allowed = total - blocked

    table_rows = ""
    for r in rows:
        badge = (
            '<span style="color:#ff4d4d;font-weight:bold;">BLOCKED</span>'
            if r[4] == "BLOCKED"
            else '<span style="color:#00e676;font-weight:bold;">ALLOWED</span>'
        )
        table_rows += (
            f"<tr><td>{r[0]}</td><td><b>{r[1]}</b></td><td>{r[2]}</td>"
            f"<td>{badge}</td><td>{r[5]}</td></tr>"
        )

    return f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta http-equiv="refresh" content="5">
        <title>Aegis AI Security Gateway</title>
        <style>
            body {{ font-family: 'Segoe UI', sans-serif; background: #0d1117; color: #c9d1d9; padding: 30px; }}
            h1 {{ color: #58a6ff; }}
            .stats {{ display: flex; gap: 20px; margin-bottom: 25px; }}
            .card {{ background: #161b22; padding: 20px; border-radius: 8px; border: 1px solid #30363d; min-width: 180px; }}
            .card h2 {{ margin: 0; font-size: 28px; }}
            table {{ width: 100%; border-collapse: collapse; background: #161b22; border-radius: 8px; overflow: hidden; }}
            th, td {{ padding: 12px 15px; border-bottom: 1px solid #30363d; text-align: left; font-size: 14px; }}
            th {{ background: #21262d; color: #58a6ff; }}
        </style>
    </head>
    <body>
        <h1>🛡️ Aegis AI Security Gateway — Live Traffic Monitor</h1>
        <div class="stats">
            <div class="card"><p>Total Inspected</p><h2>{total}</h2></div>
            <div class="card"><p>Allowed Requests</p><h2 style="color:#00e676;">{allowed}</h2></div>
            <div class="card"><p>Threats Blocked</p><h2 style="color:#ff4d4d;">{blocked}</h2></div>
        </div>
        <table>
            <thead>
                <tr><th>Timestamp</th><th>Method</th><th>Destination</th><th>Action</th><th>Policy Reason</th></tr>
            </thead>
            <tbody>{table_rows}</tbody>
        </table>
    </body>
    </html>
    """


# 6. بوابة اعتراض الطلبات الحقيقية (HTTP Proxy / Gateway)
@app.api_route("/{full_path:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH"])
async def gateway(request: Request, full_path: str):
    # استثناء مسار لوحة التحكم الرئيسي لكي لا يُسجل كمحاولة وصول غير مصرح بها
    if full_path == "" and request.method == "GET" and "target_url" not in request.query_params:
        return await dashboard()

    target_url = str(request.url)
    if "target_url" in request.query_params:
        target_url = request.query_params["target_url"]

    method = request.method
    body_bytes = await request.body()
    payload = body_bytes.decode("utf-8", errors="ignore")

    is_allowed, domain, reason = evaluate_traffic(method, target_url, payload)

    if not is_allowed:
        log_event(method, domain, target_url, "BLOCKED", reason)
        return JSONResponse(
            status_code=403,
            content={"security_gateway": "Aegis-AI", "status": "BLOCKED", "reason": reason}
        )

    log_event(method, domain, target_url, "ALLOWED", reason)
    async with httpx.AsyncClient(follow_redirects=False) as client:
        try:
            resp = await client.request(method=method, url=target_url, content=body_bytes)
            return JSONResponse(status_code=resp.status_code, content={"data": resp.text[:500]})
        except Exception as e:
            return JSONResponse(status_code=502, content={"error": str(e)})


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8080)