# 🛡️ Aegis Multi-Office Guard (Zero-Trust AI Gateway & Meta-Guard)

A distributed **Zero-Trust & Least-Privilege Security Architecture** for AI agents across a 5-office organization, featuring **5 Office Gatekeeper Proxies** (`ports 8081–8085`) and a centralized **Meta-Guard Supervisor Agent** (`port 8080`) with cross-office event correlation and a live SOC dashboard.

Inspired by network-layer agent governance concepts—combining deterministic guardrails with higher-order behavioral correlation and metacognition—this project demonstrates how to enforce strict per-office boundaries while detecting coordinated or anomalous activity across multiple environments.

## Architecture Overview

- **5 Office Gatekeeper Agents (`8081–8085`):** Each office enforces its own least-privilege policy (`allowed_methods`, `allowed_domains`), SSRF protection (blocking private/loopback/link-local IPs and non-HTTP(S) schemes, with `follow_redirects=False`), malicious payload filtering, and regex-based Data Loss Prevention (DLP).
  1. **Office 1 — Admin (`8081`):** Read-only (`GET`) access to approved endpoints.
  2. **Office 2 — Engineering (`8082`):** Controlled `GET` and `POST` access for development workflows.
  3. **Office 3 — Finance (`8083`):** Strictly scoped outbound destinations.
  4. **Office 4 — Support & Sales (`8084`):** Scoped API access with strict domain and DLP enforcement.
  5. **Office 5 — Infrastructure (`8085`):** Monitored outbound checks with zero-trust filtering.
- **Meta-Guard Supervisor Agent (`8080`):** Continuously correlates `SQLite` audit logs across all five offices to detect repeated blocks or coordinated cross-office violations, raising alerts (`MEDIUM` / `HIGH`) and serving a real-time monitoring dashboard.

## Project Structure

```text
Aegis-AI-Proxy/
├── multi_office_guard.py    # 5 Office Gatekeepers + Meta-Guard correlation engine + SOC dashboard
├── proxy_server.py          # Single-node Aegis AI Security Gateway prototype
├── policies.yaml            # Declarative policy rules for single-node mode
├── real_ai_agent.py         # Simulated AI agent traffic test script
└── README.md                # Project documentation

Quick Start
1. Install Dependencies
pip install -r requirements.txt
2. Start the Multi-Office Guard & Meta-Guard Supervisor
python multi_office_guard.py
Open the central supervisor dashboard in your browser:
http://127.0.0.1:8080
3. Simulate Office Agent Traffic
In a second terminal:
# Allowed GET request from Engineering (8082)
curl -i "[http://127.0.0.1:8082/check?target_url=https://jsonplaceholder.typicode.com/todos/1](http://127.0.0.1:8082/check?target_url=https://jsonplaceholder.typicode.com/todos/1)"

# Blocked POST request from Admin (8081) — Least-Privilege violation
curl -i -X POST "[http://127.0.0.1:8081/action?target_url=https://httpbin.org/post](http://127.0.0.1:8081/action?target_url=https://httpbin.org/post)"

# Blocked request from Support (8084) — Unallowlisted domain / DLP check
curl -i "[http://127.0.0.1:8084/send?target_url=https://httpbin.org/get?key=AKIAIOSFODNN7

