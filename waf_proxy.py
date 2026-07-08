#!/usr/bin/env python3
"""
Project 12 – Web Application Firewall (WAF) with URL‑decode support
"""

import sys
import json
import re
import time
import threading
from datetime import datetime
from urllib.parse import unquote
from flask import Flask, request, render_template, jsonify, Response

# ---------- CONFIG ----------
RULES_FILE = "rules.json"
USE_MOCK_BACKEND = True
PROXY_PORT = 8080

app = Flask(__name__)
app.config['SECRET_KEY'] = 'waf-secret'

# ---------- LOAD RULES ----------
def load_rules():
    try:
        with open(RULES_FILE, 'r') as f:
            return json.load(f)
    except:
        return {
            "sql_injection": [
                "(?i)(select|insert|update|delete|drop|union|--|;|'\\s*or\\s*'|'\\s*and\\s*')",
                "(?i)(\\bOR\\b.*\\bOR\\b|\\bAND\\b.*\\bAND\\b)",
                "(?i)(\\bUNION\\b.*\\bSELECT\\b)",
                "'\\s*OR\\s*'\\s*'\\s*='\\s*'",
                "'\\s*OR\\s*'\\s*=\\s*'"
            ],
            "xss": [
                "(?i)<script.*?>",
                "(?i)javascript:",
                "(?i)onerror\\s*=",
                "(?i)onload\\s*=",
                "(?i)eval\\s*\\("
            ],
            "path_traversal": [
                "\\.\\./",
                "\\.\\.\\\\",
                "\\/etc\\/passwd",
                "\\/windows\\/win.ini"
            ]
        }

RULES = load_rules()
blocked_requests = []
blocked_lock = threading.Lock()

# ---------- SCAN REQUEST (with URL decode) ----------
def is_malicious(request_data):
    # Decode URL-encoded parts
    decoded_url = unquote(request_data.get('url', ''))
    decoded_body = unquote(request_data.get('body', ''))
    
    check_strings = [
        decoded_url,
        request_data.get('method', ''),
        decoded_body,
        json.dumps(request_data.get('headers', {}))
    ]
    combined = "\n".join(check_strings)

    for category, patterns in RULES.items():
        for pattern in patterns:
            if re.search(pattern, combined, re.IGNORECASE):
                return True, category
    return False, None

# ---------- PROXY ----------
@app.route('/', defaults={'path': ''}, methods=['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD'])
@app.route('/<path:path>', methods=['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD'])
def proxy(path):
    req_data = {
        'url': request.url,
        'method': request.method,
        'headers': dict(request.headers),
        'body': request.get_data(as_text=True)
    }

    malicious, category = is_malicious(req_data)
    if malicious:
        log_blocked(request, category)
        return Response(f"Blocked by WAF: {category}", status=403)

    if USE_MOCK_BACKEND:
        return Response(
            json.dumps({
                "status": "ok",
                "message": "Request passed WAF inspection",
                "method": request.method,
                "path": f"/{path}" if path else "/",
                "args": dict(request.args),
                "headers": dict(request.headers)
            }, indent=2),
            status=200,
            mimetype='application/json'
        )
    else:
        # Forward to backend (optional)
        try:
            import requests
            backend_url = "https://httpbin.org"
            url = f"{backend_url}/{path}"
            resp = requests.request(
                method=request.method,
                url=url,
                headers={k: v for k, v in request.headers if k.lower() != 'host'},
                data=request.get_data(),
                params=request.args,
                timeout=10,
                verify=False
            )
            return Response(resp.content, status=resp.status_code, headers=dict(resp.headers))
        except Exception as e:
            return Response(f"Backend error: {e}", status=502)

def log_blocked(req, category):
    with blocked_lock:
        blocked_requests.append({
            'timestamp': datetime.now().isoformat(),
            'client_ip': req.remote_addr,
            'method': req.method,
            'url': req.url,
            'category': category,
            'headers': dict(req.headers)
        })
        if len(blocked_requests) > 100:
            blocked_requests.pop(0)

# ---------- DASHBOARD ----------
@app.route('/dashboard')
def dashboard():
    return render_template('waf_dashboard.html')

@app.route('/api/stats')
def stats():
    with blocked_lock:
        return jsonify({
            'total_blocked': len(blocked_requests),
            'recent': blocked_requests[-20:] if blocked_requests else []
        })

# ---------- MAIN ----------
if __name__ == '__main__':
    print(f"[*] WAF Proxy listening on port {PROXY_PORT}")
    print(f"[*] Dashboard: http://127.0.0.1:{PROXY_PORT}/dashboard")
    print(f"[*] Mode: {'Mock Backend' if USE_MOCK_BACKEND else 'Proxy'}")
    app.run(host='0.0.0.0', port=PROXY_PORT, debug=True, threaded=True)