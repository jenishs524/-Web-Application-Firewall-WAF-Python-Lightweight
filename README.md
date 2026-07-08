📁Web Application Firewall (WAF) – Python Lightweight

Description
A reverse‑proxy WAF that inspects HTTP requests for SQLi, XSS, path traversal, and command injection using regex rules. Blocks malicious requests and logs them on a real‑time dashboard.

Navigate to the project folder.

Create a virtual environment (recommended):
bash

python3 -m venv venv
source venv/bin/activate   # On Windows: venv\Scripts\activate

    Install dependencies – each project has its own requirements.txt or lists the required packages.

    Run the main script as described in the project’s section.

    Note: Some projects require system tools (e.g., nmap, subfinder, httpx, zeek). Installation instructions are provided per project.

    

Core Technologies

    Flask, regex, jinja2

Features

    Configurable rules (JSON)

    URL‑decodes inputs before inspection

    Blocks and logs with categories

    Built‑in mock backend (returns safe JSON) or forward to a real backend

    Live dashboard with stats

Installation & Setup
bash

pip install flask requests jinja2

Usage

    Run python waf_proxy.py (listens on port 8080)

    Dashboard: http://127.0.0.1:8080/dashboard

Testing

    Safe: curl http://127.0.0.1:8080/

    Malicious: curl "http://127.0.0.1:8080/?id=1' OR '1'='1" (will be blocked)
