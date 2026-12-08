# AI Phishing Email Analyzer

An end-to-end cybersecurity intelligence application designed to analyze emails and messages for indicators of phishing, spoofing, and social engineering. It combines deterministic rule-based security checks with AI threat reasoning to provide an accurate risk score (0–100), transparent finding rationales, and safe defensive recommendations.

---

## Key Features

- **Dual Ingestion Methods**:
  - **Option A**: Paste raw email headers and message body text.
  - **Option B**: Upload `.eml` or `.msg` files with full MIME structure parsing.
- **Safe Static URL Inspector**:
  - Automatic URL extraction and component dissection (scheme, host, path, parameters).
  - Hyperlink masking detection (comparing visible anchor text with true destination `href`).
  - Indicator flags for direct IP address hosts, non-standard ports, URL shorteners, and authentication keywords.
  - Automatic **URL defanging** (`hxxps://example[.]com/login`) to safely quarantine and copy Indicators of Compromise (IOCs).
  - **Zero outbound web requests** for complete operational safety.
- **Multi-Vector Detection Engine**:
  - **Sender Analysis**: Brand impersonation and display name spoofing (e.g. "Microsoft Support" from an unrelated domain), free webmail masquerading as authority, and Reply-To domain divergence.
  - **Domain Analysis**: Punycode/homoglyphs (`xn--`), excessive domain hyphenation, suspicious/disposable TLDs, and brand keyword stuffing in subdomains.
  - **Subject & Content Analysis**: Psychological urgency and coercive deadlines, credential harvesting prompts, Business Email Compromise (BEC) wire transfer lures, and generic greetings.
  - **Header Verification**: Extraction and evaluation of SPF, DKIM, DMARC, and X-Mailer headers.
  - **Attachment Inspection**: Scans file extensions and flags high-risk executables, scripts, and macro-enabled documents (`.exe`, `.scr`, `.vbs`, `.iso`, `.xlsm`).
- **Explain Every Finding**:
  - Every detected flag explains **"Why is this suspicious?"** and provides **"What should I do?"** defensive instructions.
- **Dynamic Risk Scoring**:
  - Standardized scale:
    - **0–20**: LOW RISK (Clean / Informational)
    - **21–40**: MEDIUM RISK (Caution / Suspicious)
    - **41–70**: HIGH RISK (Likely Phishing)
    - **71–100**: CRITICAL RISK (Active Threat)
- **AI Threat Intelligence**:
  - **Dual-Mode AI**: Direct integration with **Google Gemini API** (`gemini-1.5-flash`, `gemini-2.0-flash`, `gemini-1.5-pro`).
  - **Expert Intelligence Fallback**: If no API key is provided, the system seamlessly runs an offline cybersecurity reasoning engine that synthesizes the specific findings into an executive threat summary and defensive action plan.
- **Persistent Scan History**:
  - Embedded SQLite database records all scans, allowing SOC analysts to reload previous reports or clear history.
- **Exporting**:
  - One-click JSON export for SIEM ingestion and formatted printable PDF report view.

---

## Directory Structure

```
d:\AI Phishing  Email Analyzer\
├── app/
│   ├── config.py                 # Application settings & environment configuration
│   ├── db.py                     # SQLite database layer (aiosqlite) for scan history
│   ├── main.py                   # FastAPI REST API & static file server
│   ├── engine/
│   │   ├── models.py             # Pydantic schemas (ParsedEmail, Finding, RiskScore, etc.)
│   │   ├── sender_rules.py       # Display name spoofing, Reply-To mismatch rules
│   │   ├── domain_rules.py       # Lookalike, Punycode, and TLD rules
│   │   ├── url_rules.py          # Static URL inspection rules
│   │   ├── content_rules.py      # Urgency, credential harvesting, financial fraud rules
│   │   ├── header_rules.py       # SPF, DKIM, DMARC validation rules
│   │   └── scoring.py            # Risk score calculation & severity mapping
│   ├── parser/
│   │   ├── email_parser.py       # RFC 822 .eml & plain text parser
│   │   └── url_extractor.py      # Regex URL extractor, HTML anchor parser, defanger
│   ├── ai/
│   │   ├── llm_client.py         # Google Gemini async HTTP client
│   │   └── security_explainer.py # Threat assessment synthesizer & offline fallback
│   └── static/
│       ├── index.html            # Modern SOC Dashboard UI
│       ├── css/styles.css        # Cyber dark-mode styling & printable layout
│       └── js/app.js             # Client application logic & radial gauge animation
├── samples/                      # Realistic test emails (.eml)
├── tests/
│   └── test_analyzer.py          # Automated test suite
├── requirements.txt              # Dependencies
├── run.py                        # Application entrypoint
└── README.md
```

---

## Quick Start

### 1. Install Dependencies
```bash
pip install -r requirements.txt
```

### 2. Run the Automated Tests
```bash
python -m pytest tests/ -v
```

### 3. Launch the Server
```bash
python run.py
```
Open your browser at:
```
http://localhost:8000
```
