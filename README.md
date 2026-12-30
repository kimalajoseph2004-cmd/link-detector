# Link Detector — Enterprise Link & Website Security Auditor

Scan a link before you click it. Link Detector checks a URL for phishing and impersonation signs, gives a risk score and verdict, explains in plain language what could happen if you click, and lets you ask an AI assistant questions grounded in the scan evidence.

**Live demo:** https://link-detector-1.onrender.com

No scanner can guarantee a link is 100% safe. This tool shows the evidence it found so you can decide.

## What it checks
- URL and brand tricks: raw IP hosts, `@` destination masking, excessive subdomains, high-risk TLDs, punycode lookalikes, brand impersonation and typosquatting
- Infrastructure: DNS, SSL certificate validity, domain age (WHOIS), and redirect chains
- Page content: password fields that could harvest credentials
- Threat intelligence: Google Safe Browsing and VirusTotal, when API keys are configured

## What you get back
- Risk score (0–100) and verdict: Safe, Suspicious, or High Risk
- A four-category breakdown and the specific reasons found
- A plain-language outcome: what the link is, what could happen if you click, and what to do next
- An AI assistant (per scan card) that answers only from the scan evidence, with a template fallback

## Safety hardening
- Private/internal addresses and embedded-username URLs are blocked before fetching
- Redirect hops are re-validated; response size is capped
- Rate limits on scan and assistant endpoints; bulk scans capped at 10 links
- Audit logs are API-key protected; secrets live only in environment variables

## Tech stack
Python, FastAPI, Uvicorn, tldextract, python-whois, dnspython, requests, certifi; HTML/CSS/vanilla JavaScript frontend; Render hosting; Gemini for the assistant.

## Project structure
```
link-detector/
├── backend/        # FastAPI API, detector, outcomes, assistant, URL guard
├── frontend/       # Web dashboard (single index.html)
├── requirements.txt
└── .gitignore
```

## Run locally (Windows)
```
git clone https://github.com/kimalajoseph2004-cmd/link-detector.git
cd link-detector
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```
Create `backend/.env` (never commit it) with:
```
APP_API_KEY=your_own_secret
GOOGLE_SAFE_BROWSING_KEY=your_key
VIRUSTOTAL_API_KEY=your_key
GEMINI_API_KEY=your_key
```
Then start the backend:
```
cd backend
uvicorn main:app --reload
```
Open `frontend/index.html` in your browser, or use the live demo above.

