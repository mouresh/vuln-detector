# 🛡️ VulnScan — AI Vulnerability Detector

A modern security scanner that analyses any website for JavaScript vulnerabilities using an AI-powered heuristic engine and Semgrep-style pattern rules.

## ✨ Features

- **AI Scoring Engine** — weighted heuristic patterns modelling CodeBERT risk output
- **Semgrep-style rules** — 10 built-in security rules covering XSS, open redirect, cookie theft, and more
- **Real-time scan animation** — step-by-step progress display
- **Risk dashboard** — colour-coded High / Medium / Low findings with interactive code viewer
- **Vercel-ready** — runs fully serverless, no Python/PyTorch needed

---

## 🚀 Quickstart (local)

```bash
git clone https://github.com/<your-username>/vuln-detector.git
cd vuln-detector
npm install
npm run dev
# Open http://localhost:3000
```

---

## 📦 Deploy to Vercel

### Step 1 — Push to GitHub

```bash
# 1. Create a repo on GitHub (https://github.com/new)

# 2. Initialise git in this folder
git init
git add .
git commit -m "feat: initial VulnScan commit"

# 3. Add your GitHub remote
git remote add origin https://github.com/<your-username>/vuln-detector.git

# 4. Push
git branch -M main
git push -u origin main
```

### Step 2 — Deploy on Vercel

**Option A — Vercel Dashboard (recommended):**
1. Go to https://vercel.com/new
2. Click **Import Git Repository**
3. Select your `vuln-detector` repo
4. Leave all settings as default — Vercel auto-detects Next.js
5. Click **Deploy**

Your live URL will be:
```
https://vuln-detector-<your-name>.vercel.app
```

**Option B — Vercel CLI:**
```bash
npm i -g vercel
vercel login
vercel          # follow prompts
vercel --prod   # promote to production
```

---

## 🐍 Running with Real CodeBERT (local Python backend)

For actual ML inference with the `microsoft/codebert-base` model:

```bash
# From the original fastapi folder
pip install -r requirements_python.txt
uvicorn app.main:app --reload
# Open http://127.0.0.1:8000
```

**requirements_python.txt:**
```
fastapi
uvicorn
transformers
torch
requests
jinja2
semgrep
pandas
datasets
scikit-learn
accelerate
```

### Known issues & fixes

| Problem | Fix |
|---|---|
| `UnicodeEncodeError` | Add `encoding="utf-8"` to all file writes |
| `ModuleNotFoundError: accelerate` | `pip install accelerate` |
| `uvicorn not found` | Use `python -m uvicorn app.main:app --reload` |
| Semgrep no results | `pip install --upgrade semgrep` |
| Model slow to load | First load downloads ~500MB; subsequent loads are cached |

---

## 🗂️ Project Structure

```
vuln-detector/
├── app/
│   ├── api/
│   │   └── scan/
│   │       └── route.ts       ← Serverless scan API
│   ├── components/
│   │   ├── ScanResults.tsx    ← Results dashboard
│   │   └── ScannerAnimation.tsx
│   ├── globals.css            ← Design system tokens
│   ├── layout.tsx
│   └── page.tsx               ← Home page + scanner form
├── next.config.js
├── package.json
├── tsconfig.json
└── README.md
```

---

## 🛡️ Detected Vulnerability Types

| Rule ID | Severity | What it catches |
|---|---|---|
| `javascript.eval-usage` | HIGH | `eval()` calls |
| `javascript.document-write` | HIGH | `document.write()` XSS |
| `javascript.inner-html` | HIGH | `innerHTML` assignment |
| `javascript.new-function` | HIGH | `new Function()` eval equivalent |
| `javascript.location-redirect` | MEDIUM | Open redirect via `location.href` |
| `javascript.cookie-access` | MEDIUM | Direct `document.cookie` access |
| `javascript.local-storage-secret` | MEDIUM | Secrets in localStorage |
| `javascript.postmessage-no-origin` | MEDIUM | Wildcard postMessage |
| `html.inline-event-handler` | LOW | `onclick=` inline handlers |
| `html.meta-http-equiv-refresh` | LOW | Meta refresh redirect |

---

## 👤 Author

**Gandhodi Mouresh** — B.Tech CSE (Cybersecurity), MITS  
License: MIT — educational and research use
