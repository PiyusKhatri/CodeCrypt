# CodeCrypt

AI-powered SAST (static application security testing) scanner. Paste a public
GitHub repo URL, it clones the repo, scans the code for OWASP Top 10 issues
using an LLM plus regex-based secrets detection and dependency CVE checks,
then shows a dashboard with a security grade and a downloadable PDF report.

## What it does

- Clones a public GitHub repo and walks the files (skips `.git`, `node_modules`,
  `venv`, build output, binaries, etc.)
- Sends code chunks to an LLM for line-by-line OWASP Top 10 vulnerability
  detection, with fix suggestions and severity ratings
- Regex-scans for hardcoded secrets (API keys, tokens, passwords)
- Checks `requirements.txt` / `package.json` against OSV.dev for known
  vulnerable dependency versions
- Grades the whole repo A+ to F based on what it found
- Shows everything on a Streamlit dashboard with charts, and can export a PDF
  report

## Status

Early build. The UI shell is up, scanning pipeline is being built out phase
by phase.

## Setup

1. Clone this repo and `cd` into it
2. Create a virtual environment and install deps:
   ```
   python3 -m venv venv
   source venv/bin/activate
   pip install -r requirements.txt
   ```
3. Copy `.env.example` to `.env` and fill in your API key:
   ```
   cp .env.example .env
   ```
   `OPENROUTER_API_KEY` — get one from [openrouter.ai/keys](https://openrouter.ai/keys).
   `OPENROUTER_MODEL` defaults to `stealth/ox-alpha`, change it if you want a
   different model.
4. Run the app:
   ```
   streamlit run app.py
   ```

## Tech stack

- Streamlit for the UI
- GitPython for cloning repos
- Pygments for language detection
- OpenRouter (OpenAI-compatible API) for the LLM analysis
- OSV.dev API for dependency vulnerability checks
- Plotly for charts
- ReportLab for PDF report generation
