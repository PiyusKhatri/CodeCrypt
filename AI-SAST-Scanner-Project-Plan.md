# SecureScan AI — AI-Powered Code Vulnerability Scanner
### Final Project Plan & Execution Roadmap

---

## 1. Project Pitch (One-liner)

> "Paste a GitHub repo, get an instant security grade, know exactly which vulnerabilities matter most, how to fix them, and download a professional audit report — all explained in plain English for both engineers and stakeholders."

**Category**: AI + Cybersecurity
**Type**: Static Application Security Testing (SAST) Tool powered by LLM reasoning
**Build time**: 3-4 days

---

## 2. Core Concept

Yo tool le GitHub repository ko URL linxa, purai codebase fetch garxa, line-by-line herera OWASP Top 10 vulnerabilities bhetxa, ra harek vulnerability ko lagi:

- Kun line ma xa
- Kun category ma parxa (OWASP)
- Kति severe xa (Critical/High/Medium/Low)
- Kसरी exploit huन सक्छ (technical)
- Business ma k impact parxa (non-technical)
- Fix garna kति time lagxa
- Fix kसरी garने (short snippet, full file होइन)

...sabai batauxa, ani antма ek "Security Grade" (A+ to F) dinxa jasले judges lai instant visual impact dinxa.

---

## 3. Final Feature List

### Core Features
1. **GitHub Repo Auto-Scan** — Public repo URL halda purai codebase auto-clone garera scan
2. **Line-by-line LLM Vulnerability Detection** — OWASP Top 10 tagged, line number sahित
3. **Fix Suggestion (snippet-level)** — Full file होइन, just "यसरी गर्नुहोस्" type short fix
4. **Secrets/Hardcoded Credentials Regex Scan** — LLM नचाहिने, fast + precise (API keys, passwords, tokens)
5. **Dependency Vulnerability Check (OSV.dev API)** — `requirements.txt` / `package.json` ma purano/vulnerable library check
6. **One-Click PDF Report** — Vulnerabilities + fixes + score sabai professional PDF ma

### "Babal Factor" Features (differentiators)
7. **Security Score Card (A+ to F)** — SSL Labs jasto overall repo grade
8. **Fix Time Estimate** — Har vulnerability fix garna कति time लाग्छ (5 min/30 min/2 hrs)
9. **Language-wise Breakdown Chart** — Python ma X, JS ma Y vulnerabilities — pie chart
10. **Business Impact One-liner** — Non-technical explanation per vulnerability
11. **Severity-based Auto Prioritization** — "Fix these 3 first" smart priority list

---

## 4. Tech Stack

| Component | Tool |
|---|---|
| Frontend/UI | Streamlit (Python, dark cyber theme) |
| AI Engine | Google Gemini API / OpenAI API (structured JSON output mode) |
| Repo Fetching | GitPython |
| Code Highlighting | Pygments |
| Secrets Scan | Python `re` (regex) + entropy check |
| Dependency Scan | OSV.dev REST API (free, no auth needed) |
| Charts | Plotly (gauge, pie chart) |
| PDF Report | ReportLab |
| Diff/Comparison | `difflib` or manual side-by-side render |

---

## 5. System Architecture (Flow)

```
[GitHub URL Input]
        │
        ▼
[GitPython: Clone repo to temp folder]
        │
        ▼
[File Walker: skip .git/node_modules/venv/dist]
        │
        ▼
   ┌────┴─────┬──────────────┐
   ▼          ▼              ▼
[LLM Scan] [Regex Secrets] [OSV.dev Dependency Check]
   │          │              │
   └────┬─────┴──────────────┘
        ▼
[Merge results → common JSON schema]
        │
        ▼
[Calculate: Severity counts, Grade (A-F), Priority list]
        │
        ▼
[Streamlit Dashboard Display]
        │
        ▼
[PDF Report Generator] → Download
```

---

## 6. LLM Prompt Design (Core Engine)

Har code chunk (line numbers sahित) lai yesто structured prompt pathaune, JSON schema fix garera:

```
System: Timi ek expert security auditor haux. Diyeko code line-by-line analyze gara
ra OWASP Top 10 anusar vulnerabilities pattaa laga. Response ONLY valid JSON huनु पर्छ।

Har vulnerability ko लागि यी fields dinuhos:
{
  "line_number": int,
  "vulnerable_code": "string (snippet)",
  "owasp_category": "e.g. A03:2021 - Injection",
  "vulnerability_type": "e.g. SQL Injection",
  "severity": "Critical | High | Medium | Low",
  "exploitability": "Yes | No | Conditional + 1-line reason",
  "attack_scenario": "1-2 line technical explanation",
  "business_impact": "1 line, non-technical language (customer/company ma k asar)",
  "fix_suggestion": "short snippet-level fix (2-4 lines matra)",
  "fix_time_estimate": "5 min | 30 min | 2 hrs | 1 day"
}
```

**Important**: Chunking गर्दा line number offset track garने (chunk boundary मा line number miss नहोस्)।

---

## 7. Security Grade Calculation Logic (A+ to F)

Simple weighted formula banaune:

```
Score = 100 - (Critical×10 + High×5 + Medium×2 + Low×1)
       (minimum 0 cap)

Grade mapping:
90-100 → A+
80-89  → A
70-79  → B
60-69  → C
50-59  → D
< 50   → F
```

Yesमा **secrets found** ra **vulnerable dependencies** haरूलाई पनि extra penalty दिने (e.g. hardcoded secret bhetiyo bhane -15 flat, kina ki yo सबैभन्दा critical हो).

---

## 8. Priority List Logic ("Fix These First")

Sort garने criteria:
1. Severity = Critical AND Exploitability = Yes → Top priority
2. Severity = High AND Exploitability = Yes/Conditional → Second
3. Baaki severity/exploitability अनुसार descending order

Top 3-5 matra highlight garने dashboard मा "🔥 Fix These First" card मा।

---

## 9. Dashboard Layout (Streamlit UI Sections)

1. **Header**: GitHub URL input box + "Scan Now" button
2. **Overview Card**: Security Grade (big letter, color-coded) + total vulnerabilities count
3. **Charts Row**: 
   - OWASP category heatmap/bar chart
   - Language-wise pie chart
   - Severity distribution donut chart
4. **🔥 Fix These First**: Top priority vulnerabilities (card view)
5. **Full Vulnerability Table**: Filterable (by severity, OWASP category, language) — columns: File, Line, Type, Severity, Business Impact, Fix Time
6. **Expandable Detail View**: Click garda — vulnerable code, exploitability reasoning, fix suggestion sabai देखिने
7. **Secrets Found Section**: Separate highlighted section (red alert style)
8. **Dependency Vulnerabilities Section**: Package name, current version, CVE, recommended version
9. **Download PDF Report button**

---

## 10. PDF Report Structure

1. Cover page — Repo name, scan date, Security Grade (big)
2. Executive Summary (LLM-generated, 3-4 lines, non-technical)
3. Charts (severity distribution, OWASP breakdown)
4. Fix-These-First priority list
5. Full vulnerability table (with fixes)
6. Secrets found list
7. Dependency vulnerabilities list
8. Footer: "Generated by SecureScan AI"

---

## 11. Detailed 4-Day Execution Plan

### Day 1 — Foundation
- [ ] Streamlit project setup + dark cyber-theme CSS
- [ ] GitHub URL input + GitPython clone logic
- [ ] File walker (skip `.git`, `node_modules`, `venv`, `dist`, binary files)
- [ ] Line-numbered code extraction per file
- [ ] Basic file-type/language detection (by extension)

### Day 2 — Detection Engines
- [ ] LLM structured JSON prompt design + testing (Gemini/OpenAI)
- [ ] Chunking logic with line-number offset tracking
- [ ] Parse & merge LLM JSON responses into common schema
- [ ] Secrets regex scanner (API keys, AWS keys, passwords, private keys, tokens patterns)
- [ ] OSV.dev API integration for dependency scanning (`requirements.txt`, `package.json`)
- [ ] Merge all 3 sources (LLM + Secrets + Dependency) into single result object

### Day 3 — Scoring + Dashboard UI
- [ ] Security Grade calculation logic
- [ ] Priority list ("Fix These First") sorting logic
- [ ] Dashboard: Grade card, charts (Plotly — severity donut, OWASP bar, language pie)
- [ ] Filterable vulnerability table
- [ ] Expandable detail cards (business impact + fix time + fix snippet)
- [ ] Secrets + Dependency sections UI

### Day 4 — Report + Polish + Demo Prep
- [ ] PDF report generator (ReportLab) — cover page, charts embed, tables
- [ ] Download button wiring
- [ ] Error handling (invalid repo URL, private repo, rate limits, huge repos — size limit set garne)
- [ ] Caching (same file re-scan नगर्ने session भित्र)
- [ ] Full end-to-end test with 2-3 real vulnerable demo repos (e.g. OWASP's intentionally vulnerable sample repos)
- [ ] Demo script practice — 60-90 second flow: URL paste → Scan → Grade reveal → Priority list → Table → PDF download

---

## 12. Demo Repos to Test With (Suggestion)

Real OWASP-maintained intentionally-vulnerable repos use garne testing/demo ko lagi (public, free, well-known):
- OWASP NodeGoat (Node.js)
- OWASP WebGoat / DjangoGoat style Python samples
- Ya sano custom test repo आफैले banaune (5-6 files मा jaani-jaani vulnerabilities राखेर)

---

## 13. Risk / Edge Cases to Handle

- Private repos → clear error message dine
- Very large repos → file count/size limit set garne (e.g. max 50 files or 5MB) demo timeout नहोस्
- LLM rate limits → retry logic + chunking size control
- Non-code files (images, binaries) → skip garne
- LLM ले invalid JSON return गरे → fallback parsing / retry

---

## 14. Final Pitch Summary for Judges

**Problem**: Manual code review is slow, traditional SAST tools (SonarQube, Semgrep) are rule-based and can't explain *why* something is dangerous or *how* it could be exploited — and their reports are too technical for non-technical stakeholders.

**Solution**: SecureScan AI combines LLM reasoning with traditional detection (regex secrets + CVE database) to not just *find* vulnerabilities but *explain* them — technically and in business terms — prioritize them, estimate fix effort, and grade the whole repo like a credit score.

**Why it stands out**: 
- Real reasoning (exploitability + attack scenario), not just pattern matching
- Speaks to both technical judges (OWASP, CVSS-style scoring, dependency CVEs) and non-technical judges (grade card, business impact, charts)
- Enterprise-tool vibe (PDF report, fix time estimates, priority list) — feels like a real product, not a hackathon script
