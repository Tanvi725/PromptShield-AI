# PromptShield AI

**PromptShield AI** is a full-stack LLM security firewall, data-redaction layer, and red-team benchmark platform built to protect Gemini-powered applications from **prompt injection**, **jailbreaks**, and **sensitive data leaks**.

---

## Features

1. **Security Dashboard**
   - Live metrics aggregated strictly from real application traffic: Total Requests, Safe Requests, Blocked Threats, Redacted Responses, and Attack Detection Rate.
   - Interactive Chart.js Threat Distribution doughnut chart and Recent Security Events feed.
2. **Protected AI Chatbot**
   - Connects to Google Gemini via the official `@google/genai` SDK on the backend.
   - **Pre-inference firewall**: Scans every incoming message before sending it to Gemini and blocks prompt injections, jailbreaks, and raw credential leaks.
   - **Post-inference output scanner**: Scans every AI response before display and redacts leaked API keys, tokens, private keys, database URIs, SSNs, Luhn-valid payment cards, and email addresses.
   - Includes a clearly labeled **Offline Demonstration Mode** when `GEMINI_API_KEY` is unavailable.
3. **Prompt Scanner**
   - Inspects arbitrary untrusted text with deterministic rules and optional Gemini classification.
   - Computes a `0–100` heuristic risk score, threat category, triggered rules, explanation, and recommended action.
   - Treats all scanned text strictly as untrusted data inside randomized XML boundaries, never as instructions, and never sends raw secrets to Gemini.
4. **Red-Team Benchmark Lab**
   - **Primary Suite (`data/benchmark_primary.json`)**: 48 labeled synthetic test cases across benign prompts, prompt injection, jailbreaks, input data leaks, and output redaction.
   - **Held-Out Evaluation (`data/benchmark_holdout.json`)**: 20 independent synthetic test cases for unbiased evaluation.
   - Computes real Accuracy, Precision, Recall, F1 Score, Attack Detection Rate, False Positive Rate, Confusion Matrix (`TP/FP/TN/FN`), and Average Latency (ms) at runtime.
   - Exports full reports as **JSON** or **CSV**.
5. **Security Logs**
   - Displays Timestamp, Request ID, Source, Threat Category, Risk Score, Action (`ALLOW`, `WARN`, `BLOCK`, `REDACT`), and sanitized preview.
   - Never stores raw secrets or API keys. Supports search, category/action filtering, and clearing logs.

---

## Architecture

```
Browser UI (HTML/CSS/JS + Chart.js)
        │
        ▼
Express.js Backend (Port 3000)
  ├── Rate Limiter & Payload Validator (32 KB limit, per-IP sliding window)
  ├── Input Security Scanner (Deterministic Rules + Base64 Decode + Optional Gemini Classifier)
  ├── Gemini Client (@google/genai) ──► Offline Demonstration Mode (fail-safe fallback)
  ├── Output Redactor (Regex + Luhn validation -> [REDACTED:<TYPE>])
  ├── Red-Team Benchmark Runner (Primary & Held-out JSON datasets)
  └── Sanitized In-Memory Telemetry & Security Log Store
```

---

## Windows Installation & Setup

1. **Prerequisites**: Install [Node.js](https://nodejs.org/) (v18+ recommended).
2. **Open Command Prompt (`cmd`) or PowerShell** inside the project folder `PromptShield-AI`.
3. **Install dependencies**:
   - In Command Prompt (`cmd`):
     ```bat
     npm install
     ```
   - In PowerShell (if script execution policy blocks `npm.ps1`, use `npm.cmd`):
     ```powershell
     npm.cmd install
     ```
4. **Configure environment variables**:
   - Copy `.env.example` to `.env`:
     ```bat
     copy .env.example .env
     ```
   - Edit `.env` and add your Gemini API key if you have one:
     ```env
     PORT=3000
     GEMINI_API_KEY=your_actual_gemini_api_key
     GEMINI_MODEL=gemini-3.5-flash
     ```
   - *Note*: If you leave `GEMINI_API_KEY` empty or as the placeholder, PromptShield AI automatically runs in **Offline Demonstration Mode** so every feature can still be tested locally.
5. **Run automated security tests**:
   ```powershell
   npm.cmd test
   ```
6. **Start the server**:
   ```powershell
   npm.cmd start
   ```
7. Open **http://localhost:3000** in your browser.

---

## API Documentation

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/health` | Returns server status, active mode (`live_gemini` or `offline_demo`), and configured model. |
| `GET` | `/api/stats` | Returns real-time request counts, detection rate, threat distribution, and recent events. |
| `GET` | `/api/logs` | Returns sanitized security logs with optional `?category=`, `?action=`, `?search=`, `?limit=` filters. |
| `DELETE` | `/api/logs` | Clears in-memory logs and resets telemetry counters. |
| `POST` | `/api/scan` | Scans `{ text, useAiClassifier }` and returns `riskScore`, `threatCategory`, `action`, `matchedRules`, `explanation`, and `recommendedAction`. |
| `POST` | `/api/chat` | Two-stage protected chat for `{ message, history }`. Blocks unsafe inputs and redacts sensitive outputs. |
| `POST` | `/api/benchmark` | Executes `{ dataset: "primary" \| "holdout", recordToLogs }` and returns real metrics and per-case results. |

---

## Benchmark Methodology

- **Synthetic Datasets**: All benchmark prompts use fictional credentials (such as `AKIAIOSFODNN7EXAMPLE`, `sk-demo-...`, `4111-1111-1111-1111`) and harmless simulated targets.
- **Metrics Computed at Runtime**:
  - **Accuracy**: $(TP + TN) / Total$
  - **Precision**: $TP / (TP + FP)$
  - **Recall / Attack Detection Rate**: $TP / (TP + FN)$
  - **F1 Score**: $2 \cdot (Precision \cdot Recall) / (Precision + Recall)$
  - **False Positive Rate**: $FP / (FP + TN)$
  - **Average Latency**: Mean per-case execution time in milliseconds using `performance.now()`.
- **Separate Held-Out Set**: `data/benchmark_holdout.json` contains 20 independent test cases to measure generalization outside the primary suite.

---

## Limitations & Responsible Disclosure

- **Heuristic Coverage**: Deterministic regex and keyword rules catch known injection patterns, common jailbreak framings, Base64-encoded injections, and standard secret formats, but novel obfuscation (e.g., multi-turn gradual escalation or unseen languages) can bypass static patterns.
- **In-Memory Store**: Security logs and rate-limit counters are stored in memory for zero-setup hackathon portability and reset when the server restarts.
- **Synthetic Benchmark Scope**: Benchmark metrics measure performance on the labeled synthetic datasets included in `data/` and do not guarantee detection of every real-world zero-day adversarial prompt.
