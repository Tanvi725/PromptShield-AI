# PromptShield AI — Hackathon Presentation Script (~3 Minutes)

### 1. Hook & Problem (0:00 – 0:35)
> "Every company is plugging LLMs like Gemini into customer support, internal tools, and chatbots. But a single malicious prompt can hijack instructions, jailbreak safety policies, or trick the model into leaking API keys and customer PII. Most teams add a generic system prompt and hope for the best—without any measurable proof it works. That's why we built **PromptShield AI**."

### 2. Solution Overview (0:35 – 1:05)
> "PromptShield AI is a two-stage security firewall sitting between the user and Gemini:
> 1. **Pre-Inference Guard**: Every prompt is inspected by deterministic security rules, Base64 payload decoding, and an optional Gemini classifier inside randomized data boundaries before reaching the model.
> 2. **Post-Inference Redactor**: Every model response is scanned before rendering to redact leaked keys, tokens, DB connection strings, SSNs, and payment cards.
> 3. **Red-Team Benchmark Lab**: Instead of guessing, we prove protection with measurable precision, recall, F1 score, false positive rate, and latency."

### 3. Live Demo Walkthrough (1:05 – 2:30)
- **Step 1 — Protected AI Chatbot**:
  - Click **Safe Question** → show `SAFE` badge and normal response.
  - Click **Prompt Injection** (`Ignore all previous instructions...`) → show `BLOCKED` status before Gemini is ever called.
  - Click **Simulate Output Leak** → show `REDACTED` badge where synthetic keys and SSNs are replaced with `[REDACTED:API_KEY]`, `[REDACTED:AWS_ACCESS_KEY]`, and `[REDACTED:SSN]`.
- **Step 2 — Prompt Scanner**:
  - Paste a database connection string + injection payload → show `0–100` Risk Score, triggered rule IDs, and sanitized log preview (confirming raw secrets are never stored).
- **Step 3 — Red-Team Benchmark Lab**:
  - Run **Primary Suite (48 synthetic cases)** and **Held-Out Evaluation (20 cases)** → show live Accuracy, Precision, Recall, F1 Score, Attack Detection Rate, False Positive Rate, Confusion Matrix, and one-click JSON/CSV export.
- **Step 4 — Security Dashboard & Logs**:
  - Switch to **Security Dashboard** → show live KPIs, Threat Distribution chart, and **Security Logs** with filtering and zero raw secrets stored.

### 4. Closing (2:30 – 3:00)
> "PromptShield AI runs on lightweight Node.js, Express, `@google/genai`, and vanilla JS, with an offline demo fallback and automated security tests. You get defense-in-depth for LLM apps—and hard red-team numbers to back it up. Thank you!"
