# 🔥 BrutalAI

**Brutally honest code reviews, security scans, and audits — powered by AI.**

BrutalAI is a Streamlit SaaS application that turns a ZIP file or a public GitHub
repository into an AI-generated code review, an automated security scan, a
quality score benchmarked against defined engineering standards, and a set of
AI developer tools — all exportable as clean, branded PDF reports.

---
#▶️ Live Demo App 👇
https://brutalai-fv7gibybcte8hs6794tmi6.streamlit.app/

## ✨ Features

- **AI Code Review** — Groq-powered analysis (via LangChain) covering
  architecture, quality, and risk, with a parsed Quality Score table.
- **Security Scanner** — pattern-based detection of hardcoded secrets, SQL/command
  injection, insecure deserialization, weak crypto, and more.
- **Charts** — language distribution, comment coverage, per-file complexity,
  and an AI-derived quality radar.
- **Dev Tools** — AI docstring generation, unit test generation, code
  explanation, and optimization suggestions, per file.
- **AI Chat** — ask follow-up questions about the analyzed codebase.
- **User Accounts** — lightweight sidebar login/registration so each user's
  history and audits are kept separate (see [Limitations](#-known-limitations)).
- **Dashboard** — every analysis is logged automatically; track metrics
  (complexity, security issues, file count) across runs over time.
- **Project Audit** — explicitly save a codebase to build a personal,
  ranked leaderboard scored against BrutalAI's defined standards
  (Security, Documentation, Complexity, Structure).
- **Professional PDF Exports** — every report, findings list, file inventory,
  dev-tool result, audit certificate, and dashboard history exports as a
  branded PDF (via `fpdf2`) instead of raw CSV/text.
- **"Twilight" UI** — a cohesive purple/rose theme (`#564A96` / `#B75F67`)
  applied across headers, buttons, cards, and charts.

---

## 🧱 Tech Stack

| Layer          | Choice                                   |
|----------------|-------------------------------------------|
| UI / App       | Streamlit                                  |
| AI Inference   | Groq Cloud, via `langchain-groq`           |
| PDF Reports    | `fpdf2`                                    |
| Charts         | Plotly                                     |
| Repo Cloning   | GitPython                                  |
| Data           | pandas                                     |

---

## 🚀 Deploy on Streamlit Community Cloud

1. Push `app.py`, `requirements.txt`, and this `README.md` to a GitHub repo.
2. Go to [share.streamlit.io](https://share.streamlit.io) and click **New app**,
   pointing it at your repo and `app.py`.
3. Add your Groq API key as a secret — **this is required before the app will work**:

### Adding `GROQ_API_KEY` in Streamlit Cloud Secrets

1. Get a free API key at [console.groq.com/keys](https://console.groq.com/keys).
2. In Streamlit Community Cloud, open your app, click **⋮ (Manage app)** →
   **Settings** → **Secrets**.
3. Add the following, then click **Save**:

   ```toml
   GROQ_API_KEY = "gsk_your_actual_key_here"
   ```

4. The app automatically reboots and picks up the new secret. BrutalAI reads
   it via `st.secrets["GROQ_API_KEY"]` — no key is ever hardcoded in source.

The app will show a clear on-screen error (instead of crashing) if this
secret is missing.

---

## 💻 Run Locally

```bash
pip install -r requirements.txt

mkdir -p .streamlit
cat > .streamlit/secrets.toml << EOF
GROQ_API_KEY = "gsk_your_actual_key_here"
EOF

streamlit run app.py
```

Add `.streamlit/secrets.toml` to your `.gitignore` — never commit real keys.

---

## 🕹️ Using BrutalAI

1. **Log in / Register** in the sidebar, or click **Continue as Guest** to try
   it without an account (guest sessions don't save history or audits).
2. On the **Analyzer** page, upload a project ZIP or paste a public GitHub URL,
   then click **Analyze Project**.
3. Explore the results across **AI Review**, **Security**, **Charts**,
   **Files**, **Dev Tools**, and **AI Chat** — each with a PDF export.
4. Click **Save to Project Audit** to score the project against BrutalAI's
   defined standards and add it to your personal leaderboard.
5. Visit **Dashboard** to see metrics trend across every analysis you've run,
   or **Project Audit** to compare and re-download certificates for saved projects.

Pick your Groq model from the sidebar (defaults to `openai/gpt-oss-120b`).
If Groq updates its model lineup, choose **Custom model ID…** and paste any
valid model ID — the sidebar links to Groq's current model list.

---

## 📂 File Structure

```
.
├── app.py              # Complete application (single-file, modular sections)
├── requirements.txt    # Production dependencies
└── README.md           # This file
```

`app.py` is organized into clearly commented sections: config/theme, data
models, security scanner, code analyzer, AI client, scoring engine, PDF
report engine, auth, session state, chart helpers, sidebar, and one function
per page (Analyzer / Dashboard / Project Audit).

---

## ⚠️ Known Limitations

- **Accounts are session-scoped, not persisted to a database.** User records,
  history, and audits live in `st.session_state` for the current app process,
  exactly as the "mock" login was scoped to be. They reset if the app
  restarts or Streamlit recycles the session. For real multi-user production
  auth, swap `register_user` / `login_user` for a real identity provider
  (e.g. Supabase Auth, Auth0) and a persistent database (e.g. Postgres).
- **GitHub cloning supports public repositories only.**
- **The security scanner is pattern-based (regex), not a full static analysis
  engine** — treat findings as a starting point, not a complete audit.
- **Project Audit rankings are personal**, not compared against other users
  (there's no shared backend) — they rank a user's own saved projects against
  fixed, defined standards.

---

## 🔒 Security Notes

- API keys are read exclusively from `st.secrets` — never hardcoded.
- Passwords are salted and hashed (SHA-256) before storage, even in this
  mock auth layer.
- No `pyngrok`, `subprocess`, or local tunneling code — this app is built
  for direct deployment on Streamlit Community Cloud.
