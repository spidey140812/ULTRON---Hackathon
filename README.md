# ULTRON
**Think. Detect. Defend. Execute.** A defensive security and workflow automation web app (React + FastAPI + SQLite).

## Put it online
**Design preview (GitHub Pages):** repository Settings → Pages → Source "Deploy from a branch" → `main` and `/ (root)` → Save.
The link is `https://USERNAME.github.io/REPO/`. It shows the animation and screens, but the tools cannot run there.

**Working app (Render, free plan):**
1. Sign in at https://render.com with GitHub.
2. New → Blueprint → pick this repository → Apply. `render.yaml` holds the settings.
3. Copy the `https://….onrender.com` address into `live_url.txt` on GitHub and commit.

On the free plan the app sleeps after 15 idle minutes (about a minute to wake) and its data is erased then.
In public mode each browser sees only its own data. If you add `GEMINI_API_KEY` in Render, every visitor uses your quota.

## Run it
Needs Python 3.11+. The web app is already built (`index.html`, `app.js`, `app.css`).

    python -m venv .venv
    source .venv/bin/activate        # Windows: .venv\Scripts\activate
    pip install -r requirements.txt
    cp .env.example .env             # Windows: copy .env.example .env
    uvicorn main:app --port 8000

Open http://localhost:8000. API docs are at http://localhost:8000/docs.
To change the web app (Node 20+): `npm install`, then `npm run dev`, and `npm run build` when done.

## Optional integrations
| Feature | How to enable | Without it |
|---|---|---|
| AI chat, AI planning, AI write-ups | `GEMINI_API_KEY` | Rule-based planner and template summaries; chat says it is not configured |
| Semgrep | installed by requirements.txt | Skipped and listed as skipped |
| Gitleaks | install it and put it on PATH | Built-in secret patterns only |
| OSV dependency check | internet access | Report says dependencies were NOT checked |
| Google Safe Browsing | `SAFE_BROWSING_API_KEY` | Report says it was not checked |

## Demo script (under 3 minutes)
1. Home page, then **Showreel** (`#/cinema`).
2. Autonomous Agents → Demo objective → Create plan → Run plan → view and export the report.
3. CodeGuard → Use demo data → tick the box → Run analysis.
4. Sentinel → Use demo data → show the timeline and the critical alert.
5. Reports → export PDF.

The `demo_*` files are synthetic.

## Tests
    python -m pytest
    npm test

## Limits
- Single user. `ULTRON_TOKEN` is a shared access token, not user accounts. Keep it on localhost unless set, and use HTTPS if hosted.
- No web research tool; answers come from the model, your files and the scanners.
- Uploaded source files are stored unmodified in the local database so they can be scanned. Delete them in Settings.
- Redaction is pattern based and can miss unusual secrets. Don't attach sensitive files to AI chat.
- Scanners have limited rule sets. No findings does not mean secure.
