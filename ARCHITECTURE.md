# Architecture

    React (*.jsx) -> FastAPI (main.py) -> engine.py -> tool registry
                                                      |-> threat.py  codeguard.py  logs.py  shield.py
                                                      |-> ai.py (Gemini)   reports.py
                                              db.py (SQLite)   security.py (redaction, SSRF guard, rate limit)

## Workflow states
`planned | awaiting_approval -> running -> completed | failed` (failed can be retried; finished steps are not rerun).
Each step records status, attempts, output or error. Only transient errors are retried.

## Decisions
- **Rules first, AI optional.** The app works without a key, and every security finding comes from a scanner, not a model.
- **Plans are validated.** Unknown tools are rejected, and a model cannot introduce a URL the user did not type.
- **Approval** is required for steps that contact another system (website audit, dependency lookup).
- **SSRF:** Shield resolves a host once, rejects non-public addresses, and connects to that address. No redirects.
- **Uploads:** size, type and zip-path limits; scanner config files are dropped; code is never executed.
- **CSRF / DNS rebinding:** writes need a custom header; the Host header is allow-listed.
- To add a tool, write a function and register it in `engine.TOOLS`.
