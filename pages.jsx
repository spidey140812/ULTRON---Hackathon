import { useEffect, useRef, useState } from "react";
import Chart from "chart.js/auto";
import * as api from "./api.js";
import { useAsync, useLoad, Status, Empty, Findings, FilePick } from "./ui.jsx";
import { demoUrl, demoMessage, demoCode, demoLog } from "./demo.js";

const SEV = ["critical", "high", "medium", "low", "info"];
const COLORS = ["#ff5d8f", "#ff9d5c", "#b48cff", "#5b7cff", "#5a5f8a"];
const when = (t) => new Date(t * 1000).toLocaleString();

function Graph({ config }) {
  const ref = useRef(null);
  const key = JSON.stringify(config);
  useEffect(() => {
    Chart.defaults.color = "#a5a3c4"; Chart.defaults.borderColor = "#ffffff12";
    const c = new Chart(ref.current, { ...JSON.parse(key), });
    return () => c.destroy();
  }, [key]);
  return <div className="graph"><canvas ref={ref} /></div>;
}

export function Overview() {
  const a = useLoad("/api/overview");
  const d = a.data;
  return <>
    <Status a={a} />
    {d && <>
      <div className="tiles">{[["Reports", d.reports], ["Workflows", d.workflows], ["Completed", d.completed], ["Critical + high", d.severity.critical + d.severity.high]].map(([k, v]) => <div className="card tile" key={k}><b>{v}</b><span>{k}</span></div>)}</div>
      {!d.reports ? <Empty>No reports yet. Try <a href="#/threat">ThreatScan</a> or <a href="#/sentinel">Sentinel</a> with demo data.</Empty> :
        <div className="grid2">
          <div className="card"><h3>Findings by severity</h3><Graph config={{ type: "bar", data: { labels: SEV, datasets: [{ data: SEV.map((s) => d.severity[s]), backgroundColor: COLORS, borderRadius: 6 }] }, options: { maintainAspectRatio: false, plugins: { legend: { display: false } } } }} /></div>
          <div className="card"><h3>Reports by module</h3><Graph config={{ type: "doughnut", data: { labels: Object.keys(d.kinds), datasets: [{ data: Object.values(d.kinds), backgroundColor: COLORS, borderWidth: 0 }] }, options: { maintainAspectRatio: false, cutout: "68%" } }} /></div>
          <div className="card wide"><h3>Recent reports</h3>{d.recent.map((r) => <a className="line" key={r.id} href={`#/reports?${r.id}`}><b>{r.title}</b><span>{r.scope}</span><small>{when(r.created)}</small></a>)}</div>
        </div>}
    </>}
  </>;
}

export function Workspace() {
  const [conv, setConv] = useState(null), [msgs, setMsgs] = useState([]), [text, setText] = useState(""), [file, setFile] = useState(null), [fileKey, setKey] = useState(0);
  const list = useLoad("/api/conversations", conv), a = useAsync();
  const open = async (id) => { setConv(id); setMsgs(id ? (await a.run(() => api.get(`/api/conversations/${id}/messages`))) || [] : []); };
  const send = async (e) => {
    e.preventDefault();
    const message = text.trim(); if (!message) return;
    const r = await a.run(() => api.post("/api/chat", { message, conversation_id: conv, file_id: file?.id }));
    if (r) { setMsgs((m) => [...m, { role: "user", content: message }, { role: "assistant", content: r.reply }]); setConv(r.conversation_id); setText(""); setFile(null); setKey((k) => k + 1); }
  };
  const save = () => { const l = document.createElement("a"); l.href = URL.createObjectURL(new Blob([msgs.map((m) => `## ${m.role}\n\n${m.content}`).join("\n\n")], { type: "text/markdown" })); l.download = "conversation.md"; l.click(); };
  return <div className="chatgrid">
    <aside className="card">
      <button className="pill small" onClick={() => open(null)}>+ New chat</button>
      {(list.data || []).map((c) => <div key={c.id} className="row between"><button className={`linkbtn ${c.id === conv ? "on" : ""}`} onClick={() => open(c.id)}>{c.title}</button><button className="linkbtn" aria-label="Delete conversation" onClick={async () => { await api.del(`/api/conversations/${c.id}`); if (c.id === conv) open(null); list.reload(); }}>✕</button></div>)}
    </aside>
    <div className="card chat">
      {!msgs.length && <Empty>Ask a question or attach a text file. Chat needs a Gemini key on the server. To run tools and make documents, use <a href="#/agents">Autonomous Agents</a>.</Empty>}
      {msgs.map((m, i) => <div key={i} className={`msg ${m.role}`}>{m.content}</div>)}
      <Status a={a} />
      <form onSubmit={send}>
        <textarea value={text} onChange={(e) => setText(e.target.value)} placeholder="Message ULTRON…" rows={3} />
        <FilePick key={fileKey} onFile={setFile} />
        <div className="row"><button className="pill small" disabled={a.busy}>Send</button>{!!msgs.length && <button type="button" className="ghost" onClick={save}>Export chat</button>}</div>
      </form>
    </div>
  </div>;
}

function Plan({ wf, onRun, busy }) {
  const last = wf.steps.filter((s) => s.result?.report_id);
  const [report, setReport] = useState(null);
  useEffect(() => { setReport(null); }, [wf.id]);
  return <div className="card">
    <div className="row between"><h3>{wf.objective}</h3><span className={`sev ${wf.status}`}>{wf.status.replace("_", " ")}</span></div>
    <small>{wf.category} · planned by {wf.planner}</small>
    <ol className="steps">{wf.steps.map((s, i) => <li key={i} className={s.status}>
      <b>{s.tool}</b>{s.needs_approval && <span className="tag">needs approval</span>}<span>{s.status}{s.attempts > 1 ? ` · ${s.attempts} attempts` : ""}</span>
      <small>{Object.entries(s.args).filter(([k]) => k !== "objective").map(([k, v]) => `${k}: ${String(v).slice(0, 80)}`).join(", ")}</small>
      {s.error && <div className="error">{s.error}</div>}
      {s.result?.text && <pre>{s.result.text}</pre>}
    </li>)}</ol>
    <div className="row">
      {wf.status === "planned" && <button className="pill small" disabled={busy} onClick={() => onRun(false)}>Run plan</button>}
      {(wf.status === "awaiting_approval" || wf.status === "failed") && <button className="pill small" disabled={busy} onClick={() => onRun(true)}>{wf.status === "failed" ? "Approve and retry" : "Approve and run"}</button>}
      {last.map((s, i) => <button key={i} className="ghost" onClick={async () => setReport(await api.get(`/api/reports/${s.result.report_id}`))}>View {s.tool} report</button>)}
    </div>
    <Findings report={report} />
  </div>;
}

export function Agents() {
  const [objective, setObjective] = useState(""), [file, setFile] = useState(null), [wf, setWf] = useState(null);
  const a = useAsync();
  return <>
    <div className="card">
      <textarea rows={3} value={objective} onChange={(e) => setObjective(e.target.value)} placeholder="Example: Check this link and write a report: http://…" />
      <FilePick onFile={setFile} sample={["auth.log", demoLog]} />
      <div className="row">
        <button className="pill small" disabled={a.busy || objective.length < 3} onClick={async () => { const r = await a.run(() => api.post("/api/workflows", { objective, file_id: file?.id })); if (r) setWf(r); }}>Create plan</button>
        <button className="ghost" onClick={() => setObjective(`Check ${demoUrl} for phishing and make a report document`)}>Demo objective</button>
      </div>
      <Status a={a} />
    </div>
    {wf ? <Plan wf={wf} busy={a.busy} onRun={async (approved) => {
      setWf({ ...wf, status: "running" });
      const poll = setInterval(() => api.get(`/api/workflows/${wf.id}`).then((w) => w.status === "running" && setWf(w)).catch(() => {}), 700);
      const r = await a.run(() => api.post(`/api/workflows/${wf.id}/run`, { approved }));
      clearInterval(poll);
      setWf(r || (await api.get(`/api/workflows/${wf.id}`)));
    }} /> : <Empty>Describe an objective. You see the plan before anything runs.</Empty>}
  </>;
}

export function Threat() {
  const [url, setUrl] = useState(""), [msg, setMsg] = useState("");
  const a = useAsync();
  return <>
    <div className="grid2">
      <form className="card" onSubmit={(e) => { e.preventDefault(); a.run(() => api.post("/api/threat/url", { url })); }}>
        <h3>Suspicious link</h3><input value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://…" required />
        <div className="row"><button className="pill small" disabled={a.busy}>Analyze</button><button type="button" className="ghost" onClick={() => setUrl(demoUrl)}>Demo</button></div>
        <p className="note">The link is never opened.</p>
      </form>
      <form className="card" onSubmit={(e) => { e.preventDefault(); a.run(() => api.post("/api/threat/message", { text: msg })); }}>
        <h3>Suspicious message</h3><textarea rows={4} value={msg} onChange={(e) => setMsg(e.target.value)} required placeholder="Paste the text" />
        <div className="row"><button className="pill small" disabled={a.busy}>Analyze</button><button type="button" className="ghost" onClick={() => setMsg(demoMessage)}>Demo</button></div>
      </form>
    </div>
    <Status a={a} /><Findings report={a.data} />
  </>;
}

function Scanner({ endpoint, sample, accept, consent, extra, children }) {
  const [file, setFile] = useState(null), [ok, setOk] = useState(false);
  const a = useAsync();
  return <>
    <div className="card">
      <FilePick onFile={setFile} sample={sample} accept={accept} />
      <label className="check"><input type="checkbox" checked={ok} onChange={(e) => setOk(e.target.checked)} />{consent}</label>
      <button className="pill small" disabled={!file || !ok || a.busy} onClick={() => a.run(() => api.post(endpoint, { file_id: file.id, authorized: ok }))}>Run analysis</button>
      {extra && <p className="note">{extra}</p>}
      <Status a={a} />
    </div>
    {a.data && children?.(a.data)}
    <Findings report={a.data} />
  </>;
}
export const CodeGuard = () => <Scanner endpoint="/api/code/scan" sample={["demo_app.py", demoCode]} consent="I own this code or am authorized to review it." extra="Upload one source file or a .zip. Code is never executed. Pinned dependency names and versions are sent to OSV." />;
export const Sentinel = () => <Scanner endpoint="/api/logs/analyze" sample={["auth.log", demoLog]} accept=".log,.txt,.csv" consent="I am authorized to analyze these logs." extra="Linux auth logs, web access logs and timestamped text.">
  {(d) => !!d.timeline.length && <div className="card"><h3>Event timeline</h3><Graph config={{ type: "bar", data: { labels: d.timeline.map((t) => t.time), datasets: [["auth_fail", 0], ["auth_ok", 3], ["web_probe", 1], ["privilege", 2], ["other", 4]].map(([k, c]) => ({ label: k, data: d.timeline.map((t) => t[k] || 0), backgroundColor: COLORS[c] })) }, options: { maintainAspectRatio: false, scales: { x: { stacked: true }, y: { stacked: true } } } }} /></div>}
</Scanner>;

export function Shield() {
  const [url, setUrl] = useState(""), [ok, setOk] = useState(false);
  const a = useAsync();
  return <>
    <form className="card" onSubmit={(e) => { e.preventDefault(); a.run(() => api.post("/api/shield/audit", { url, authorized: ok })); }}>
      <input value={url} onChange={(e) => setUrl(e.target.value)} placeholder="yoursite.com" required />
      <label className="check"><input type="checkbox" checked={ok} onChange={(e) => setOk(e.target.checked)} />I own this website or have permission to assess it.</label>
      <button className="pill small" disabled={!ok || a.busy}>Audit</button>
      <p className="note">One passive request and a TLS handshake. No exploitation, brute force or crawling.</p>
      <Status a={a} />
    </form>
    <Findings report={a.data} />
  </>;
}

export function Reports() {
  const a = useLoad("/api/reports");
  const [id, setId] = useState(location.hash.split("?")[1] || "");
  const v = useAsync();
  const list = a.data || [], sel = list.find((r) => r.id === id);
  const later = sel ? list.filter((r) => r.id !== sel.id && r.kind === sel.kind && r.scope === sel.scope && r.created > sel.created) : [];
  return <>
    <Status a={a} />
    {a.data && !list.length && <Empty>No reports yet.</Empty>}
    {!!list.length && <div className="card">{list.map((r) => <div key={r.id} className="row between"><button className={`line linkbtn ${r.id === id ? "on" : ""}`} onClick={() => setId(r.id)}><b>{r.title}</b><span>{r.scope}</span><small>{when(r.created)}</small></button><button className="linkbtn" aria-label="Delete report" onClick={async () => { await api.del(`/api/reports/${r.id}`); a.reload(); }}>✕</button></div>)}</div>}
    {!!later.length && <button className="ghost" onClick={async () => { await v.run(() => api.post(`/api/reports/${id}/verify/${later[0].id}`, {})); a.reload(); }}>Verify against latest rescan</button>}
    <Status a={v} /><Findings report={sel} />
  </>;
}

export function History() {
  const a = useLoad("/api/workflows");
  return <><Status a={a} />{a.data && !a.data.length && <Empty>No workflows yet.</Empty>}
    {(a.data || []).map((w) => <details className="card" key={w.id}><summary><span className={`sev ${w.status}`}>{w.status}</span> {w.objective} <small>{when(w.created)}</small></summary>
      {w.history.map(([t, e], i) => <div className="line" key={i}><small>{new Date(t * 1000).toLocaleTimeString()}</small><span>{e}</span></div>)}</details>)}</>;
}

export function Integrations() {
  const a = useLoad("/api/status");
  return <><Status a={a} /><div className="tiles">{Object.entries(a.data?.integrations || {}).map(([k, on]) => <div className="card tile" key={k}><b className={on ? "good" : "off"}>{on ? "Ready" : "Off"}</b><span>{k}</span></div>)}</div>
    <p className="note">“Ready” means installed or a key is present, not that a live call was tested. Add keys in .env.</p>
    <div className="card"><h3>Registered tools</h3>{a.data?.tools.map((t) => <div className="line" key={t.name}><b>{t.name}</b><span>{t.description}</span>{t.approval && <small>approval</small>}</div>)}</div></>;
}

export function Settings() {
  const mem = useLoad("/api/memory"), files = useLoad("/api/files"), audit = useLoad("/api/audit");
  const [note, setNote] = useState(""), [token, setToken] = useState("");
  const a = useAsync();
  return <>
    <div className="card"><h3>Access token</h3><p className="note">Only needed if the server sets ULTRON_TOKEN. Kept for this browser tab.</p><div className="row"><input type="password" value={token} onChange={(e) => setToken(e.target.value)} /><button className="ghost" onClick={() => { try { sessionStorage.setItem("ultron-token", token); } catch {} location.reload(); }}>Save</button></div></div>
    <div className="card"><h3>Project memory</h3><div className="row"><input value={note} onChange={(e) => setNote(e.target.value)} placeholder="A note ULTRON should use in chat" /><button className="ghost" disabled={!note} onClick={async () => { if (await a.run(() => api.post("/api/memory", { text: note }))) { setNote(""); mem.reload(); } }}>Add</button></div>
      {(mem.data || []).map((m) => <div className="line" key={m.id}><span>{m.text}</span><button className="linkbtn" onClick={async () => { await api.del(`/api/memory/${m.id}`); mem.reload(); }}>Delete</button></div>)}<Status a={a} /></div>
    <div className="card"><h3>Uploaded files</h3>{(files.data || []).map((f) => <div className="line" key={f.id}><span>{f.name}</span><small>{f.size} bytes</small><button className="linkbtn" onClick={async () => { await api.del(`/api/files/${f.id}`); files.reload(); }}>Delete</button></div>)}{files.data && !files.data.length && <Empty>None.</Empty>}</div>
    <div className="card"><h3>Audit log</h3>{(audit.data || []).slice(0, 30).map((e) => <div className="line" key={e.id}><small>{when(e.created)}</small><b>{e.action}</b><span>{e.detail}</span></div>)}</div>
  </>;
}
