import { useCallback, useEffect, useState } from "react";
import * as api from "./api.js";

export function useAsync() {
  const [s, set] = useState({ busy: false, error: "", data: null });
  const run = useCallback(async (fn) => {
    set((p) => ({ ...p, busy: true, error: "" }));
    try { const data = await fn(); set({ busy: false, error: "", data }); return data; }
    catch (e) { set((p) => ({ ...p, busy: false, error: e.message })); }
  }, []);
  return { ...s, run };
}
export function useLoad(url, key) {
  const a = useAsync();
  const reload = useCallback(() => a.run(() => api.get(url)), [url, a.run]);
  useEffect(() => { reload(); }, [reload, key]);
  return { ...a, reload };
}
export const Status = ({ a }) => <>
  {a.busy && <div className="loading"><i />Working…</div>}
  {a.error && <div className="error" role="alert">{a.error}</div>}
</>;
export const Empty = ({ children }) => <div className="empty">{children}</div>;

export function Findings({ report }) {
  const exp = useAsync();
  if (!report) return null;
  const id = report.report_id || report.id;
  return (
    <div className="card report">
      <div className="row between">
        <div>
          <h3>{report.verdict || report.title || "Results"}</h3>
          <small>{report.scope}</small>
        </div>
        <div className="row">{["pdf", "docx", ...(report.kind === "document" ? ["pptx"] : [])].map((f) => <button key={f} className="ghost" onClick={() => exp.run(() => api.download(id, f))}>Export {f.toUpperCase()}</button>)}</div>
      </div>
      <Status a={exp} />
      {report.summary && <p><span className="tag">Observed</span> {report.summary}</p>}
      {report.kind === "document" ? <pre>{report.text}</pre> : <>
        {!report.findings.length && <Empty>No findings from these checks. That is not proof of safety.</Empty>}
        {report.findings.map((f, i) => (
          <details key={i} open={i < 2}>
            <summary><span className={`sev ${f.severity}`}>{f.severity}</span> {f.title} <small>{f.location}</small></summary>
            <dl>
              <dt>Evidence</dt><dd className="pre">{f.evidence}</dd>
              <dt>Impact / interpretation</dt><dd>{f.impact}</dd>
              <dt>Fix</dt><dd>{f.remediation}</dd>
              <dt>Confidence · status</dt><dd>{f.confidence} · {f.status}</dd>
            </dl>
          </details>
        ))}
      </>}
      <p className="note">Tools: {report.tools.join(" · ") || "workflow"}<br />{report.limitations}</p>
    </div>
  );
}

export function FilePick({ onFile, accept, sample }) {
  const up = useAsync();
  const [name, setName] = useState("");
  const take = (file) => file && up.run(async () => { const f = await api.upload(file); setName(f.name); onFile(f); return f; });
  return <div>
    <label className="drop" onDragOver={(e) => e.preventDefault()} onDrop={(e) => { e.preventDefault(); take(e.dataTransfer.files[0]); }}>
      <input type="file" accept={accept} onChange={(e) => take(e.target.files[0])} />
      {name ? `Selected: ${name}` : "Choose or drop a file (max 5 MB)"}
    </label>
    {sample && <button className="ghost" onClick={() => take(new File([sample[1]], sample[0]))}>Use demo data</button>}
    <Status a={up} />
  </div>;
}
