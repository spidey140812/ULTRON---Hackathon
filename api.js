const headers = (json) => {
  const h = { "X-Ultron": "1" };
  let t = "";
  try { t = sessionStorage.getItem("ultron-token") || ""; } catch {}
  if (t) h.Authorization = `Bearer ${t}`;
  if (json) h["Content-Type"] = "application/json";
  return h;
};
async function handle(r) {
  if (!r.ok) {
    const b = await r.json().catch(() => ({}));
    throw new Error(typeof b.detail === "string" ? b.detail : r.status === 422 ? "Please check what you entered." : `Request failed (${r.status})`);
  }
  return r;
}
const send = (url, opts) => fetch(url, opts).catch(() => { throw new Error("Cannot reach the ULTRON server."); }).then(handle);
export const get = (u) => send(u, { headers: headers() }).then((r) => r.json());
export const post = (u, body) => send(u, { method: "POST", headers: headers(true), body: JSON.stringify(body) }).then((r) => r.json());
export const del = (u) => send(u, { method: "DELETE", headers: headers() }).then((r) => r.json());
export const upload = (file) => { const f = new FormData(); f.append("file", file); return send("/api/files", { method: "POST", headers: headers(), body: f }).then((r) => r.json()); };
export async function download(id, format) {
  const blob = await (await send(`/api/reports/${id}/export?format=${format}`, { headers: headers() })).blob();
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob); a.download = `ultron-report.${format}`; a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
