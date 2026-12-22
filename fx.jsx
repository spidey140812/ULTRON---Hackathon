// All hero artwork is drawn on canvas, so it stays sharp at any size and needs no image files.
import { useEffect, useRef } from "react";
import { ease } from "./util.js";

const reduced = () => matchMedia("(prefers-reduced-motion: reduce)").matches;

function arcHorizon(g, w, h, t) {
  const cx = w / 2, R = Math.min(w * 0.36, h * 0.62), cy = h * 0.6 - R;
  const grow = ease(t / 1.5), bloom = ease((t - 0.7) / 1.6);
  const a0 = Math.PI / 2 - grow * 1.42, a1 = Math.PI / 2 + grow * 1.42;
  g.save();
  g.beginPath(); g.arc(cx, cy, R, 0, 7); g.clip();
  const fill = g.createRadialGradient(cx, cy - R * 0.25, R * 0.25, cx, cy, R);
  fill.addColorStop(0, "rgba(8,6,40,0)"); fill.addColorStop(0.72, `rgba(30,20,190,${0.25 * bloom})`); fill.addColorStop(1, `rgba(70,50,255,${0.9 * bloom})`);
  g.fillStyle = fill; g.fillRect(0, 0, w, h);
  g.restore();
  if (h > w) { // tall screens: fade the top of the sphere so only the horizon reads
    g.globalCompositeOperation = "destination-out";
    const fade = g.createLinearGradient(0, h * 0.2, 0, h * 0.52);
    fade.addColorStop(0, "#000"); fade.addColorStop(1, "transparent");
    g.fillStyle = fade; g.fillRect(0, 0, w, h * 0.52);
  }
  g.globalCompositeOperation = "lighter"; g.lineCap = "round";
  for (const [lw, col, blur] of [[22, "rgba(50,30,255,.16)", 40], [7, "rgba(90,70,255,.55)", 30], [2.2, "rgba(225,215,255,1)", 14]]) {
    g.beginPath(); g.arc(cx, cy, R, a0, a1); g.lineWidth = lw; g.strokeStyle = col; g.shadowBlur = blur; g.shadowColor = "#5b45ff"; g.stroke();
  }
  // twin flares climbing the rim, then a small dome with a travelling glint
  for (const side of [-1, 1]) {
    const a = Math.PI / 2 + side * (1.05 + Math.sin(t * 0.5) * 0.08);
    glow(g, cx + Math.cos(a) * R, cy + Math.sin(a) * R, R * 0.2, `rgba(205,150,255,${0.8 * bloom})`);
  }
  const r2 = R * 0.24, y2 = cy + R + r2 * 0.25, sweep = Math.PI * (1.15 + 0.7 * ((t * 0.16) % 1));
  g.shadowBlur = 24; g.lineWidth = 2; g.strokeStyle = `rgba(80,70,255,${0.8 * bloom})`;
  g.beginPath(); g.arc(cx, y2, r2, Math.PI, Math.PI * 2); g.stroke();
  glow(g, cx + Math.cos(sweep) * r2, y2 + Math.sin(sweep) * r2, r2 * 0.75, `rgba(150,140,255,${bloom})`);
}

function glow(g, x, y, r, color) {
  const gr = g.createRadialGradient(x, y, 0, x, y, r);
  gr.addColorStop(0, color); gr.addColorStop(1, "rgba(0,0,0,0)");
  g.shadowBlur = 0; g.fillStyle = gr; g.fillRect(x - r, y - r, r * 2, r * 2);
}

function comet(g, w, h, t) {
  const cx = w / 2, cy = h * 0.32, R = Math.min(w, h) * 0.27 * (0.85 + 0.15 * ease(t / 1.4));
  const gr = g.createRadialGradient(cx - R * 0.4, cy, 0, cx, cy, R);
  gr.addColorStop(0, "rgba(95,60,220,.55)"); gr.addColorStop(1, "rgba(20,14,70,.25)");
  g.fillStyle = gr; g.beginPath(); g.arc(cx, cy, R, 0, 7); g.fill();
  g.strokeStyle = "rgba(150,130,255,.5)"; g.lineWidth = 1.4; g.beginPath(); g.arc(cx, cy, R, -1.2, 0.9); g.stroke();
  const p = ease((t - 0.4) / 1.6), x = cx - R * 0.75 + R * 0.95 * p, y = cy + R * 0.3 - R * 0.55 * p;
  const tail = g.createLinearGradient(x - R * 0.6, y + R * 0.35, x, y);
  tail.addColorStop(0, "rgba(120,90,255,0)"); tail.addColorStop(1, "rgba(255,255,255,.95)");
  g.globalCompositeOperation = "lighter"; g.strokeStyle = tail; g.lineWidth = 5; g.lineCap = "round";
  g.beginPath(); g.moveTo(x - R * 0.6, y + R * 0.35); g.lineTo(x, y); g.stroke();
  glow(g, x, y, R * 0.2, "rgba(235,225,255,.9)");
}

function eclipse(g, w, h, t) {
  const cx = w / 2, cy = h * 0.34, R = Math.min(w, h) * 0.19, p = ease(t / 2);
  g.globalCompositeOperation = "lighter";
  glow(g, cx - R * 0.9, cy, R * 3 * p, "rgba(60,40,255,.75)");
  glow(g, cx - R * 0.95, cy + R * 0.1, R * 1.2 * p, "rgba(215,110,255,.85)");
  g.shadowBlur = 40; g.shadowColor = "#b77cff"; g.fillStyle = `rgba(255,235,255,${p})`;
  g.beginPath(); g.arc(cx, cy, R, 0, 7); g.fill();
  g.globalCompositeOperation = "source-over"; g.shadowBlur = 18; g.shadowColor = "#2a1b9a"; g.fillStyle = "#0b0a2c";
  g.beginPath(); g.arc(cx + R * (0.04 + 0.22 * p), cy, R * 0.985, 0, 7); g.fill();
}

const LAND = [[50, -100, 26], [20, -100, 12], [-12, -60, 22], [-35, -65, 10], [8, 20, 25], [-20, 25, 14], [52, 20, 18], [55, 85, 34], [30, 80, 18], [35, 110, 16], [-25, 134, 16], [68, -40, 10]];
const DOTS = [];
for (let i = 0; i < 5200; i++) {
  const lat = Math.asin(1 - (2 * (i + 0.5)) / 5200), lon = (i * 2.399963) % (Math.PI * 2) - Math.PI;
  const la = (lat * 180) / Math.PI, lo = (lon * 180) / Math.PI;
  if (LAND.some(([a, o, r]) => Math.hypot(la - a, (((lo - o + 540) % 360) - 180) * Math.cos(lat)) < r * (1 + 0.18 * Math.sin(lo / 7) * Math.cos(la / 5)))) DOTS.push([lat, lon]);
}

function globe(g, w, h, t) {
  const small = w < 320, cx = w / 2, cy = small ? h * 0.75 : h * 0.55, R = small ? w * 0.48 : Math.min(w * 0.22, h * 0.36);
  const rise = (1 - ease(t / 1.4)) * R * 0.5;
  g.globalCompositeOperation = "lighter";
  glow(g, cx, cy - R * 0.5 + rise, R * 1.3, "rgba(65,45,255,.55)");
  for (const [lat, lon] of DOTS) {
    const l = lon + t * 0.22, z = Math.cos(lat) * Math.cos(l);
    if (z < 0) continue;
    const x = cx + R * Math.cos(lat) * Math.sin(l), y = cy - R * (Math.sin(lat) * 0.94 - z * 0.33) + rise;
    g.fillStyle = `rgba(${115 + 80 * z},${105 + 70 * z},255,${0.5 + 0.5 * z})`;
    g.fillRect(x, y, small ? 1.8 : 3, small ? 1.8 : 3);
  }
}

const DRAW = { arc: arcHorizon, comet, eclipse, globe };

export function Fx({ type, active, className = "" }) {
  const ref = useRef(null);
  useEffect(() => {
    const c = ref.current, g = c.getContext("2d");
    let raf, start;
    const frame = (now) => {
      start ??= now;
      const dpr = Math.min(devicePixelRatio || 1, 2), w = c.clientWidth, h = c.clientHeight;
      if (c.width !== Math.round(w * dpr)) { c.width = w * dpr; c.height = h * dpr; }
      g.setTransform(dpr, 0, 0, dpr, 0, 0); g.clearRect(0, 0, w, h);
      g.save();
      if (w && h) DRAW[type](g, w, h, reduced() ? 8 : (now - start) / 1000);
      g.restore();
      if (active && !reduced()) raf = requestAnimationFrame(frame);
    };
    if (active) raf = requestAnimationFrame(frame); else g.clearRect(0, 0, c.width, c.height);
    return () => cancelAnimationFrame(raf);
  }, [type, active]);
  return <canvas ref={ref} className={`fx ${className}`} aria-hidden="true" />;
}
