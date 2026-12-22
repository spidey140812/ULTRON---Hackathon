import { useEffect, useRef, useState } from "react";
import { Fx } from "./fx.jsx";
import { clock, ease } from "./util.js";

function useSeen(forced) {
  const ref = useRef(null);
  const [seen, setSeen] = useState(false);
  useEffect(() => {
    if (forced !== undefined) return;
    const o = new IntersectionObserver(([e]) => setSeen(e.isIntersecting), { threshold: 0.35 });
    o.observe(ref.current);
    return () => o.disconnect();
  }, [forced]);
  // In the showreel, switch on one frame late so the first scene still animates in.
  useEffect(() => {
    if (forced === undefined) return;
    const id = requestAnimationFrame(() => setSeen(forced));
    return () => cancelAnimationFrame(id);
  }, [forced]);
  return [ref, seen];
}

function Section({ i, scene, className, children }) {
  const [ref, on] = useSeen(scene === undefined ? undefined : scene === i);
  return <section ref={ref} className={`sec ${className} ${on ? "in" : ""} ${scene > i ? "past" : ""}`}>{children(on)}</section>;
}

export function Phone({ active }) {
  const [s, setS] = useState(0);
  useEffect(() => {
    if (!active) return setS(0);
    const id = setInterval(() => setS((x) => x + 1), 1000);
    return () => clearInterval(id);
  }, [active]);
  return (
    <div className="phone">
      <div className="ph-top"><span>⚙</span><b>ULTRON</b><i /></div>
      <div className="timer">{clock(s)}</div>
      <div className="chip">◉ Sentinel mode</div>
      <Fx type="globe" active={active} />
      <a className="ring" href="#/agents"><b>Λ</b><small>Execute</small></a>
    </div>
  );
}

function Count({ to, active, label }) {
  const [n, setN] = useState(0);
  useEffect(() => {
    if (!active) return setN(0);
    let raf, t0;
    const f = (now) => { t0 ??= now; const p = ease((now - t0) / 1300); setN(Math.round(to * p)); if (p < 1) raf = requestAnimationFrame(f); };
    raf = requestAnimationFrame(f);
    return () => cancelAnimationFrame(raf);
  }, [active, to]);
  return <div className="count"><b>{n}</b><span>{label}</span></div>;
}

const Nav = () => (
  <nav className="topbar">
    <b className="logo">ULTRON</b>
    <div className="links"><a href="#/threat">ThreatScan</a><a href="#/code">CodeGuard</a><a href="#/sentinel">Sentinel</a><a href="#/shield">Shield</a><a href="#/cinema">Showreel</a></div>
    <a className="pill small" href="#/overview">Open console</a>
  </nav>
);

export default function Landing({ scene }) {
  return (
    <div className={`landing ${scene === undefined ? "" : "staged"}`}>
      <Nav />
      <Section i={0} scene={scene} className="hero">{(on) => <>
        <Fx type="arc" active={on} />
        <h1 aria-label="ULTRON">{[..."ULTRON"].map((c, i) => <span key={i} aria-hidden="true" style={{ "--i": i, "--d": i - 2.5 }}>{c}</span>)}</h1>
        <div className="under r1">
          <p>AI THAT DEFENDS AND DELIVERS</p>
          <a className="pill" href="#/overview">Launch ULTRON</a>
          <small>Defensive use on systems you are authorized to assess</small>
        </div>
      </>}</Section>
      <Section i={1} scene={scene} className="split">{(on) => <>
        <div className="floor" />
        <div className="copy r1">
          <h2>Think.<br />Detect.<br />Defend.</h2>
          <p>Give it an objective. It plans the steps, runs real tools and records every result.</p>
          <a className="pill" href="#/agents">Start a workflow</a>
        </div>
        <Phone active={on} />
      </>}</Section>
      <Section i={2} scene={scene} className="center">{(on) => <>
        <Fx type="comet" active={on} />
        <div className="under r1"><h2>Evidence first</h2><p>Every finding carries its evidence, confidence and limits. Secrets are redacted from reports.</p></div>
        <div className="cards r2"><a href="#/code"><b>CodeGuard</b>Static analysis, secrets, dependencies</a><a href="#/sentinel"><b>Sentinel</b>Log triage and timelines</a></div>
      </>}</Section>
      <Section i={3} scene={scene} className="center">{(on) => <>
        <Fx type="eclipse" active={on} />
        <div className="under r1"><h2>You stay in control</h2><p>Sensitive steps wait for your approval. Nothing runs from the code you upload.</p></div>
        <div className="icons">{[["⛨", "Approval gate"], ["◌", "Redaction"], ["≡", "Audit log"], ["⌫", "Delete anytime"], ["⊘", "No exploitation"]].map(([a, b], i) => <div key={b} style={{ "--i": i }}><em>{a}</em>{b}</div>)}</div>
      </>}</Section>
      <Section i={4} scene={scene} className="center world">{(on) => <>
        <Fx type="globe" active={on} />
        <div className="stats"><Count active={on} to={7} label="workflow tools" /><Count active={on} to={4} label="security scanners" /></div>
        <div className="under r1"><h2>One command center</h2><p>Links, messages, code, logs and website settings in one place.</p></div>
      </>}</Section>
      <Section i={5} scene={scene} className="cta">{(on) => <>
        <div className="floor" />
        <div className="ctahead r1"><h2>Ready to put ULTRON<br />on watch?</h2><a className="pill" href="#/overview">Open the console</a></div>
        <Phone active={on} />
      </>}</Section>
    </div>
  );
}
