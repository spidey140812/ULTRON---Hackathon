// Showreel: the landing page on a tilted tablet with a moving camera and studio light.
import { useEffect, useState } from "react";
import Landing from "./Landing.jsx";

const BEATS = [ // [seconds, camera transform]
  [5, "rotateX(16deg) rotateY(-10deg) rotateZ(-6deg) scale(.9)"],
  [3.2, "rotateX(8deg) rotateY(4deg) rotateZ(-2deg) scale(.98)"],
  [2.4, "rotateX(14deg) rotateY(18deg) rotateZ(1deg) scale(.92)"],
  [2.8, "rotateX(18deg) rotateY(20deg) rotateZ(3deg) scale(.96)"],
  [2.8, "rotateX(12deg) rotateY(14deg) rotateZ(4deg) scale(.9)"],
  [3.4, "rotateX(10deg) rotateY(26deg) rotateZ(3deg) scale(.95)"],
];

export default function Cinema() {
  const [beat, setBeat] = useState(0);
  const [size, setSize] = useState(1);
  useEffect(() => {
    const id = setTimeout(() => setBeat((b) => (b + 1) % BEATS.length), BEATS[beat][0] * 1000);
    return () => clearTimeout(id);
  }, [beat]);
  useEffect(() => {
    const fit = () => setSize(Math.min(innerWidth / 1700, innerHeight / 1150));
    fit(); addEventListener("resize", fit);
    return () => removeEventListener("resize", fit);
  }, []);
  return (
    <div className={`cinema beat${beat}`}>
      <div className="wall">{Array.from({ length: 12 }, (_, i) => <i key={i} />)}</div>
      <div className="light" />
      <div className="rig" style={{ transform: `translate(-50%,-50%) scale(${size})` }}>
        <div className="tablet" style={{ transform: BEATS[beat][1] }}>
          <div className="screen" inert=""><Landing scene={beat} /></div>
        </div>
      </div>
      <a className="exit" href="#/home">✕ Exit showreel</a>
    </div>
  );
}
