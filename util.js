export const route = (hash) => (hash.replace(/^#\/?/, "").split("?")[0] || "home");
export const clock = (s) => [s / 3600, (s / 60) % 60, s % 60].map((n) => String(Math.floor(n)).padStart(2, "0")).join(":");
export const ease = (t) => 1 - Math.pow(1 - Math.min(Math.max(t, 0), 1), 3);
