// Copies the build output next to the source so the project stays a single folder.
import { copyFileSync, readdirSync, rmSync } from "node:fs";
for (const f of readdirSync("dist")) copyFileSync(`dist/${f}`, f === "dev.html" ? "index.html" : f);
rmSync("dist", { recursive: true });
