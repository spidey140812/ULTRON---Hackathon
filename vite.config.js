import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
export default defineConfig({
  base: "./", // works at username.github.io/repo/ as well as on the Python server
  plugins: [react()],
  server: { proxy: { "/api": "http://127.0.0.1:8000" } },
  build: {
    assetsDir: "",
    rollupOptions: { input: "dev.html", output: { entryFileNames: "app.js", assetFileNames: (a) => (a.names?.[0]?.endsWith(".css") ? "app.css" : "[name][extname]") } },
  },
});
