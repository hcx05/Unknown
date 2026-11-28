import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import path from "node:path";

export default defineConfig({
  root: path.resolve(__dirname, "web"),
  base: "/",
  plugins: [react(), tailwindcss()],
  build: {
    outDir: path.resolve(__dirname, "foothold/webui"),
    emptyOutDir: true,
    sourcemap: false,
    assetsInlineLimit: 4096,
  },
  server: {
    host: "0.0.0.0",
    port: 3000,
  },
});
