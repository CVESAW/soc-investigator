import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// The frontend NEVER talks to Elasticsearch. All data goes through the backend,
// proxied here in dev so the browser only ever sees same-origin /api requests.
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      // VITE_API_TARGET is set by docker-compose.yml, where the backend is
      // another container rather than a local port.
      "/api": { target: process.env.VITE_API_TARGET ?? "http://127.0.0.1:8000", changeOrigin: true },
    },
  },
});
