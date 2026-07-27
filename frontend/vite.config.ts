import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// The frontend NEVER talks to Elasticsearch. All data goes through the backend,
// proxied here in dev so the browser only ever sees same-origin /api requests.
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      "/api": { target: "http://127.0.0.1:8000", changeOrigin: true },
    },
  },
});
