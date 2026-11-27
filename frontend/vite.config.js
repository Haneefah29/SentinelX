import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// The dev server forwards any request starting with /api to the FastAPI
// backend. The browser only ever talks to one origin (localhost:5173),
// so we don't need to open up CORS on the backend.
export default defineConfig({
  plugins: [react()],
  server: {
    host: "127.0.0.1",
    port: 5173,
    strictPort: true,
    proxy: {
      "/api": "http://127.0.0.1:8000",
    },
  },
});
