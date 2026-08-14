import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    // The backend's CORS regex already allows http://localhost:<port>, so no
    // proxy is required. Kept explicit so the origin is obvious when someone
    // changes the port and wonders why requests start failing.
    host: "localhost",
  },
});
