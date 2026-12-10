import path from "path";
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

const API = process.env.SENTINEL_API_URL || "http://127.0.0.1:8000";

export default defineConfig({
  plugins: [react()],
  resolve: {
    alias: {
      "@": path.resolve(__dirname, "./src"),
    },
  },
  build: {
    rollupOptions: {
      output: {
        manualChunks: {
          react: ["react", "react-dom", "react-router-dom"],
          charts: ["recharts"],
          icons: ["lucide-react"],
        },
      },
    },
  },
  server: {
    port: 5173,
    host: true,
    proxy: {
      "/api": {
        target: API,
        changeOrigin: true,
        xfwd: true, // pass the real browser IP so SENTINEL detections see it
      },
    },
  },
  preview: {
    port: 4173,
    host: true,
    proxy: {
      "/api": { target: API, changeOrigin: true, xfwd: true },
    },
  },
});
