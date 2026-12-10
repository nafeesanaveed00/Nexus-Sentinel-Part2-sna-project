import { defineConfig } from "@playwright/test";

// Isolated stack: throwaway backend on :8002 (temp data dir) + built UI on :4174.
const DATA = process.env.E2E_DATA_DIR || "/tmp/nexus-sentinel-e2e";
export default defineConfig({
  testDir: "./e2e",
  timeout: 60_000,
  workers: 1,
  reporter: [["list"]],
  use: { baseURL: "http://127.0.0.1:4174", viewport: { width: 1600, height: 1000 }, screenshot: "only-on-failure" },
  webServer: [
    {
      command: `rm -rf ${DATA} && mkdir -p ${DATA} && cd ../backend && NEXUS_DATA_DIR=${DATA} NEXUS_DB_PATH=${DATA}/e2e.db SENTINEL_MONITOR_INTERVAL=0 .venv/bin/python -m uvicorn app.main:app --port 8002`,
      url: "http://127.0.0.1:8002/api/health",
      reuseExistingServer: false,
    },
    {
      command: "SENTINEL_API_URL=http://127.0.0.1:8002 npx vite preview --port 4174 --strictPort",
      url: "http://127.0.0.1:4174",
      reuseExistingServer: false,
    },
  ],
});
