// End-to-end UI tests. Starts the API+UI on a throw-away data dir; no internet needed.
const { defineConfig } = require("@playwright/test");
const path = require("path");
const os = require("os");

const PORT = process.env.CG_E2E_PORT || 8765;
const dataDir = path.join(os.tmpdir(), `cg-e2e-${Date.now()}`);

module.exports = defineConfig({
  testDir: ".",
  timeout: 90_000,
  workers: 1,
  reporter: [["list"]],
  use: { baseURL: process.env.CG_E2E_BASE_URL || `http://127.0.0.1:${PORT}`, trace: "off" },
  webServer: process.env.CG_E2E_BASE_URL ? undefined : {
    command: `python3 -m contextguard serve --host 127.0.0.1 --port ${PORT}`,
    cwd: path.join(__dirname, "..", "..", "src"),
    env: { ...process.env, CG_DATA_DIR: dataDir, CG_LLM_PROVIDER: "none", CG_AUTH: "on", CG_ADMIN_USER: "admin", CG_GIT_ALLOW_LOCAL: "1",
           CG_ADMIN_PASSWORD: process.env.CG_E2E_ADMIN_PASSWORD || "e2e-admin-password" },
    url: `http://127.0.0.1:${PORT}/api/health`,
    timeout: 60_000,
    reuseExistingServer: false,
  },
});
