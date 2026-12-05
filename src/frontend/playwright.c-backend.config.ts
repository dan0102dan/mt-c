import { defineConfig } from "@playwright/test";

import config from "./playwright.config";

// run_e2e_diff.sh starts the C daemon and serves the production bundle.
// Each browser test owns its API mocks; the shared daemon serves static files.
export default defineConfig({
  ...config,
  webServer: undefined,
  retries: 0,
  outputDir: "node_modules/.playwright-results-c-backend",
  use: {
    ...config.use,
    baseURL: process.env.MT_E2E_BASE_URL || "http://localhost:5173",
  },
});
