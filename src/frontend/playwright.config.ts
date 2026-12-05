import { defineConfig, devices } from "@playwright/test";

export default defineConfig({
  testDir: "./tests/e2e",
  fullyParallel: true,
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 2 : 0,
  workers: process.env.CI ? 4 : undefined,
  reporter: "list",
  outputDir: "node_modules/.playwright-results",
  use: {
    baseURL: "http://localhost:5173",
    trace: "off",
    screenshot: "off",
    video: "off",
  },
  projects: [
    {
      name: "chromium",
      use: { ...devices["Desktop Chrome"] },
    },
  ],
  webServer: {
    // CI reuses the exact platform bundle that is also put into router packages.
    // Local development can still use Vite's dev server without a build step.
    command: process.env.PW_PREVIEW_DIR
      ? 'bun --bun run preview --host 127.0.0.1 --port 5173 --strictPort --outDir "$PW_PREVIEW_DIR"'
      : "bun --bun run dev:frontend --host 127.0.0.1 --port 5173 --strictPort",
    url: "http://localhost:5173",
    reuseExistingServer: !process.env.CI,
  },
});
