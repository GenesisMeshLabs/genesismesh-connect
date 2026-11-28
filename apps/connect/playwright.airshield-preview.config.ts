import { defineConfig } from "@playwright/test";
import base from "./playwright.config";

// Exercise the shipped Vite output, including CSP and both real entry pages.
export default defineConfig({
  ...base,
  testMatch: "**/airshield*.spec.ts",
  outputDir: "test-results/airshield-preview",
  webServer: {
    command: "npx vite preview --host 127.0.0.1 --port 1431 --strictPort",
    url: "http://127.0.0.1:1431/airshield-workshop.html",
    reuseExistingServer: false,
    timeout: 30000,
  },
});
