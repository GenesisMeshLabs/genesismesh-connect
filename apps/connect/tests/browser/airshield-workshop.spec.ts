import { test, expect, type Page } from "@playwright/test";

// Exercise the actual shipped workshop entry. No native API or DOM reply mocks.
async function start(page: Page) {
  await page.goto("/airshield-workshop.html");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("What can this reading tell you?");
  await expect(page.locator("#sample-source")).toContainText("Synthetic samples only");
}

test("sample entry has no native startup, API calls, stored answers or automatic read", async ({ page }) => {
  const assets: string[] = [];
  const external: string[] = [];
  const errors: string[] = [];
  page.on("pageerror", error => errors.push(error.message));
  page.on("console", message => { if (message.type() === "error") errors.push(message.text()); });
  page.on("response", response => { if (response.status() >= 400) errors.push(`${response.status()} ${new URL(response.url()).pathname}`); });
  page.on("request", request => {
    const url = new URL(request.url());
    assets.push(url.pathname);
    if (url.origin !== "http://127.0.0.1:1431") external.push(url.href);
  });
  await start(page);
  await expect(page.locator("#airshield-results")).toBeHidden();
  await expect(page.locator("#sample-no-snapshot")).toContainText("No sample read yet");
  for (const id of ["a", "b", "c", "d"]) {
    await page.getByLabel("Case", { exact: true }).selectOption(id);
    for (let n = 0; n < 3; n += 1) await page.locator("#sample-read").click();
  }
  expect(external).toEqual([]);
  expect(errors).toEqual([]);
  expect(assets.filter(path => /\/(api\/|src\/(main|startup|home|airshield)\.ts$)|tauri/i.test(path))).toEqual([]);
  expect(await page.evaluate(() => ({ native: "__TAURI_INTERNALS__" in window, local: localStorage.length, session: sessionStorage.length })))
    .toEqual({ native: false, local: 0, session: 0 });
});

test("successful read and missing telemetry remain distinguishable through the shared renderer", async ({ page }) => {
  await start(page);
  await page.getByRole("button", { name: "Read sample", exact: true }).click();
  await expect(page.locator("#airshield-read-at")).toContainText("2026-01-15 10:05:00 UTC");
  await expect(page.locator("#airshield-telemetry-age")).toHaveText("12 seconds at read");
  await expect(page.locator("#airshield-results")).toBeVisible();
  await page.getByLabel("Case", { exact: true }).selectOption("c");
  await expect(page.locator("#airshield-results")).toBeHidden();
  await expect(page.locator("#airshield-incidents")).toBeEmpty();
  await page.locator("#sample-read").click();
  await expect(page.locator("#airshield-telemetry-age")).toHaveText("Not reported");
  await expect(page.locator("#airshield-incidents")).toContainText("Last observed: Not reported");
  await expect(page.locator("#airshield-incidents")).toContainText("Occurrences: Not reported");
  await expect(page.locator("#airshield-incident-count")).toContainText("1 of 1");
  await expect(page.locator("#airshield-empty")).toBeHidden();
});

test("failed refresh retains read time and marks stale data, then recovery clears staleness", async ({ page }, info) => {
  await start(page);
  await page.getByLabel("Case", { exact: true }).selectOption("b");
  await page.locator("#sample-read").click();
  await expect(page.locator("#airshield-read-at")).toContainText("10:02:00 UTC");
  await page.getByRole("button", { name: "Refresh sample" }).click();
  await expect(page.locator("#sample-clock")).toContainText("10:05:00 UTC");
  await expect(page.locator("#airshield-read-at")).toContainText(/Earlier snapshot . refresh failed/);
  await expect(page.locator("#airshield-read-at")).toContainText("10:02:00 UTC");
  await expect(page.locator("#sample-status")).toContainText("earlier snapshot retained");
  await page.screenshot({ path: info.outputPath("workshop-stale-desktop.png"), fullPage: true });
  await page.getByRole("button", { name: "Retry sample" }).click();
  await expect(page.locator("#airshield-read-at")).not.toContainText("refresh failed");
  await expect(page.locator("#airshield-read-at")).toContainText("10:06:00 UTC");
  await expect(page.locator("#airshield-telemetry-age")).toHaveText("3 seconds at read");
});

test("no snapshot on first failure differs from a recovered empty observation list", async ({ page }) => {
  await start(page);
  await page.getByLabel("Case", { exact: true }).selectOption("d");
  await page.locator("#sample-read").click();
  await expect(page.locator("#sample-status")).toContainText("unavailable; no snapshot received");
  await expect(page.locator("#airshield-results")).toBeHidden();
  await expect(page.locator("#sample-no-snapshot")).toContainText("No earlier snapshot");
  await page.getByRole("button", { name: "Retry sample" }).click();
  await expect(page.locator("#airshield-incident-count")).toContainText("0 of 0");
  await expect(page.locator("#airshield-empty")).toContainText("does not establish");
  await expect(page.locator("#sample-no-snapshot")).toBeHidden();
});

test("keyboard selection, reads and reset retain focus and announce status; narrow layout reflows", async ({ page }, info) => {
  await page.setViewportSize({ width: 320, height: 800 });
  await start(page);
  await page.keyboard.press("Tab");
  await expect(page.getByRole("link", { name: "Skip to case controls" })).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page.locator("#sample-controls")).toBeFocused();
  await page.keyboard.press("Tab");
  await expect(page.getByLabel("Case", { exact: true })).toBeFocused();
  await page.keyboard.press("ArrowDown");
  await expect(page.getByLabel("Case", { exact: true })).toHaveValue("b");
  await expect(page.locator("#sample-status")).toContainText("Case B. Selected");
  await page.keyboard.press("Tab");
  await expect(page.locator("#sample-read")).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page.locator("#sample-read")).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page.locator("#sample-status")).toHaveAttribute("role", "status");
  await expect(page.locator("#sample-status")).toHaveAttribute("aria-atomic", "true");
  await expect(page.locator("#sample-status")).toContainText("refresh failed");
  expect(await page.locator("#sample-read").evaluate(node => getComputedStyle(node).outlineStyle)).not.toBe("none");
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  await page.screenshot({ path: info.outputPath("workshop-keyboard-narrow.png"), fullPage: true });
  await page.keyboard.press("Tab");
  await page.keyboard.press("Enter");
  await expect(page.locator("#sample-reset")).toBeFocused();
  await expect(page.locator("#airshield-results")).toBeHidden();
  await expect(page.locator("#sample-status")).toContainText("no sample read yet");
});
