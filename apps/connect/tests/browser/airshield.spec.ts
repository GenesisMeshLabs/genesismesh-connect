import { test, expect, type Page } from "@playwright/test";
import type { AirShieldSnapshot } from "../../src/airshield-state";

interface Fixture {
  calls: { command: string; args: Record<string, unknown> }[];
  snapshot: AirShieldSnapshot;
  fail: boolean;
  hold: boolean;
  waiting: boolean;
  release: (() => void) | null;
}

async function start(page: Page, configured = false, available = true) {
  await page.addInitScript(({ configured, available }) => {
    const fixture: Fixture = {
      calls: [], fail: false, hold: false, waiting: false, release: null,
      snapshot: {
        observed_at: "2026-11-28T10:00:00Z", version: "3.3.0a7",
        health: { state: "operational", connected: true, operational_ready: true, identity_verified: true, known_nodes: 3, queue_depth: 0, telemetry_age_seconds: 12 },
        incidents: [{ key: "lora:1", protocol: "lora", title: "Connection interruption", severity: "medium", state: "open", last_seen: "2026-11-28T09:59:00Z", occurrences: 2 }], matched_count: 1,
      },
    };
    const home = { disconnected: false, can_leave: true, leaving: false, owner: false, configured, network: configured ? "Home network" : null, activity_scope: "fixture-profile", peer: null, devices: [], selected_device: null, ready: false, sharing: null, spaces: [], can_share: false, asks: [], joining: null, request: null, problem: null, legacy: false, connection: null, unfinished: [], administration: false };
    Object.assign(window, {
      isTauri: true,
      airShieldFixture: fixture,
      __TAURI_INTERNALS__: {
        transformCallback: () => 1,
        invoke: async (command: string, args: Record<string, unknown> = {}) => {
          fixture.calls.push({ command, args });
          if (command === "airshield_availability") return { available, reason: available ? null : "Local AirShield monitoring requires Windows." };
          if (command === "airshield_snapshot") {
            if (Object.keys(args).length) throw Error("Unexpected selector or credential");
            const value = structuredClone(fixture.snapshot);
            if (fixture.hold) {
              fixture.waiting = true;
              await new Promise<void>(resolve => { fixture.release = resolve; });
              fixture.waiting = false;
            }
            if (fixture.fail) throw Error("DO NOT DISPLAY private credential diagnostics");
            return value;
          }
          if (command === "home_status") return structuredClone(home);
          if (command === "network_status") return { runtime_available: false, phone: false };
          if (command === "system_insets") return { top: 0, bottom: 0, left: 0, right: 0 };
          if (command === "plugin:deep-link|get_current" || command === "endpoint_status") return null;
          if (command === "plugin:event|listen") return 1;
          if (command === "plugin:event|unlisten") return;
          if (command === "service_connections") return [];
          // Advanced-tools polling is unrelated to this local integration.
          throw Error("No native fixture for " + command);
        },
      },
    });
  }, { configured, available });
  await page.goto("/");
  await expect(page.locator(configured ? "#workspace" : "#welcome")).toBeVisible();
}

async function open(page: Page, settings = false) {
  if (settings) {
    await page.locator('[data-view="settings"]').click();
    await page.getByRole("button", { name: "AirShield monitoring", exact: false }).click();
  } else await page.getByRole("button", { name: "AirShield monitoring on this computer", exact: true }).click();
  await expect(page.locator("#airshield-dialog")).toBeVisible();
}

async function readOnlyCalls(page: Page) {
  const calls = await page.evaluate(() => (window as unknown as { airShieldFixture: Fixture }).airShieldFixture.calls.filter(call => call.command.startsWith("airshield_")));
  expect(calls.every(call => ["airshield_availability", "airshield_snapshot"].includes(call.command) && Object.keys(call.args).length === 0)).toBe(true);
  return calls;
}

test("normal welcome entry asks before reading and does not require network enrollment", async ({ page }) => {
  await start(page);
  await open(page);
  await expect(page.locator("#airshield-read")).toBeEnabled();
  expect((await readOnlyCalls(page)).map(call => call.command)).toEqual(["airshield_availability"]);
  await expect(page.locator("#airshield-consent")).toContainText("credential saved for your Windows account");
  await page.getByRole("button", { name: "Read local AirShield", exact: true }).click();
  await expect(page.locator("#airshield-readiness")).toHaveText("Monitoring ready at last read");
  await expect(page.locator("#airshield-read-at")).toContainText("not a live feed");
  await expect(page.locator("#airshield-incidents")).toContainText("Connection interruption");
  expect((await readOnlyCalls(page)).filter(call => call.command === "airshield_snapshot")).toHaveLength(1);
  expect(await page.evaluate(() => Object.keys(localStorage).filter(key => /airshield/i.test(key)))).toEqual([]);
});

test("normal Settings entry is readable at phone width and renders external titles as text", async ({ page }, info) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await start(page, true);
  await page.evaluate(() => { (window as unknown as { airShieldFixture: Fixture }).airShieldFixture.snapshot.incidents[0]!.title = '<img src=x onerror="window.compromised=true">'; });
  await open(page, true);
  await page.locator("#airshield-read").click();
  await expect(page.locator("#airshield-incidents")).toContainText("<img");
  expect(await page.locator("#airshield-incidents img").count()).toBe(0);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  await page.screenshot({ path: info.outputPath("airshield-settings-phone.png"), fullPage: true });
  await readOnlyCalls(page);
});

test("failed refresh keeps a clearly stale snapshot without native error details", async ({ page }) => {
  await start(page);
  await open(page);
  await page.locator("#airshield-read").click();
  await expect(page.locator("#airshield-results")).toBeVisible();
  await page.evaluate(() => { (window as unknown as { airShieldFixture: Fixture }).airShieldFixture.fail = true; });
  await page.locator("#airshield-read").click();
  await expect(page.locator("#airshield-read-at")).toContainText("Earlier snapshot — refresh failed");
  await expect(page.locator("#airshield-incidents")).toContainText("Connection interruption");
  await expect(page.locator("#airshield-problem")).toBeVisible();
  await expect(page.locator("#airshield-dialog")).not.toContainText("private credential diagnostics");
  await expect(page.locator("#airshield-read")).toBeEnabled();
});

for (const action of ["close", "escape", "navigation"] as const) test(`late read after ${action} cannot restore an abandoned snapshot`, async ({ page }) => {
  await start(page, action === "navigation");
  await open(page, action === "navigation");
  await page.evaluate(() => { (window as unknown as { airShieldFixture: Fixture }).airShieldFixture.hold = true; });
  await page.locator("#airshield-read").click();
  await expect.poll(() => page.evaluate(() => (window as unknown as { airShieldFixture: Fixture }).airShieldFixture.waiting)).toBe(true);
  if (action === "escape") await page.keyboard.press("Escape");
  else if (action === "navigation") await page.evaluate(() => document.querySelector<HTMLButtonElement>('[data-view="devices"]')!.click());
  else await page.getByRole("button", { name: "Close AirShield monitoring" }).click();
  await expect(page.locator("#airshield-dialog")).not.toBeVisible();
  await open(page, action === "navigation");
  await page.evaluate(() => { const fixture = (window as unknown as { airShieldFixture: Fixture }).airShieldFixture; fixture.hold = false; fixture.release?.(); });
  await expect(page.locator("#airshield-read")).toBeEnabled();
  await expect(page.locator("#airshield-results")).not.toBeVisible();
  await page.locator("#airshield-read").click();
  await expect(page.locator("#airshield-results")).toBeVisible();
  await readOnlyCalls(page);
});

test("unsupported platforms do not read credentials or show monitoring as available", async ({ page }) => {
  await start(page, false, false);
  await open(page);
  await expect(page.locator("#airshield-availability")).toContainText("requires Windows");
  await expect(page.locator("#airshield-read")).toBeDisabled();
  expect((await readOnlyCalls(page)).map(call => call.command)).toEqual(["airshield_availability"]);
});

test("disconnected and empty observations do not imply a safe radio environment", async ({ page }) => {
  await start(page);
  await page.evaluate(() => {
    const snapshot = (window as unknown as { airShieldFixture: Fixture }).airShieldFixture.snapshot;
    snapshot.health.connected = false;
    snapshot.incidents = [];
    snapshot.matched_count = 0;
  });
  await open(page);
  await page.locator("#airshield-read").click();
  await expect(page.locator("#airshield-readiness")).toHaveText("Radio disconnected at last read");
  await expect(page.locator("#airshield-empty")).toContainText("does not establish");
  await expect(page.locator(".airshield-evidence-note")).toContainText("not verified Genesis Mesh evidence or proof of an attack");
});
