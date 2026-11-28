// Native Windows smoke test. Build a DEBUG `webdriver` app with identifier
// org.genesismesh.connect.airshieldcheck and bundle.externalBin=[] first.
// Usage: node tests/desktop/airshield.mjs [--exe C:\absolute\path\genesismesh-connect.exe]
// No IPC mocks, real credentials, radios, existing profiles or global process kills.
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { spawn } from "node:child_process";
import { createReadStream } from "node:fs";
import { access, mkdir, mkdtemp, realpath, rm, writeFile } from "node:fs/promises";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { chromium, expect } from "@playwright/test";

const identifier = "org.genesismesh.connect.airshieldcheck";
const appRoot = fileURLToPath(new URL("../../", import.meta.url));
const repoRoot = path.resolve(appRoot, "../..");
const output = path.join(appRoot, "test-results", "airshield-native");
const args = process.argv.slice(2);
if (args.length && (args.length !== 2 || args[0] !== "--exe" || !path.isAbsolute(args[1]))) {
  throw Error("Use --exe with one absolute path to the isolated debug smoke-test executable.");
}
if (process.platform !== "win32") throw Error("This smoke test requires Windows and WebView2.");
const exe = args[1] || path.join(repoRoot, "target", "debug", "genesismesh-connect.exe");
await access(exe);
await mkdir(output, { recursive: true });

const record = {
  started_at: new Date().toISOString(),
  status: "running",
  identifier,
  executable: exe,
  executable_sha256: null,
  entry_point: "Native Connect welcome > AirShield monitoring > synthetic practice, then explicit Read",
  browser_transport: "CDP attached to the app's own WebView2; native IPC unchanged",
  credential: "Generated disposable Windows CurrentUser DPAPI credential; no user credential read",
  scope: "Synthetic local AirShield HTTP responses; no real gateway, device or RF qualification",
  checks: [],
  requests: [],
};

// Refuse a normal Connect build before starting any process or opening a profile.
const marker = Buffer.from(identifier);
const hash = createHash("sha256");
let tail = Buffer.alloc(0), foundIdentifier = false;
for await (const chunk of createReadStream(exe)) {
  hash.update(chunk);
  const scan = Buffer.concat([tail, chunk]);
  foundIdentifier ||= scan.includes(marker);
  tail = scan.subarray(Math.max(0, scan.length - marker.length));
}
assert(foundIdentifier, `Refusing to launch a build without the isolated ${identifier} identifier.`);
record.executable_sha256 = hash.digest("hex");

const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
async function command(file, commandArgs, options = {}, input = "") {
  const child = spawn(file, commandArgs, { windowsHide: true, timeout: 30_000, stdio: ["pipe", "pipe", "pipe"], ...options });
  let diagnostic = "";
  child.stderr.on("data", bytes => { if (diagnostic.length < 4096) diagnostic += bytes; });
  child.stdout.resume();
  const completed = new Promise((resolve, reject) => {
    child.once("error", reject);
    child.once("close", code => code === 0 ? resolve() : reject(Error(`Test helper failed (${code}): ${diagnostic.trim()}`)));
  });
  child.stdin.end(input);
  await completed;
}

async function unusedDebugPort() {
  const reservation = net.createServer();
  await new Promise((resolve, reject) => {
    reservation.once("error", reject);
    reservation.listen(0, "127.0.0.1", resolve);
  });
  const address = reservation.address();
  assert(address && typeof address !== "string");
  await new Promise((resolve, reject) => reservation.close(error => error ? reject(error) : resolve()));
  return address.port;
}

let fixtureRoot, server, app, browser;
let appExited = false, failRead = false;
const connections = new Set();
try {
  const token = randomBytes(32).toString("hex");
  const observed = new Date().toISOString();
  const responses = {
    "/": { service: "AirShield API", version: "3.3.0a7" },
    "/api/health": { operational_state: "operational", connected: true, operational_ready: true, identity_verified: true, known_nodes: 3, queue_depth: 0, session_telemetry_age_seconds: 4 },
    "/api/soc/incidents?limit=25": { items: [{ id: 1, incident_key: "lora:1", protocol: "lora", title: "Synthetic receiver interruption", severity: "medium", state: "open", last_seen: observed, occurrences: 2 }], matched_count: 1 },
  };
  server = http.createServer((request, response) => {
    const authenticated = request.headers.authorization === `Bearer ${token}`;
    record.requests.push({ method: request.method, path: request.url, authenticated });
    if (!authenticated) { response.writeHead(401).end(); return; }
    if (failRead) { response.writeHead(503).end(); return; }
    if (request.method !== "GET" || !Object.hasOwn(responses, request.url)) { response.writeHead(404).end(); return; }
    response.writeHead(200, { "content-type": "application/json" });
    response.end(JSON.stringify(responses[request.url]));
  });
  server.on("connection", socket => { connections.add(socket); socket.once("close", () => connections.delete(socket)); });
  // This bind is also the free-port check. EADDRINUSE stops the test; nothing
  // searches for, signals or replaces the existing service on port 8000.
  await new Promise((resolve, reject) => {
    server.once("error", error => reject(Error(`Cannot reserve 127.0.0.1:8000 for the fixture (${error.code}). Existing services were left untouched.`)));
    server.listen(8000, "127.0.0.1", resolve);
  });
  record.checks.push("Reserved the fixed loopback endpoint without disturbing another service");

  fixtureRoot = await mkdtemp(path.join(os.tmpdir(), "connect-airshield-native-"));
  const localAppData = path.join(fixtureRoot, "local");
  const roamingAppData = path.join(fixtureRoot, "roaming");
  const credentialDirectory = path.join(localAppData, "AirShield");
  await mkdir(credentialDirectory, { recursive: true });
  await mkdir(roamingAppData, { recursive: true });
  const powershell = path.join(process.env.SystemRoot || "C:\\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
  const protectScript = `
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security
$plain = [Text.Encoding]::UTF8.GetBytes($env:CONNECT_AIRSHIELD_TEST_TOKEN)
$purpose = [Text.Encoding]::UTF8.GetBytes('AirShield API token v1')
$sealed = [Security.Cryptography.ProtectedData]::Protect($plain, $purpose, [Security.Cryptography.DataProtectionScope]::CurrentUser)
[IO.File]::WriteAllBytes($env:CONNECT_AIRSHIELD_TEST_CREDENTIAL, $sealed)
[Array]::Clear($plain, 0, $plain.Length)
`;
  await command(powershell, ["-NoProfile", "-NonInteractive", "-Command", "-"], {
    env: { ...process.env, CONNECT_AIRSHIELD_TEST_TOKEN: token, CONNECT_AIRSHIELD_TEST_CREDENTIAL: path.join(credentialDirectory, "api-token.dpapi") },
  }, protectScript);

  const debugPort = await unusedDebugPort();
  const childEnvironment = {
    ...process.env,
    LOCALAPPDATA: localAppData,
    APPDATA: roamingAppData,
    CONNECT_TEST_PROFILE: path.join(fixtureRoot, "profile", "device"),
    WEBVIEW2_USER_DATA_FOLDER: path.join(fixtureRoot, "webview"),
    WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: `--remote-debugging-address=127.0.0.1 --remote-debugging-port=${debugPort}`,
  };
  delete childEnvironment.CONNECT_NA_PYTHON;
  delete childEnvironment.CONNECT_CORE_SOURCE;
  delete childEnvironment.CONNECT_AIRSHIELD_TEST_TOKEN;
  delete childEnvironment.CONNECT_AIRSHIELD_TEST_CREDENTIAL;
  app = spawn(exe, [], { cwd: path.dirname(exe), env: childEnvironment, windowsHide: true, stdio: "ignore" });
  let launchError;
  app.once("error", error => { launchError = error; appExited = true; });
  app.once("exit", () => { appExited = true; });
  const deadline = Date.now() + 30_000;
  while (Date.now() < deadline && !browser) {
    if (launchError) throw Error(`Could not launch the isolated native app: ${launchError.message}`);
    if (appExited) throw Error("The isolated native app exited before CDP became available; no existing process was stopped.");
    try { browser = await chromium.connectOverCDP(`http://127.0.0.1:${debugPort}`, { timeout: 750 }); }
    catch { await pause(200); }
  }
  assert(browser, "Native WebView2 CDP did not become available. Use the isolated debug webdriver build.");
  let page;
  while (Date.now() < deadline && !page) {
    page = browser.contexts().flatMap(context => context.pages()).find(candidate => /^(https?:\/\/tauri\.localhost|tauri:\/\/localhost)(\/|$)/.test(candidate.url()));
    if (!page) await pause(100);
  }
  assert(page, "The app did not expose its bundled Tauri entry page; this test does not substitute a Vite browser.");
  await expect(page.locator("#welcome")).toBeVisible({ timeout: 15_000 });
  assert(await page.evaluate(() => Boolean(window.__TAURI_INTERNALS__)), "Native Tauri IPC is missing");
  await page.getByRole("button", { name: "AirShield monitoring on this computer", exact: true }).click();
  await expect(page.locator("#airshield-read")).toBeEnabled();
  assert.equal(record.requests.length, 0, "Opening the view must not read the gateway");
  record.checks.push("Actual native welcome entry opens the view without gateway requests");
  await page.getByRole("button", { name: "Try synthetic practice", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Synthetic practice — no gateway used" })).toBeVisible();
  for (const [id, label] of [["a", "Recent at the exercise snapshot"], ["b", "New snapshot, old telemetry"], ["c", "Telemetry age unknown"], ["d", "Source unavailable; no snapshot"], ["e", "Source unavailable; earlier snapshot retained"]]) {
    await page.getByLabel("Choose an exercise case").selectOption(id);
    await expect(page.locator("#airshield-practice-status")).toContainText(label);
  }
  assert.equal(record.requests.length, 0, "Synthetic practice must not read the gateway");
  await page.screenshot({ path: path.join(output, "native-airshield-practice.png"), fullPage: true });
  await page.getByRole("button", { name: "Leave practice", exact: true }).click();
  await expect(page.locator("#airshield-read")).toBeEnabled();
  await expect(page.locator("#airshield-results")).not.toBeVisible();
  assert.equal(record.requests.length, 0, "Leaving practice must not read the gateway");
  record.checks.push("All five synthetic cases run in the native app without gateway requests or local snapshot carry-over");
  await page.getByRole("button", { name: "Read local AirShield", exact: true }).click();
  await expect(page.locator("#airshield-readiness")).toHaveText("Monitoring ready at last read");
  await expect(page.locator("#airshield-incidents")).toContainText("Synthetic receiver interruption");
  assert.deepEqual(record.requests.map(({ method, path: route, authenticated }) => [method, route, authenticated]), [
    ["GET", "/", true], ["GET", "/api/health", true], ["GET", "/api/soc/incidents?limit=25", true],
  ]);
  record.checks.push("Explicit Read traverses unchanged native IPC, CurrentUser DPAPI and exactly three authenticated read endpoints");
  await page.screenshot({ path: path.join(output, "native-airshield-snapshot.png"), fullPage: true });

  failRead = true;
  await page.getByRole("button", { name: "Refresh local AirShield", exact: true }).click();
  await expect(page.locator("#airshield-read-at")).toHaveText(/Earlier snapshot.+refresh failed/);
  await expect(page.locator("#airshield-incidents")).toContainText("Synthetic receiver interruption");
  await expect(page.locator("#airshield-problem")).toBeVisible();
  assert.equal(record.requests.length, 4);
  assert.deepEqual(record.requests.at(-1), { method: "GET", path: "/", authenticated: true });
  record.checks.push("Failed refresh preserves the earlier snapshot with an explicit stale label");
  await page.screenshot({ path: path.join(output, "native-airshield-stale.png"), fullPage: true });
  await page.getByRole("button", { name: "Close AirShield monitoring", exact: true }).click();
  await expect(page.locator("#airshield-dialog")).not.toBeVisible();
  record.status = "passed";
} catch (error) {
  record.status = "failed";
  record.error = error instanceof Error ? error.message : "Native smoke test failed";
  process.exitCode = 1;
} finally {
  if (browser) await browser.close().catch(() => {});
  // Stop only the child started by this invocation and its own WebView2 tree.
  if (app?.pid && !appExited) {
    await command(path.join(process.env.SystemRoot || "C:\\Windows", "System32", "taskkill.exe"), ["/PID", String(app.pid), "/T", "/F"]).catch(error => {
      if (!appExited) record.cleanup_warning = error.message;
    });
    for (let attempt = 0; attempt < 25 && !appExited; attempt += 1) await pause(100);
  }
  for (const socket of connections) socket.destroy();
  if (server?.listening) await new Promise(resolve => server.close(resolve));
  if (fixtureRoot && (!app || appExited)) {
    // Validate the exact owned directory before recursive cleanup on Windows.
    const actual = await realpath(fixtureRoot);
    const tempRoot = await realpath(os.tmpdir());
    assert(actual.toLowerCase().startsWith((tempRoot + path.sep).toLowerCase()) && path.basename(actual).startsWith("connect-airshield-native-"), "Refusing cleanup outside the owned temporary fixture");
    await rm(actual, { recursive: true, force: true, maxRetries: 3 }).catch(error => { record.cleanup_warning = `Owned fixture remains at ${fixtureRoot}: ${error.code}`; });
  } else if (fixtureRoot) record.cleanup_warning = `Owned app exit was not confirmed; fixture preserved at ${fixtureRoot}`;
  record.finished_at = new Date().toISOString();
  await writeFile(path.join(output, "latest.json"), JSON.stringify(record, null, 2) + "\n");
  console.log(JSON.stringify({ status: record.status, checks: record.checks.length, requests: record.requests.length, evidence: path.join(output, "latest.json"), error: record.error, cleanup_warning: record.cleanup_warning }));
}
