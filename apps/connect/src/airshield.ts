import { invoke } from "@tauri-apps/api/core";
import { el } from "./ui";
import { airShieldDate, airShieldReadiness, airShieldSeverity, airShieldState, type AirShieldSnapshot } from "./airshield-state";
import { setupAirShieldWorkshop } from "./airshield-workshop";

interface Availability { available: boolean; reason: string | null }

/** No credential access on open. Each read requires a separate local click. */
export function setupAirShield() {
  const dialog = el<HTMLDialogElement>("airshield-dialog");
  const read = el<HTMLButtonElement>("airshield-read");
  const workshop = setupAirShieldWorkshop();
  let practice = false;
  let generation = 0;
  let availability: Availability | null = null;
  let snapshot: AirShieldSnapshot | null = null;
  let busy = false;
  let stale = false;

  const current = (token: number) => dialog.open && generation === token;
  function problem(message: string) {
    el("airshield-problem").textContent = message;
    el("airshield-problem").hidden = !message;
  }
  function invalidate() {
    generation += 1;
    availability = null;
    snapshot = null;
    busy = false;
    stale = false;
    practice = false;
  }
  function close() {
    invalidate();
    if (dialog.open) dialog.close();
  }
  function render() {
    el("airshield-local").hidden = practice;
    el("airshield-practice").hidden = !practice;
    el("airshield-practice-enter").hidden = practice;
    read.disabled = busy || availability?.available !== true;
    read.textContent = busy ? "Reading…" : snapshot ? "Refresh local AirShield" : "Read local AirShield";
    read.setAttribute("aria-busy", String(busy));
    el("airshield-availability").textContent = availability === null
      ? "Checking whether this app can read local AirShield…"
      : availability.available
        ? "Start AirShield on this Windows computer, then choose Read local AirShield."
        : availability.reason || "Local AirShield monitoring is unavailable on this device.";
    el("airshield-consent").hidden = availability?.available !== true;
    el("airshield-results").hidden = snapshot === null;
    if (!snapshot) return;
    el("airshield-read-at").textContent = `${stale ? "Earlier snapshot — refresh failed. " : "Snapshot, not a live feed. "}Read ${airShieldDate(snapshot.observed_at)}.`;
    el("airshield-readiness").textContent = airShieldReadiness(snapshot.health);
    el("airshield-version").textContent = `AirShield ${snapshot.version}`;
    el("airshield-known-nodes").textContent = String(snapshot.health.known_nodes);
    el("airshield-queue-depth").textContent = String(snapshot.health.queue_depth);
    el("airshield-telemetry-age").textContent = snapshot.health.telemetry_age_seconds === null
      ? "Not reported"
      : `${Math.round(snapshot.health.telemetry_age_seconds)} seconds at read`;
    el("airshield-incident-count").textContent = `Showing ${snapshot.incidents.length} of ${snapshot.matched_count} recorded observations`;
    el("airshield-empty").hidden = snapshot.incidents.length !== 0;
    const list = el("airshield-incidents");
    list.replaceChildren();
    for (const incident of snapshot.incidents) {
      const item = document.createElement("li");
      const title = document.createElement("h4");
      title.textContent = incident.title;
      const status = document.createElement("p");
      status.textContent = `${incident.protocol === "lora" ? "LoRa" : "Z-Wave"} · ${airShieldSeverity(incident.severity)} · ${airShieldState(incident.state)}`;
      const seen = document.createElement("p");
      seen.className = "home-muted";
      seen.textContent = `Last observed: ${airShieldDate(incident.last_seen)}${incident.occurrences === null ? "" : ` · ${incident.occurrences} occurrences`}`;
      item.append(title, status, seen);
      list.append(item);
    }
  }
  async function open() {
    invalidate();
    const token = generation;
    problem("");
    if (!dialog.open) dialog.showModal();
    render();
    try {
      const value = await invoke<Availability>("airshield_availability");
      if (current(token)) availability = value;
    } catch {
      if (current(token)) availability = { available: false, reason: "Open the installed Windows Connect app to read local AirShield." };
    } finally {
      if (current(token)) render();
    }
  }
  async function refresh() {
    if (!dialog.open || practice || busy || availability?.available !== true) return;
    const token = generation;
    busy = true;
    problem("");
    render();
    try {
      const value = await invoke<AirShieldSnapshot>("airshield_snapshot");
      if (current(token)) { snapshot = value; stale = false; }
    } catch {
      if (current(token)) {
        stale = snapshot !== null;
        problem("Could not read AirShield. Make sure its launcher is running on this Windows account and its saved credential is available, then try again. Existing AirShield data has not been changed.");
      }
    } finally {
      if (current(token)) { busy = false; render(); }
    }
  }
  for (const id of ["airshield-open", "airshield-welcome-open"]) el(id).addEventListener("click", () => void open());
  el("airshield-close").addEventListener("click", close);
  read.addEventListener("click", () => void refresh());
  el("airshield-practice-enter").addEventListener("click", () => {
    // Fence in-flight native reads; no response may cross the mode boundary.
    invalidate(); practice = true; problem(""); workshop.reset(); render();
    el("airshield-practice-title").focus();
  });
  el("airshield-practice-leave").addEventListener("click", () => {
    // Recheck only platform availability. A local Read still needs a click.
    const opened = open(), token = generation;
    void opened.then(() => { if (current(token) && !practice) el("airshield-practice-enter").focus(); });
  });
  dialog.addEventListener("cancel", invalidate);
  dialog.addEventListener("close", () => { if (!dialog.open) invalidate(); });
  window.addEventListener("popstate", close);
  window.addEventListener("pagehide", close);
  return { close };
}
