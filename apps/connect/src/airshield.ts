import { invoke } from "@tauri-apps/api/core";
import { el } from "./ui";
import type { AirShieldSnapshot } from "./airshield-state";
import { renderAirShieldSnapshot } from "./airshield-view";

interface Availability { available: boolean; reason: string | null }

/** No credential access on open. Each read requires a separate local click. */
export function setupAirShield() {
  const dialog = el<HTMLDialogElement>("airshield-dialog");
  const read = el<HTMLButtonElement>("airshield-read");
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
  }
  function close() {
    invalidate();
    if (dialog.open) dialog.close();
  }
  function render() {
    read.disabled = busy || availability?.available !== true;
    read.textContent = busy ? "Reading…" : snapshot ? "Refresh local AirShield" : "Read local AirShield";
    read.setAttribute("aria-busy", String(busy));
    el("airshield-availability").textContent = availability === null
      ? "Checking whether this app can read local AirShield…"
      : availability.available
        ? "Start AirShield on this Windows computer, then choose Read local AirShield."
        : availability.reason || "Local AirShield monitoring is unavailable on this device.";
    el("airshield-consent").hidden = availability?.available !== true;
    renderAirShieldSnapshot(snapshot, stale);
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
    if (!dialog.open || busy || availability?.available !== true) return;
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
  dialog.addEventListener("cancel", invalidate);
  dialog.addEventListener("close", () => { if (!dialog.open) invalidate(); });
  window.addEventListener("popstate", close);
  window.addEventListener("pagehide", close);
  return { close };
}
