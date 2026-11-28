import { el } from "./ui";
import { airShieldDate, airShieldReadiness, airShieldSeverity, airShieldState, type AirShieldSnapshot } from "./airshield-state";

/** Shared display for native observations and the isolated synthetic workshop.
 * No acquisition, native calls, storage or HTML supplied by a data source. */
export function renderAirShieldSnapshot(snapshot: AirShieldSnapshot | null, stale: boolean, date = airShieldDate) {
  el("airshield-results").hidden = snapshot === null;
  const list = el("airshield-incidents");
  list.replaceChildren();
  if (!snapshot) {
    for (const id of ["read-at", "readiness", "version", "known-nodes", "queue-depth", "telemetry-age", "incident-count"]) el(`airshield-${id}`).textContent = "";
    return;
  }
  el("airshield-read-at").textContent = `${stale ? "Earlier snapshot — refresh failed. " : "Snapshot, not a live feed. "}Read ${date(snapshot.observed_at)}.`;
  el("airshield-readiness").textContent = airShieldReadiness(snapshot.health);
  el("airshield-version").textContent = `AirShield ${snapshot.version}`;
  el("airshield-known-nodes").textContent = String(snapshot.health.known_nodes);
  el("airshield-queue-depth").textContent = String(snapshot.health.queue_depth);
  el("airshield-telemetry-age").textContent = snapshot.health.telemetry_age_seconds === null
    ? "Not reported" : `${Math.round(snapshot.health.telemetry_age_seconds)} seconds at read`;
  el("airshield-incident-count").textContent = `Showing ${snapshot.incidents.length} of ${snapshot.matched_count} recorded observations`;
  el("airshield-empty").hidden = snapshot.incidents.length !== 0;
  for (const incident of snapshot.incidents) {
    const item = document.createElement("li");
    const title = document.createElement("h4");
    title.textContent = incident.title;
    const status = document.createElement("p");
    status.textContent = `${incident.protocol === "lora" ? "LoRa" : "Z-Wave"} · ${airShieldSeverity(incident.severity)} · ${airShieldState(incident.state)}`;
    const seen = document.createElement("p");
    seen.className = "home-muted";
    seen.textContent = `Last observed: ${date(incident.last_seen)} · ${incident.occurrences === null ? "Occurrences: Not reported" : `${incident.occurrences} occurrences`}`;
    item.append(title, status, seen);
    list.append(item);
  }
}
