import { el } from "./ui";
import { WORKSHOP_CASES, WORKSHOP_CLOCK, workshopCase } from "./airshield-workshop-state";

/** Presentation only: no native invocation, network request or persistence. */
export function setupAirShieldWorkshop() {
  const select = el<HTMLSelectElement>("airshield-case");
  for (const item of WORKSHOP_CASES) select.add(new Option(item.label, item.id));
  function render() {
    const item = workshopCase(select.value);
    el("airshield-practice-status").textContent = `${item.label}: ${item.title}`;
    el("airshield-practice-detail").textContent = item.detail;
    el("airshield-practice-source").textContent = item.sample.sourceAvailable ? "Answered in this example" : "Unavailable in this example";
    el("airshield-practice-snapshot-age").textContent = item.sample.snapshotAgeSeconds === null ? "No snapshot available" : `${item.sample.snapshotAgeSeconds} seconds before the exercise clock`;
    el("airshield-practice-telemetry-age").textContent = item.sample.snapshotAgeSeconds === null ? "Unavailable — no snapshot" : item.sample.telemetryAgeAtReadSeconds === null ? "Not reported — age unknown" : `${item.sample.telemetryAgeAtReadSeconds} seconds old when captured`;
    el("airshield-practice-next").textContent = item.next;
    el("airshield-practice-reasoning").textContent = item.reasoning;
    el<HTMLDetailsElement>("airshield-practice-notes").open = false;
  }
  select.addEventListener("change", render);
  el("airshield-practice-clock").textContent = WORKSHOP_CLOCK;
  return { reset() { select.value = "a"; render(); } };
}
