import "./styles.css";
import "./home.css";
import "./airshield-workshop.css";
import { el } from "./ui";
import { renderAirShieldSnapshot } from "./airshield-view";
import { newSample, readSample, sampleDate, type SampleCase } from "./airshield-samples";

// Isolated entry: no native startup, IPC, credential lookup, polling or storage.
const choice = el<HTMLSelectElement>("sample-case");
const read = el<HTMLButtonElement>("sample-read");
let state = newSample("a");
function render() {
  el("sample-clock").textContent = sampleDate(state.clock);
  el("sample-clock").setAttribute("datetime", state.clock);
  read.textContent = state.reads === 0 ? "Read sample" : state.failed ? "Retry sample" : "Refresh sample";
  renderAirShieldSnapshot(state.snapshot, state.stale, sampleDate);
  el("sample-no-snapshot").hidden = state.snapshot !== null;
  el("sample-no-snapshot").textContent = state.failed
    ? "No earlier snapshot is available. The failed read supplies no monitoring information."
    : "No sample read yet. Choose Read sample to see this case.";
  el("sample-status").textContent = `Case ${state.caseId.toUpperCase()}. ${state.reads === 0
    ? "Selected; no sample read yet."
    : state.failed
      ? state.stale ? "Sample refresh failed; earlier snapshot retained." : "Sample service unavailable; no snapshot received."
      : "Sample read completed."}`;
}
choice.addEventListener("change", () => {
  // A case change starts a separate exercise; never carry another case's data.
  state = newSample(choice.value as SampleCase);
  render();
});
read.addEventListener("click", () => { state = readSample(state); render(); });
el("sample-reset").addEventListener("click", () => { state = newSample(state.caseId); render(); });
render();
