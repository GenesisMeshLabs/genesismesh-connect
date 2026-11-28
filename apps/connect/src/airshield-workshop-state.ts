/** Original synthetic teaching data. No API, device identifiers or wall clock. */
export const WORKSHOP_RECENT_SECONDS = 60;
export const WORKSHOP_CLOCK = "12:00:00 UTC (fixed exercise clock)";
export type WorkshopCaseId = "a" | "b" | "c" | "d" | "e";
export interface WorkshopSample {
  sourceAvailable: boolean;
  snapshotAgeSeconds: number | null;
  telemetryAgeAtReadSeconds: number | null;
}
export const WORKSHOP_CASES: readonly { id: WorkshopCaseId; label: string; sample: Readonly<WorkshopSample> }[] = [
  { id: "a", label: "Case A", sample: { sourceAvailable: true, snapshotAgeSeconds: 0, telemetryAgeAtReadSeconds: 12 } },
  { id: "b", label: "Case B", sample: { sourceAvailable: true, snapshotAgeSeconds: 0, telemetryAgeAtReadSeconds: 600 } },
  { id: "c", label: "Case C", sample: { sourceAvailable: true, snapshotAgeSeconds: 0, telemetryAgeAtReadSeconds: null } },
  { id: "d", label: "Case D", sample: { sourceAvailable: false, snapshotAgeSeconds: null, telemetryAgeAtReadSeconds: null } },
  { id: "e", label: "Case E", sample: { sourceAvailable: false, snapshotAgeSeconds: 480, telemetryAgeAtReadSeconds: 12 } },
];
export function assessWorkshopSample(sample: Readonly<WorkshopSample>) {
  for (const age of [sample.snapshotAgeSeconds, sample.telemetryAgeAtReadSeconds])
    if (age !== null && (!Number.isFinite(age) || age < 0)) throw Error("Invalid synthetic exercise age");
  if (sample.snapshotAgeSeconds === null) {
    if (sample.sourceAvailable || sample.telemetryAgeAtReadSeconds !== null) throw Error("Inconsistent synthetic snapshot");
    return "unavailable" as const;
  }
  if (!sample.sourceAvailable) return "retained" as const;
  if (sample.telemetryAgeAtReadSeconds === null) return "missing" as const;
  return sample.telemetryAgeAtReadSeconds + sample.snapshotAgeSeconds <= WORKSHOP_RECENT_SECONDS ? "fresh" as const : "stale" as const;
}
const interpretation = {
  fresh: {
    title: "Recent at the exercise snapshot",
    detail: "The example was read now and reports telemetry 12 seconds old. That meets this exercise's recency rule; it does not establish safety or detection accuracy.",
    next: "Describe it as recent at this snapshot. Take another explicit read before making a later decision.",
    reasoning: "A recent API read and recent underlying telemetry are two separate facts. Neither proves that the radio environment is safe.",
  },
  stale: {
    title: "New snapshot, old telemetry",
    detail: "The example was read now, but its telemetry was already 600 seconds old. A successful read did not make that telemetry recent.",
    next: "Explain the old telemetry and check why the source has stopped updating. Do not label it live or safe.",
    reasoning: "The snapshot age is zero; the telemetry age is ten minutes. A new fetch is not evidence of a new measurement.",
  },
  missing: {
    title: "Telemetry age unknown",
    detail: "The example source answered, but did not report telemetry age. Missing age is not zero and cannot establish recency.",
    next: "Keep the age visibly unknown. Ask for a timestamp or another explicit read; do not invent an age.",
    reasoning: "Missing information differs from old information. There is insufficient evidence to classify the telemetry as recent or old.",
  },
  unavailable: {
    title: "Source unavailable; no snapshot",
    detail: "The example source could not be read and there is no earlier snapshot to show. This is not a report of zero observations.",
    next: "Explain that no data is available. Check source availability before trying an explicit read again.",
    reasoning: "An unavailable source is not an empty incident list. No conclusion about safety, radio silence or an attack follows.",
  },
  retained: {
    title: "Source unavailable; earlier snapshot retained",
    detail: "The latest example read failed. The earlier snapshot is eight minutes old; its telemetry was 12 seconds old when captured. It cannot describe the current state.",
    next: "Keep the earlier snapshot labelled as history. Explain the failed refresh and check the source before another read.",
    reasoning: "The earlier 12-second figure is age at capture, not age now. At the fixed exercise clock it would be at least 492 seconds old if the timestamp was reliable; the current source state is unknown.",
  },
};
export function workshopCase(id: string) {
  const item = WORKSHOP_CASES.find(item => item.id === id);
  if (!item) throw Error("Choose a synthetic exercise case");
  const sample = { ...item.sample };
  const state = assessWorkshopSample(sample);
  return { ...item, sample, state, ...interpretation[state] };
}
