import type { AirShieldSnapshot } from "./airshield-state";

// Original synthetic fixtures. No AirShield implementation or captured data.
// The simulated UTC clock is fixed: calendar time must not change the exercise.
export type SampleCase = "a" | "b" | "c" | "d";
export interface SampleState {
  caseId: SampleCase;
  reads: number;
  clock: string;
  snapshot: AirShieldSnapshot | null;
  failed: boolean;
  stale: boolean;
}
const time = (minute: string) => `2026-01-15T10:${minute}:00Z`;
export function newSample(caseId: SampleCase): SampleState {
  return { caseId, reads: 0, clock: time(caseId === "b" ? "02" : "05"), snapshot: null, failed: false, stale: false };
}
function snapshot(at: string): AirShieldSnapshot {
  return {
    observed_at: at, version: "synthetic workshop sample",
    health: { state: "operational", connected: true, operational_ready: true, identity_verified: true, known_nodes: 3, queue_depth: 0, telemetry_age_seconds: 12 },
    incidents: [{ key: "lora:1", protocol: "lora", title: "Sample receiver interruption", severity: "medium", state: "open", last_seen: at, occurrences: 2 }],
    matched_count: 1,
  };
}
export function readSample(previous: SampleState): SampleState {
  const reads = previous.reads + 1;
  const { caseId } = previous;
  if (caseId === "b" && reads === 2) {
    return { ...previous, reads, clock: time("05"), failed: true, stale: previous.snapshot !== null };
  }
  if (caseId === "d" && reads === 1) {
    return { ...previous, reads, failed: true };
  }
  const clock = time(caseId === "b" ? reads === 1 ? "02" : "06" : caseId === "d" ? "06" : "05");
  const value = snapshot(clock);
  if (caseId === "b" && reads > 2) value.health.telemetry_age_seconds = 3;
  if (caseId === "c") {
    value.health.telemetry_age_seconds = null;
    value.incidents[0]!.last_seen = null;
    value.incidents[0]!.occurrences = null;
  }
  if (caseId === "d") {
    value.incidents = [];
    value.matched_count = 0;
    value.health.known_nodes = 0;
  }
  return { caseId, reads, clock, snapshot: value, failed: false, stale: false };
}
export function sampleDate(value: string | null): string {
  if (value === null) return "Not reported";
  return `${value.slice(0, 10)} ${value.slice(11, 19)} UTC`;
}
