import test from "node:test";
import assert from "node:assert/strict";
import { newSample, readSample, sampleDate } from "../src/airshield-samples.ts";

test("a successful sample read has a fixed read clock separate from telemetry age", () => {
  const initial = newSample("a");
  const read = readSample(initial);
  assert.equal(initial.snapshot, null);
  assert.equal(read.snapshot?.observed_at, read.clock);
  assert.equal(read.snapshot?.health.telemetry_age_seconds, 12);
  assert.equal(read.failed, false);
  assert.equal(sampleDate(read.clock), "2026-01-15 10:05:00 UTC");
});

test("failed refresh retains the exact earlier reading; recovery replaces it", () => {
  const success = readSample(newSample("b"));
  const failure = readSample(success);
  assert.equal(failure.snapshot, success.snapshot);
  assert.notEqual(failure.clock, failure.snapshot?.observed_at);
  assert.equal(failure.stale, true);
  assert.equal(failure.failed, true);
  const recovery = readSample(failure);
  assert.notEqual(recovery.snapshot, success.snapshot);
  assert.equal(recovery.snapshot?.observed_at, recovery.clock);
  assert.equal(recovery.snapshot?.health.telemetry_age_seconds, 3);
  assert.equal(recovery.stale, false);
  assert.equal(recovery.failed, false);
  assert.equal(success.reads, 1);
});

test("missing telemetry stays null; first-read failure stays distinct from empty observations", () => {
  const missing = readSample(newSample("c"));
  assert.equal(missing.snapshot?.health.telemetry_age_seconds, null);
  assert.equal(missing.snapshot?.incidents[0]?.last_seen, null);
  assert.equal(missing.snapshot?.incidents[0]?.occurrences, null);
  assert.equal(missing.snapshot?.matched_count, 1);
  const unavailable = readSample(newSample("d"));
  assert.equal(unavailable.snapshot, null);
  assert.equal(unavailable.failed, true);
  assert.equal(unavailable.stale, false);
  const recovered = readSample(unavailable);
  assert.equal(recovered.failed, false);
  assert.equal(recovered.snapshot?.matched_count, 0);
  assert.deepEqual(recovered.snapshot?.incidents, []);
});

test("new and reset cases do not inherit another sample's data", () => {
  const old = readSample(readSample(newSample("b")));
  const reset = newSample(old.caseId);
  const switched = newSample("d");
  assert.equal(reset.reads, 0);
  assert.equal(reset.snapshot, null);
  assert.equal(switched.snapshot, null);
  const a = readSample(newSample("a"));
  a.snapshot!.health.known_nodes = 999;
  assert.equal(readSample(newSample("a")).snapshot?.health.known_nodes, 3);
});
