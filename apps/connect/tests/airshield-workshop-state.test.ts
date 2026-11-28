import test from "node:test";
import assert from "node:assert/strict";
import { assessWorkshopSample, workshopCase, WORKSHOP_CASES, WORKSHOP_RECENT_SECONDS } from "../src/airshield-workshop-state.ts";

test("newly read old telemetry is not made fresh by its snapshot", () => {
  assert.equal(workshopCase("a").state, "fresh");
  assert.equal(workshopCase("b").sample.snapshotAgeSeconds, 0);
  assert.equal(workshopCase("b").state, "stale");
  assert.equal(assessWorkshopSample({ sourceAvailable: true, snapshotAgeSeconds: 0, telemetryAgeAtReadSeconds: WORKSHOP_RECENT_SECONDS }), "fresh");
  assert.equal(assessWorkshopSample({ sourceAvailable: true, snapshotAgeSeconds: 1, telemetryAgeAtReadSeconds: WORKSHOP_RECENT_SECONDS }), "stale");
});
test("missing age, no data and retained history remain different", () => {
  assert.equal(workshopCase("c").state, "missing");
  assert.equal(workshopCase("c").sample.telemetryAgeAtReadSeconds, null);
  assert.equal(workshopCase("d").state, "unavailable");
  assert.equal(workshopCase("d").sample.snapshotAgeSeconds, null);
  const retained = workshopCase("e");
  assert.equal(retained.state, "retained");
  assert.equal(retained.sample.telemetryAgeAtReadSeconds, 12);
  assert.equal(retained.sample.snapshotAgeSeconds, 480);
  assert.match(retained.reasoning, /492/);
  assert.match(retained.detail, /cannot describe the current state/);
});
test("all guided cases have a bounded interpretation and a safe next step without a safety claim", () => {
  assert.equal(WORKSHOP_CASES.length, 5);
  assert.equal(new Set(WORKSHOP_CASES.map(item => item.id)).size, 5);
  for (const fixture of WORKSHOP_CASES) {
    assert.match(fixture.label, /^Case [A-E]$/);
    const value = workshopCase(fixture.id);
    assert.ok(value.next.length > 30 && value.reasoning.length > 30);
    assert.doesNotMatch(JSON.stringify(value), /https?:|device_id|api-token|localhost/);
  }
});
test("synthetic cases are repeatable and callers cannot change later exercises", () => {
  const first = workshopCase("a");
  first.sample.telemetryAgeAtReadSeconds = 999;
  assert.equal(workshopCase("a").sample.telemetryAgeAtReadSeconds, 12);
  assert.deepEqual(workshopCase("e"), workshopCase("e"));
  assert.throws(() => workshopCase("live"));
});
test("invalid synthetic ages are refused rather than presented as recent", () => {
  for (const age of [-1, NaN, Infinity])
    assert.throws(() => assessWorkshopSample({ sourceAvailable: true, snapshotAgeSeconds: 0, telemetryAgeAtReadSeconds: age }));
  assert.throws(() => assessWorkshopSample({ sourceAvailable: true, snapshotAgeSeconds: null, telemetryAgeAtReadSeconds: null }));
  assert.throws(() => assessWorkshopSample({ sourceAvailable: false, snapshotAgeSeconds: null, telemetryAgeAtReadSeconds: 0 }));
});
