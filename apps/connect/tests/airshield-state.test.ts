import test from "node:test";
import assert from "node:assert/strict";
import { airShieldDate, airShieldReadiness, airShieldSeverity, airShieldState } from "../src/airshield-state.ts";

const health = { state: "operational", connected: true, operational_ready: true, identity_verified: true, known_nodes: 2, queue_depth: 0, telemetry_age_seconds: 2 };

test("readiness never turns a disconnected or unverified radio into healthy monitoring", () => {
  assert.equal(airShieldReadiness(health), "Monitoring ready at last read");
  assert.equal(airShieldReadiness({ ...health, connected: false }), "Radio disconnected at last read");
  assert.equal(airShieldReadiness({ ...health, identity_verified: false }), "Radio identity unconfirmed at last read");
  assert.equal(airShieldReadiness({ ...health, operational_ready: false }), "Monitoring needs attention at last read");
});

test("missing dates and unknown observation categories remain unconfirmed", () => {
  assert.equal(airShieldDate(null), "Not reported");
  assert.equal(airShieldDate("not-a-date"), "Not reported");
  assert.equal(airShieldState("observed"), "One-time observation");
  assert.equal(airShieldState("safe"), "Unspecified state");
  assert.equal(airShieldSeverity("proven attack"), "Unspecified severity");
});
