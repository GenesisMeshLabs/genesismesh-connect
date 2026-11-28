# AirShield synthetic workshop validation — 28 November 2026

Baseline: `5a3048db8a1f48eff5d171875ef79d20481dde91`.

Scope: original local synthetic practice in Connect's existing AirShield dialog,
plus a student brief/rubric and focused roadmap. The native local adapter is
unchanged. No external AirShield source/assets/runtime, real device/personal
data, radio operations, deployment or affiliation claims are included.

The five fixed-clock cases distinguish recent telemetry, a new snapshot of old
telemetry, missing age, unavailable data and retained history. The 60-second
rule is a teaching convention only. Practice is guided, not a blind recognition
test, and does not collect learner responses or analytics.

## Local checks completed on Windows

| Check | Result |
| --- | --- |
| `npm test` in `apps/connect` | 88 passed, including five new workshop-state tests |
| `npx tsc --noEmit` and `npx vite build` | Passed |
| `npx playwright test --workers=2` in `apps/connect` | All 60 browser cases passed, including 14 AirShield cases |
| `cargo test -p connect-core --lib airshield --locked` | 11 passed, including current-user DPAPI and synthetic fixed-loopback HTTP refusal cases; 114 unrelated tests filtered |
| `node scripts/connect-contract.mjs check` | Passed: 419 public declarations classified; no product parity claimed |
| `node --test scripts/tests/connect-contract.test.mjs` | 11 passed |
| `cargo fmt --all -- --check` and `git diff --check` | Passed |

Browser tests use the actual `index.html`/`main.ts` Welcome and Settings entry
points. One complete practice path runs without native IPC mocks or a gateway.
Other cases simulate native replies to exercise the existing local monitor and
held-read mode transitions. Checks cover all five cases, no practice snapshot
calls, no gateway requests on the unmocked practice path, no practice persistence,
keyboard/focus/Escape/reset, text-safe rendering and late-response isolation.

The first reflow run exposed an unreachable Leave button at 200% CSS zoom.
Changing the AirShield dialog's maximum height from viewport units to a
percentage kept it within its containing viewport. The full browser rerun passed
at 320px and 390px with 200% CSS zoom, including scrolling to Leave. The 320px
normal-zoom screenshot was also visually inspected. CSS zoom is not a substitute
for real browser text enlargement or a screen-reader session.

The focused Rust run reported existing warnings in unrelated code
(`unused_mut`, `private_interfaces`, `dead_code`); no Rust source was changed.

## Native Windows qualification, separate from browser fixtures

A fresh isolated native debug build was attempted locally using
`tests/desktop/airshield.conf.json`. It was deliberately stopped before linking
because the disk was nearly full. That attempt does **not** count as a completed
native build or smoke pass. Recursive cleanup of generated test artifacts
was blocked by automatic approval review; no cleanup bypass was attempted.

The existing Windows desktop CI job now builds that isolated test identifier
after its ordinary desktop journey and runs `tests/desktop/airshield.mjs`.
The runner opens the app's own bundled WebView2 entry through real Tauri IPC.
It checks all five practice cases with zero gateway requests, then the existing
explicit authenticated read and refused-refresh history behavior. It uses its
own temporary profile, disposable current-user DPAPI credential and synthetic
loopback service; it refuses an occupied port 8000 and never stops another service.
The `AirShield-native-Windows-<commit>` CI artifact contains its request/check
record and screenshots. A missing or failed run is not a native pass.

CI results must be read on the delivered commit in the normal
[Connect qualification workflow](../../.github/workflows/qualification.yml).
This local record does not pre-claim a future CI result; merge requires the
normal checks to finish successfully. No checks or repository protections are
disabled by this change.

## Independent read-only reviews

Two distinct reviewers inspected the implementation and docs without editing:

- **UX/accessibility critic:** initial concerns were synthetic/live separation,
  distinct ages and unknown states, keyboard/focus behavior, late replies and
  narrow/enlarged layouts. Final source review and visual inspection of the
  320px screenshot found no material objections in the scoped implementation.
- **Teaching/provenance skeptic:** initial concerns were meaningful explanation
  tasks, guided rather than blind assessment, missing/unavailable/history
  separation, original fixtures and limited evidence claims. Final source,
  roadmap and brief review found no material objections; explanation, redesign,
  peer observation and debrief now form the teaching task.

These are bounded source/design reviews, not independent execution of every
automated check and not certification of accessibility or learning outcomes.
Both reviewers also completed a read-only follow-up on this local evidence
record and the CI source addition, with no material objections. That approval
covers source and evidence representation only. Native CI execution, artifacts
and all normal merge checks still require verification before merge.

## Limits

No live AirShield service, RAK hardware, real telemetry, mobile device, native
macOS/Linux app, radio behavior, production packaging, distribution or deployment
was qualified. No screen-reader or actual student/nontechnical-user session was
performed. Existing local-read API/credential behavior is covered by synthetic
tests, not a new external-system acceptance test. A local read already in flight
may finish after entering practice; its result is ignored, not cancelled.

See the [roadmap](../airshield-roadmap.md) for the separate evidence gates before
claiming learning effectiveness or extending live monitoring behavior.
