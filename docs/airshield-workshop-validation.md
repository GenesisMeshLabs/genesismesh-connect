# Synthetic telemetry workshop validation

Local validation on Windows, 28 November 2026, for the workshop change based on
`5a3048db8a1f48eff5d171875ef79d20481dde91`. These are implementation checks, not
evidence of learning effectiveness, assistive-technology usability or radio
operation.

| Check | Recorded result |
| --- | --- |
| Frontend unit suite (`npm test`) | 87 passed, including four new sample-transition tests. |
| TypeScript (`npx tsc --noEmit`) | Passed. |
| Vite production build (`npx vite build`) | Passed; both Connect and the workshop are built. |
| Normal browser suite | 59 passed against the development server, including the workshop's documented entry. |
| Built-entry browser suite | 13 passed: five workshop cases and eight existing AirShield-view regressions. |
| Contract inventory (`node scripts/connect-contract.mjs check`) | Passed; no trust or operation-contract change. |
| Isolated Windows debug smoke build | Passed with `webdriver` and the existing `tests/desktop/airshield.conf.json`. |
| Native Windows AirShield smoke | Four checks passed at 21:04:45-21:04:50 UTC using real Tauri IPC and disposable DPAPI/API fixtures. |

The native executable's SHA-256 was
`3ce1753516c9029b737b3e11d865a3d40ca1d3e2c0bcafc4399aa5f43ad92f75`.
The initial native rebuild ran out of disk space; only this checkout's generated
incremental cache and failed archive were removed. The successful retry disabled
incremental caching. No source or other project data was removed.

The browser checks cover fixed simulated time, successful reads, retained stale
snapshots, missing fields, first-read failure, explicit recovery, reset/case
isolation, keyboard focus and 320px reflow. The workshop check observes no native
startup, gateway API requests, browser storage writes or console errors while
operating every case. The native regression observes no API request on opening,
three authenticated GETs on Read, and a stale retained snapshot after a failed
refresh. It does not use the user's saved credentials or an actual AirShield.

Local screenshots, traces and native JSON evidence are generated under
`apps/connect/test-results/` and are not committed. The normal qualification
workflow now includes the built-entry suite; this local record does not claim
hosted CI passed before it runs on the resulting commit.

## Independent review

Two separate agents reviewed read-only; neither edited files or ran tests.

- **UX/accessibility critic:** reviewed source, brief, roadmap, desktop and
  320px keyboard screenshots. Required clear synthetic labels, separate read and
  telemetry times, visible state distinctions and predictable focus. Requested
  machine-readable simulated time and clearer missing occurrence counts; both
  were implemented. After the passing focused tests, reported no remaining
  material objection to the scoped slice.
- **Skeptical teaching/scope/provenance reviewer:** required actual failure and
  recovery transitions, neutral cases, evidence-based interpretation, original
  fixtures and separate acceptance gates. Requested an explicit distinction
  between familiarized practice and first-use research; the brief now makes it.
  After inspecting source, documents and the saved passing result, reported no
  remaining material objection.

These reviews concern implementation and teaching design. No learner study,
screen-reader session, WCAG conformance assessment, hardware test, firmware
change, distribution release or deployment is established by them. The native
smoke build omits the unused authority sidecar and uses a separate test identity.
AirShield licensing and real-service acceptance remain separate from this
original synthetic exercise.

## Changed-file map

- Workshop entry: `apps/connect/airshield-workshop.html`.
- Fixture behavior and presentation: `apps/connect/src/airshield-samples.ts`,
  `airshield-workshop.ts`, `airshield-workshop.css`.
- Shared renderer and native-view integration: `apps/connect/src/airshield-view.ts`,
  `airshield.ts`.
- Build and checks: `apps/connect/vite.config.ts`,
  `playwright.airshield-preview.config.ts`, `tests/airshield-samples.test.ts`,
  `tests/browser/airshield-workshop.spec.ts`, `.github/workflows/qualification.yml`.
- Documentation: `README.md`, `docs/airshield.md`, `airshield-workshop.md`,
  `airshield-learning-roadmap.md`, and this validation record.
