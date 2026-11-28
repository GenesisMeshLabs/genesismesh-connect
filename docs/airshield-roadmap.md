# AirShield: a read-only telemetry UX case

## Purpose and boundary

Use Connect's existing AirShield monitoring view as a small, reproducible UX
case: help a reader distinguish recent telemetry, old telemetry, missing age
and an unavailable source, without mistaking a successful fetch for current
evidence. Students can evaluate wording, accessibility and a safe next action
without a radio, AirShield installation or Genesis Mesh network.

This is a Connect interface exercise. It contains original synthetic data and
teaching material, not an AirShield runtime or detection implementation. It
does not establish an affiliation, hardware capability, attack attribution,
radio safety or independently verified Genesis Mesh evidence. The existing
[integration boundary and provenance](airshield.md#source-and-reuse) still apply.

## Delivered first slice

From **Welcome → AirShield monitoring on this computer → Try synthetic practice**,
or **Settings → AirShield monitoring → Try synthetic practice**, open five
guided cases in the actual application view. The same welcome route works in
an ordinary browser, including non-Windows platforms, without native mocks.

- Every case retains a synthetic provenance heading and a fixed exercise clock.
- Snapshot age and telemetry age at capture are separate fields.
- A newly read snapshot may contain ten-minute-old telemetry.
- Missing age is unknown; unavailable data is not an empty incident list.
- A failed refresh may retain history without claiming a current state.
- The 60-second convention is explicitly an exercise rule, not a production SLA.
- Keyboard controls, text statuses and facilitator notes support guided critique.
- Practice creates no native snapshot calls, gateway traffic or stored learner
  responses. A pre-existing local read may finish, but its reply cannot cross
  the mode boundary. Leaving practice clears results and requires a new explicit
  local Read. No automatic polling or radio controls are added.

The [student brief and rubric](airshield-workshop.md) assess interpretation,
unknowns, safe next steps and an accessible design improvement. Visible status
labels make this guided practice, not a blind state-recognition experiment.

## Sequenced next work

| Stage | Outcome | Evidence required before calling it complete |
| --- | --- | --- |
| First slice | Reproducible synthetic practice through the existing entry point | Pure-state tests, actual-entry browser tests including no native runtime, existing monitor regressions, two independent read-only reviews; native smoke reported separately |
| Usability observation | Understand whether readers explain uncertainty and choose a safe next step | Consented observations using the rubric; record task outcomes without personal/device data; do not substitute scripted test passes for learner results |
| Accessible refinement | Improve copy, layout and navigation from those observations | Keyboard/reflow regressions and actual screen-reader/text-enlargement checks on the claimed platforms |
| Live age presentation | Apply justified recency wording to separately installed local AirShield | Define timestamp origin, clock uncertainty, age semantics and an agreed operational threshold first; add synthetic API tests and qualified local checks, without treating the workshop threshold as policy |
| Further cases | Explore contradictory timestamps or partial source failures | A specific learning question, original bounded fixtures, expected safe conclusions and refusal cases; retain current local/read-only scope |

## Explicitly outside this track

No remote monitor, radio scanning, interception, retuning, transmission, incident
acknowledgment/resolution, credential management, background collection or
automatic corrective actions. No external source/assets are copied. Synthetic
practice is not a substitute for AirShield licensing, physical-device testing,
security validation or core audit evidence. No learning-management platform,
accounts or unrelated infrastructure is introduced.

## Acceptance and limits

The software checks demonstrate the implementation and simulated failure cases
actually exercised. They do not demonstrate learning effectiveness or
assistive-technology acceptance. Native Windows, browser, other native platforms
and physical hardware must be reported as separate evidence classes.

The [workshop validation record](evidence/airshield-workshop-2026-11-28.md) records
the tested revision, reviewer findings, checks and remaining limits.
