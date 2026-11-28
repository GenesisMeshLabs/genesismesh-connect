# AirShield UX learning case roadmap

Goal: use Connect's real read-only monitoring view as a bounded UX case about
evidence, uncertainty and recovery. Keep teaching artifacts close to the product
code so changes can be checked against its behavior. This is not a plan for a
school platform, commercial venture, partnership or accredited program.

| Slice | Deliverable | Exit evidence | State |
| --- | --- | --- | --- |
| 1. Interpret a reading | Local synthetic workshop, shared Connect renderer, four cases with read/failure/recovery, student brief and rubric. | Unit transitions, actual workshop entry tests, existing live-view regressions, keyboard/reflow inspection, two independent reviews. | Implemented; validation is recorded with the change. |
| 2. Evaluate understanding | Small facilitated peer study using the brief; record only nonidentifying task observations. | Observed misconceptions and task completion, including keyboard use; revise wording and repeat. Preserve failures and study limitations. | Not run; no learning-effect claim. |
| 3. Improve one interaction | One change motivated by observed confusion, with before/after rationale. | Regressions for retained stale data, missing versus zero, first-read failure and recovery; review whether the live view should adopt it. | Depends on slice 2; no automatic production redesign. |
| 4. Broaden accessibility evidence | Review with actual assistive technology and relevant users; fix demonstrated barriers. | Evidence for announcements, focus, zoom/reflow and task interpretation beyond DOM assertions. | Not qualified by automated tests. |
| 5. Optional real-service comparison | Separately authorized read-only comparison against an independently installed AirShield. | Confirm API compatibility and user understanding with explicit provenance; distinguish local telemetry from verified trust evidence. | Optional, never a teaching prerequisite; licensing and hardware acceptance remain separate. |

Every slice preserves explicit reads, local-only observations, native credential
boundaries and existing Genesis Mesh approval/trust semantics. No scanning,
interception, radio transmission, firmware changes, automated incident changes
or offensive features are part of this roadmap. Do not add founder information,
student records, analytics, admissions, billing, learning accounts or unrelated
school infrastructure to Connect.

The first slice deliberately has no hardware requirement. A successful browser
fixture or peer exercise must not be described as native-app, radio, security,
accessibility or educational-effectiveness acceptance. The separately installed
AirShield still has no source reuse grant in the inspected revision; this roadmap
does not authorize copying or distribution. Use original synthetic cases and the
documented interoperability boundary only.

Start with the [student brief and facilitator rubric](airshield-workshop.md).
The first slice's [validation and independent review record](airshield-workshop-validation.md)
separates the checks already passed from the remaining acceptance work.
Any later code change should identify the observed problem, preserve the four
state distinctions, pass the relevant normal repository checks, and receive
independent UX/accessibility and skeptical scope/evidence review before delivery.
