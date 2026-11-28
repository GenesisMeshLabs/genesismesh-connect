# Reading telemetry: a Connect UX workshop

This is a small, hardware-free teaching case about interpreting uncertain
information. It uses the same snapshot renderer as Connect's AirShield view,
with original synthetic data and a separate browser entry. It does not start
Connect's native runtime or AirShield, read credentials, or communicate with a
gateway. No participant responses are collected or stored by the page.

## Open the exercise

From `apps/connect`, with the repository's Node dependencies installed:

```text
npm ci
npm run dev -- --host 127.0.0.1
```

Open **http://127.0.0.1:1420/airshield-workshop.html**. Keep the server local.
No network enrollment, AirShield account, radio, or native app build is needed.
After `npx vite build`, `npm run preview -- --host 127.0.0.1` serves the same
workshop from the build output; use the port printed by Vite and append
`/airshield-workshop.html`. The browser needs only the locally served assets.

Use **Read sample**, then **Refresh sample** or **Retry sample**. Choosing a
different case or **Reset case** clears its previous result. Every result is
labeled as sample data. The simulated UTC clock advances according to the case;
it is independent of the real date, time zone, and elapsed classroom time.

## Student brief: one hour

Your design question: *Can someone decide what this reading establishes and what
to do next without mistaking missing or old information for a current result?*
This is not a test of radio expertise or threat attribution.

1. **Interpret (10 minutes).** In Case A, choose Read sample. In Case B, choose
   Read sample and then Refresh sample. In Case C, choose Read sample. In Case D,
   choose Read sample. For each result, write what you know, what you do not know,
   a visible clue, and a reasonable next action. Do not consult the facilitator
   key yet. A recent read does not prove that the telemetry itself is recent.
2. **Observe (15 minutes).** In pairs, one person operates the page and thinks
   aloud while the other takes task notes. Ask, “What can you tell from this
   screen, and what would you do next?” Avoid naming the expected state. Use a
   different case order for the second person. Do not collect names or personal
   information; use nonidentifying task notes. Repeat one task using only the
   keyboard. In Case B, try Retry sample; in Case D, do the same.
   These are practice observations after familiarization, not a first-use
   baseline. A later first-use study needs people who have not completed the
   interpretation step or seen the facilitator key.
3. **Improve (20 minutes).** Choose one observed misunderstanding, write a
   hypothesis, and sketch or implement one display or wording change. Keep the
   synthetic label, read-only actions, missing values and uncertainty intact.
   Do not add a safety score or infer an attack from the observations.
4. **Check (10 minutes).** Repeat the task with the same cases and record whether
   the misunderstanding remains. Note that familiarity can improve performance;
   a peer exercise cannot establish general effectiveness or accessibility.
5. **Debrief (5 minutes).** Compare the visible evidence with the key below.
   Submit one annotated before/after view, your hypothesis, task notes, rubric
   results, and one limitation or unresolved question.

## Usability rubric

Score each dimension 0 (incorrect/unsupported), 1 (partly correct or prompted),
or 2 (correct without a hint). Record the visible clue or participant explanation
alongside each score; the total alone is not evidence of success.

| Dimension | Observable criterion for 2 |
| --- | --- |
| Read state | Distinguishes a completed read, retained earlier snapshot, and no received snapshot. |
| Time and missing data | Separates read time from telemetry age; treats “Not reported” as unknown, not zero. |
| Next action | Chooses an explicit read/retry or further verification appropriate to the case; never assumes retry will succeed. |
| Limits of inference | Explains why readiness, zero observations, or a missing value cannot establish safety or an attack. |

Also record whether selection, read/retry and reset can be completed by keyboard,
whether focus stays visible and predictable, and whether changing cases causes
confusion. Do not score a person's assistive-technology skill. Screen-reader
semantics in automated tests are not evidence of successful screen-reader use.
If someone cannot complete a task, keep that finding even if the numerical score
looks acceptable. Use the results to choose a revision, not to certify a product
or grade familiarity with the answer labels.

## Facilitator key: reveal after interpretation

| Case and action | Scripted evidence | Interpretation and limit |
| --- | --- | --- |
| A: Read | Read and simulated clock both 10:05 UTC; telemetry age 12 seconds at read. | Successful current sample snapshot. “Fresh” here describes this read, not a universal freshness threshold, live feed, safety, or coverage. |
| B: Read, Refresh | Successful read at 10:02; refresh fails at 10:05; earlier values remain. | Stale retained snapshot. Its “12 seconds at read” is not 12 seconds at the later clock. Retry succeeds at 10:06 and replaces it. |
| C: Read | Successful read at 10:05; telemetry age and event time/count are not reported; one observation exists. | Missing fields in a received snapshot. Neither zero telemetry age nor absence of observations can be inferred. |
| D: Read | First read fails; there is no earlier snapshot. | Service unavailable for this read; monitoring state is unknown. Retry at 10:06 returns zero observations, which still cannot establish safety. |

All retries here are deterministic teaching transitions. Real services can keep
failing. No freshness service-level agreement is being proposed.

## Provenance and evidence

The cases were authored for this repository, not captured from a person, device,
or AirShield installation. No AirShield source, rule logic, assets or dataset is
copied. The original interface integration and its licensing boundary are in
[AirShield monitoring](airshield.md). This case implies no affiliation with or
endorsement by AirShield and makes no educational accreditation claim.

The workshop and live view share `src/airshield-view.ts`. Tests exercise the
actual workshop URL, transitions, keyboard focus, narrow layout, source labels,
and absence of native startup/API access. Existing live-view fixtures remain
regressions for the shared renderer. This is implementation evidence; learning
effectiveness, real assistive-technology use, installed app behavior and hardware
operation require their own evidence. See the [roadmap](airshield-learning-roadmap.md).

From `apps/connect`, the repeatable checks are `npm test`, `npx tsc --noEmit`,
`npx vite build`, and
`npx playwright test --config playwright.airshield-preview.config.ts --workers=1`.
The last command exercises the built workshop and Connect entry pages. The normal
browser suite also runs the workshop cases against the development entry.
The [validation record](airshield-workshop-validation.md) lists the completed
checks, independent review findings and evidence limits.
