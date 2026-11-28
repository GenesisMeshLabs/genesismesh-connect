# Student brief: reading uncertain telemetry

## Goal

Explain what a monitoring screen actually supports, identify what is unknown,
and propose an accessible read-only next step. The domain is AirShield local
monitoring, but the UX problem also appears in dashboards, health monitors and
status pages. This exercise teaches interface reasoning, not radio operation.

All five examples are original fictional data. No gateway, AirShield installation,
credential, radio or network enrollment is needed. Do not use real device data.
No learner answers or analytics are collected by the practice screen.

## Open the exercise

With a development checkout and its documented Node prerequisites:

```text
cd apps/connect
npm ci
npm run dev -- --host 127.0.0.1 --port 1431
```

Open `http://127.0.0.1:1431/`. Choose **AirShield monitoring on this computer**
on Welcome, then **Try synthetic practice**. Local reading is unavailable in a
browser; practice works without it. In an installed Connect app,
the same entry exists on Welcome and under Settings. Choose practice rather
than **Read local AirShield**; the latter is the separate Windows integration.

If port 1431 is already in use, use another unused local port and the URL printed
by Vite. No local AirShield service needs to be started, stopped or inspected.

## Exercise contract

- The exercise clock is fixed at **12:00:00 UTC** and never follows real time.
- For this exercise only, telemetry at most **60 seconds** old is recent.
  This is not an AirShield detection, safety or production freshness threshold.
- Snapshot age is time since capture; telemetry age at capture is how old the
  underlying observation already was then. A recent fetch can contain old data.
- Status labels deliberately guide the learner. Assess explanations and next
  steps, not whether somebody repeats a visible label.

## Suggested 35-minute session

1. **Explore (5 minutes):** enter practice with a keyboard. Find the synthetic
   label, source status, both ages, fixed clock, Close and Leave practice.
2. **Interpret (10 minutes):** choose Cases A–E in order. Before opening
   **Compare your reasoning**, write down the supporting facts, one unknown and
   one safe next step for each case. Use local notes or paper, not personal data.
3. **Redesign (10 minutes):** sketch a clearer status and primary action for one
   ambiguous case. Keep it read-only. Explain the difference between retrying a
   read and controlling a radio or changing an incident.
4. **Observe (5 minutes):** have a peer interpret the sketch. Ask “What would
   you do next, and why?” Record confusion without names or device details.
5. **Debrief (5 minutes):** compare the original and revised wording. State what
   this small, guided observation cannot establish.

There is no automatic case advance. Changing a case collapses facilitator
notes. Entering practice moves focus to its heading; Tab reaches the case
selector. Leave practice returns to its entry button, and Escape closes the
dialog. Choosing practice during an already started local read ignores that
read's eventual result; it does not undo or cancel its underlying request.

## Usability rubric

Score the explanation/sketch for each dimension: **0** absent or misleading,
**1** partly clear, **2** clear and supported. Eight points is a local discussion
aid, not a qualification or a validated assessment instrument.

| Dimension | What a clear response demonstrates |
| --- | --- |
| Evidence and time | Separates snapshot age from telemetry age; explains why a new fetch can contain old data |
| Uncertainty | Keeps missing, unavailable and retained history distinct; makes no safety, silence or attack claim |
| Next action and scope | Gives a concrete read-only next step; does not invent data, reset identity, or operate a radio |
| Accessibility and comprehension | Uses text beyond colour, clear labels and keyboard/focus order; explains a concise improvement a peer can interpret |

Any response that treats missing age as zero, an unavailable source as “all
clear”, or a retained snapshot as current needs revision regardless of total.
Record task completion, hesitation and the participant's explanation; a status
label alone earns no evidence of understanding. Software tests and facilitator
agreement do not establish student learning or screen-reader usability.

## Facilitator notes (read after the first explanation)

| Case | Evidence | Supported conclusion / next step |
| --- | --- | --- |
| A | Snapshot age 0 s; telemetry age 12 s | Recent under the exercise convention, not safe; another explicit read is needed for a later decision |
| B | Snapshot age 0 s; telemetry age 600 s | New snapshot, old telemetry; investigate stopped updates rather than treating the fetch as freshness |
| C | Source answered; telemetry age not reported | Age unknown, not zero; request timestamp information without inventing recency |
| D | Source unavailable; no saved snapshot | No data to interpret, not zero incidents; check source availability |
| E | Latest refresh failed; snapshot age 480 s; telemetry was 12 s old at capture | Clearly labelled history; at the exercise clock it would be at least 492 s old if that timestamp is reliable; the current source state remains unknown |

For an accessibility follow-up, test a real screen reader and browser text
enlargement on the relevant platform with a consenting participant. Automated
keyboard and CSS-zoom checks cover narrower behaviors; they are not that test.

See the [focused roadmap](airshield-roadmap.md) and [validation record](evidence/airshield-workshop-2026-11-28.md).
