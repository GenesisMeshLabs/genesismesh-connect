# Local AirShield monitoring in Connect

## Synthetic practice without a gateway

Choose **Try synthetic practice** in the AirShield view from Welcome or Settings.
It works in an ordinary browser and on unsupported local-monitoring platforms.
Five original fictional examples distinguish snapshot age, telemetry age,
missing information, unavailable data and retained history after a failed read.
The exercise clock and recency convention are explicitly synthetic; they do not
change the local adapter or establish a production freshness threshold.

Practice invokes no native snapshot command and stores no learner responses.
Leaving it clears displayed examples and requires a separate explicit local
Read. An earlier in-flight local read may finish but cannot populate practice.
See the [student brief](airshield-workshop.md), [roadmap](airshield-roadmap.md) and
[separate validation evidence](evidence/airshield-workshop-2026-11-28.md).

## Local monitoring

On the Windows computer running AirShield, open **Connect → Settings → AirShield
monitoring**. The same view is available from Connect's welcome screen, so a
Genesis Mesh network is not required for this local read.

Start your separately installed AirShield with its authenticated Windows launcher.
Then choose **Read local AirShield**. Connect reads its health and up to 25 recent
LoRa/Z-Wave incident observations. **Refresh local AirShield** takes another
snapshot; there is no background polling. A failed refresh retains the earlier
snapshot with a stale label. Closing the view clears its display state.

The first integration supports AirShield's local Windows deployment only.
It neither installs nor starts AirShield, and does not connect to a remote
AirShield host. The gateway still owns its radio and database. No scanning,
retuning, transmission, incident acknowledgment or incident resolution is exposed.

## Credentials and boundaries

Opening the view checks platform availability only. An explicit read uses the
current Windows account's existing `AirShield/api-token.dpapi` under Local App
Data. Native code opens that bounded credential with AirShield's existing DPAPI
purpose. It never creates, repairs or replaces the credential. The token does
not enter the WebView, browser storage, URLs, exported records or error messages.

The independently implemented client permits only authenticated GET requests to
`http://127.0.0.1:8000/`, `/api/health` and
`/api/soc/incidents?limit=25`. It does not accept caller-selected addresses,
paths or request bodies, follow redirects, or use environment proxies. Response
size, time and display fields are bounded; unknown fields, raw evidence and
device identifiers are not passed to the display. Invalid responses refuse the
whole snapshot. Nothing is shared with other Connect members.

AirShield's local API trusts the Windows account and its local processes. This
integration does not add remote service identity or turn AirShield telemetry into
signed Genesis Mesh evidence. A ready gateway is not proof of safety, an empty
incident list is not proof of radio silence, and observations do not establish
attack attribution. Connect's existing authority, approval and resource-access
checks are unchanged.

## Source and reuse

The interface was inspected in the private `afiay/AirShield` repository at
`1191b0e4c45890077c33c10327fbe119811ca8c1` (Preview 7), including its README,
dependency manifest, security model and HTTP/credential interfaces. Its README
explicitly provides no license grant, and no license file was present.

Connect contains an original interoperability client and synthetic tests only.
No AirShield source, detection logic, dashboard, dependencies or runtime is copied,
bundled or executed by this integration. Copying or distributing AirShield itself
remains blocked until its owner supplies appropriate permission or licensing.
AirShield must be installed separately with the owner's permission.

## Validation

The focused Rust tests use synthetic loopback HTTP responses and disposable
current-user DPAPI records. Browser tests load Connect's actual `index.html`
and `main.ts`, with simulated native replies, and cover the welcome and Settings
entry points, explicit consent, stale/late responses, unsupported platforms and
plain-text rendering. These fixtures do not qualify RF detection, hardware,
radio lifecycle or the independently installed AirShield application.

Run the focused checks from the repository root:

```text
cargo test -p connect-core --lib airshield --locked
```

From `apps/connect`:

```text
npm test
npx tsc --noEmit
npx playwright test airshield.spec.ts --workers=1
```

For the Windows native smoke test, also from `apps/connect`:

```text
npx tauri build --debug --features webdriver --no-bundle --ci --config tests/desktop/airshield.conf.json -- --locked
node tests/desktop/airshield.mjs
```

This builds the actual Connect UI and native commands under a separate test app
identifier. The unused authority sidecar is omitted from this smoke build. The
runner uses a disposable Connect profile, its own current-user DPAPI fixture,
and a synthetic HTTP service. It refuses to occupy port 8000 when another service
already uses it. It does not open the user's AirShield credential or operate a
radio. This is native integration evidence, not distribution or hardware acceptance.

Baseline integration validation, before synthetic practice, at
`5a3048db8a1f48eff5d171875ef79d20481dde91` on Windows on 28 November 2026:
11 focused Rust tests (including DPAPI),
83 frontend unit tests, eight browser cases, TypeScript checking, contract
inventory checking, the native debug smoke build, and its four end-to-end checks
passed. The native run used real Tauri IPC and DPAPI with synthetic API data;
opening the view made no HTTP requests, Read made the three expected authenticated
GETs, and a refused refresh retained an explicitly stale snapshot. Its disposable
profile and service were cleaned up. No live AirShield installation or radio was
used for this validation.

For the subsequent synthetic workshop slice and current test counts, see the
[workshop validation record](evidence/airshield-workshop-2026-11-28.md).
