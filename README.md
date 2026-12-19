# SouL Ops Assistant — Mark II

**Zero-Trust Local AI Router, ITIL v4 KEDB Matcher & Human-in-the-Loop Operations Assistant** — By **[Alain Rahal](https://alainrahal.github.io/)**

[Engineering Portfolio](https://alainrahal.github.io/projects/) · [ITIL v4 Runbooks](https://alainrahal.github.io/runbooks/) · [LinkedIn](https://www.linkedin.com/in/alain-rahal-it/) · [Release v1.1.0](https://github.com/AlainRahal/soul-ops-assistant/releases/tag/v1.1.0)

![SouL Ops Assistant Mark II Architecture](assets/soul-architecture.svg)

---

## Overview

Most AI assistants fail in real infrastructure work for two simple reasons: engineers paste raw switch IPs or private keys straight into prompts, and the assistant tries to act on state-changing commands without a safety gate.

**SouL Ops Assistant** solves that boundary first. Every prompt or incident symptom passes through local sanitization **before** routing, correlates against a deterministic **ITIL v4 Known Error Database (`INC-001`–`INC-010`)**, and refuses to mark any write/apply/reload operation as executable unless an operator explicitly approves it (`approved = true`).

This is an **ongoing open-source flagship series** (`Mark I` $\rightarrow$ `Mark II` $\rightarrow$ `Mark III`) built with zero external dependencies in Node.js ES Modules so any engineer can read every line, run `npm test`, and extend it cleanly.

---

## What's New in Mark II (`v1.1.0`)

### Measured Behavior

| Check | Result |
|---|---|
| Automated unit test suite (`node --test`) | **6 / 6 passing** |
| ITIL v4 KEDB Runbook Catalog | **14 / 14 entries** (`INC-001`–`INC-014`) |
| Fail-closed approval enforcement | `safeToExecute = false` by default on `apply`/`push`/`reload`/`shutdown`/`delete`/`write` |
| External runtime dependencies | **0** (Node.js standard library only) |

### Key Additions & Fixes Since Mark I
- **Deterministic KEDB Lookup (`lookupRunbookStep`):** Matches sanitized incident symptoms (such as `169.254` APIPA DHCP drops, `0xc000000f` UEFI/BitLocker boot errors, OSPF/BGP MTU mismatches, and Kerberos NTP skew) across `INC-001`–`INC-014` directly to structured recovery steps.
- **Hierarchical Payload & Change Gate (`parseOperationalPayload` & `assessChangeEnablementGate`):** Ignores commented write keywords while enforcing fail-closed ITIL v4 Change Enablement gates on live state changes.
- **Fail-Closed Operator Briefs (`generateOperatorIncidentBrief`):** Combines sanitization, intent classification, KEDB matching, and approval state into a single structured brief (`summary`, `nextStep`, `safeToExecute`).
- **Fixed Partial-IP Redaction Edge Case:** Verified that partial prefixes like `169.254` (APIPA symptom keyword) remain searchable while full IPv4 addresses (`192.168.10.25`) are cleanly masked to `[REDACTED]`.

---

## Capabilities

| Capability | Behavior & Verification |
|---|---|
| **Local PII / Secret Sanitizer** | Masks IPv4 addresses, email addresses, and PEM private keys before any downstream module sees input |
| **Deterministic Intent Router** | Routes requests cleanly across `networking`, `itil-troubleshooting`, `budgeting`, and `cryptography-security` |
| **ITIL v4 KEDB Correlation** | Maps symptoms to `INC-001` through `INC-010` matching the live [ITIL Runbooks Hub](https://alainrahal.github.io/runbooks/) |
| **Human-in-the-Loop (HITL) Gate** | Defaults `approved = false`; holds `safeToExecute = false` for any state-changing switch or OS action |
| **CLI Inspection Modes** | Supports `route`, `runbook`, `brief`, and `sanitize` directly from the terminal |

---

## Design Boundaries (What Mark II Deliberately Does Not Do)
- **No Unapproved SSH/NETCONF Execution:** Mark II never opens live sockets to switches or endpoints; it generates verified dry-run routing and recovery briefs.
- **No External LLM Lock-In:** The core guardrail and KEDB layer runs 100% offline with deterministic output; external model adapters are planned for `Mark III`.

---

## Quick Start

```bash
npm test
node src/cli.js runbook "Client 192.168.10.25 getting 169.254 APIPA address"
node src/cli.js brief "Push OSPF MTU change on switch"
node src/cli.js sanitize "Host 10.20.30.40 failed and notify admin@example.org"
```

### Example Output (`brief` with unapproved change)
```json
{
  "mark": "Mark II",
  "domain": "networking",
  "suggestedModule": "switch-remote-config-lab",
  "runbookId": "INC-004",
  "safeToExecute": false,
  "summary": "[Mark II] OSPF / BGP Routing Adjacency Flap or MTU Mismatch -> switch-remote-config-lab (networking).",
  "nextStep": "Paused for explicit operator approval before running switch-remote-config-lab. Compare interface L2/L3 MTU, timers, and HMAC-SHA-256 keychain settings on both peers before clearing routing neighbors."
}
```

## Contributing & Mark III Roadmap
Fork and help build **Mark III**! Open starter tasks are listed in [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).
