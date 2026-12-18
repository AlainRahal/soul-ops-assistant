# soul-ops-assistant (Mark II — Ongoing Open-Source Series)

> **Flagship Open-Source Assistant Series (Mark I -> Mark II -> ...):** Zero-Trust local task router, RFC 1918/PII/PEM sanitizer, ITIL v4 KEDB runbook matcher (`INC-001`–`INC-010`), human-in-the-loop (HITL) approval guardrail, and structured operator brief generator aligned with NIST SP 800-207.

Built by **[Alain Rahal](https://alainrahal.github.io/)** ([GitHub](https://github.com/AlainRahal) · [LinkedIn](https://www.linkedin.com/in/alain-rahal-it/)).

## Capabilities (Mark II)
- **`sanitizePromptInput`**: Masks IPv4 addresses, email addresses, and PEM keys before any AI or automation handler reads input.
- **`routeAssistantIntent`**: Routes tasks deterministically across `networking`, `itil-troubleshooting`, `budgeting`, and `cryptography-security`, enforcing `requiresHumanApproval` on any state-changing action.
- **`lookupRunbookStep`**: Matches sanitized symptoms against ITIL v4 KEDB entries (`INC-001` through `INC-010`) and returns clear recovery guidance.
- **`generatePlainOpsBrief`**: Produces a structured ITIL v4 operator brief while holding `safeToExecute = false` until explicit human approval is granted on state-changing operations.

## Usage
```bash
npm test
node src/cli.js route "Apply VLAN 40 config on Cisco switch"
node src/cli.js runbook "Client getting 169.254 APIPA address"
node src/cli.js brief "Push OSPF MTU change on switch"
node src/cli.js sanitize "Host 10.20.30.40 failed"
```

## Contributing & Series Roadmap
Fork and help build **Mark III**! See [CONTRIBUTING.md](CONTRIBUTING.md) for open starter tasks (OIDC/OAuth2 isolated adapters, signed webhook dispatchers, and ITIL v4 Change Enablement plugins).
