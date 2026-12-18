# alain-ops-assistant (Mark I — Ongoing Open-Source Series)

> **Flagship Open-Source Assistant Series (Mark I -> Mark II -> ...):** Privacy-first local task router, PII/IP sanitizer, human-approval guardrail, and modular plugin hub connecting Networking, ITIL Troubleshooting, Budgeting, and Applied Cryptography tools.

Built by **[Alain Rahal](https://alainrahal.github.io/)** ([GitHub](https://github.com/AlainRahal) · [LinkedIn](https://www.linkedin.com/in/alain-rahal-it/)).

## Capabilities (Mark I)
- **`sanitizePromptInput`**: Masks IPv4 addresses, email addresses, and PEM keys before any AI or automation handler reads input.
- **`routeAssistantIntent`**: Routes tasks deterministically across `networking`, `itil-troubleshooting`, `budgeting`, and `cryptography-security`, enforcing `requiresHumanApproval` on any state-changing action.

## Usage
```bash
npm test
node src/cli.js route "Apply VLAN 40 config on Cisco switch"
node src/cli.js sanitize "Host 10.20.30.40 failed"
```

## Contributing & Series Roadmap
Fork and help build **Mark II**! See [CONTRIBUTING.md](CONTRIBUTING.md) for open starter tasks (voice-ready CLI adapters, Discord/Telegram webhooks with OAuth isolation, and plain-language explainer plugins).
