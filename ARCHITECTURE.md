# Architecture — Alain Ops Assistant (Mark I)

Follows a three-stage **Bounded Agent Pipeline**:
1. **Sanitization Layer** (`sanitizePromptInput`) strips IPs, emails, and private keys locally.
2. **Deterministic Router** (`routeAssistantIntent`) classifies domain intent without hallucinated tool execution.
3. **Human-in-the-Loop Gate** (`requiresHumanApproval`) pauses any destructive or write-level network action for explicit operator confirmation.
