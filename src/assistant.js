/**
 * Alain Ops Assistant — Mark I (Ongoing Open-Source Flagship Series).
 * Privacy-first local intent router, guardrail validator, and plain-language responder.
 * Zero external dependencies; never leaks PII or executes unapproved destructive commands.
 */

const SENSITIVE_PATTERNS = [
  /\b\d{1,3}(?:\.\d{1,3}){3}\b/g,
  /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
  /-----BEGIN [A-Z ]+ PRIVATE KEY-----[\s\S]*?-----END [A-Z ]+ PRIVATE KEY-----/g
];

export function sanitizePromptInput(text = '') {
  let clean = String(text);
  for (const re of SENSITIVE_PATTERNS) {
    clean = clean.replace(re, '[REDACTED]');
  }
  return clean;
}

export function routeAssistantIntent(prompt = '') {
  const safePrompt = sanitizePromptInput(prompt);
  const lower = safePrompt.toLowerCase();

  let domain = 'general';
  let suggestedModule = 'core-helper';
  let requiresHumanApproval = false;

  if (/(switch|vlan|ospf|bgp|cisco|aruba|mtu|ping)/.test(lower)) {
    domain = 'networking';
    suggestedModule = 'switch-remote-config-lab';
    requiresHumanApproval = /(apply|push|reload|shutdown|delete|write)/.test(lower);
  } else if (/(budget|cashflow|expense|runway|etf|savings)/.test(lower)) {
    domain = 'budgeting';
    suggestedModule = 'budget-cashflow-starter';
  } else if (/(bitcoin|hash|sha256|merkle|bech32|quantum|csp|sri)/.test(lower)) {
    domain = 'cryptography-security';
    suggestedModule = 'bitcoin-cryptography-verifier';
  } else if (/(incident|outage|windows|boot|502|504|bsod|itil|error)/.test(lower)) {
    domain = 'itil-troubleshooting';
    suggestedModule = 'itil-incident-kedb-engine';
  }

  return {
    mark: 'Mark I',
    domain,
    suggestedModule,
    requiresHumanApproval,
    sanitizedPrompt: safePrompt,
    plainResponse: `Routed cleanly to ${domain} (${suggestedModule})${requiresHumanApproval ? ' — paused for human approval before execution.' : '.'}`
  };
}
