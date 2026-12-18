/**
 * SouL Ops Assistant — Mark II (Ongoing Open-Source Flagship Series).
 * Privacy-first local intent router, ITIL KEDB runbook lookup, guardrail validator,
 * and plain-language operator brief generator.
 * Zero external dependencies; never leaks PII or executes unapproved destructive commands.
 */

const SENSITIVE_PATTERNS = [
  /\b\d{1,3}(?:\.\d{1,3}){3}\b/g,
  /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
  /-----BEGIN [A-Z ]+ PRIVATE KEY-----[\s\S]*?-----END [A-Z ]+ PRIVATE KEY-----/g
];

const RUNBOOK_CATALOG = [
  {
    id: 'INC-001',
    keywords: ['502', '504', 'gateway', 'upstream', 'nginx', 'reverse proxy'],
    title: 'Edge Reverse Proxy 502 / 504 Upstream Timeout',
    plainAction: 'Verify upstream application health endpoint, check connection pool limits, and compare recent proxy timeout changes before restarting workers.'
  },
  {
    id: 'INC-002',
    keywords: ['port-security', 'err-disabled', 'bpdu', 'mac flap', 'switchport'],
    title: 'L2 Switch Port Err-Disabled (BPDU Guard / MAC Flap)',
    plainAction: 'Confirm whether an unauthorized switch or loop was plugged into the access port, inspect interface counters, and clear the port only after physical check.'
  },
  {
    id: 'INC-003',
    keywords: ['uefi', 'bcd', 'bitlocker', 'inaccessible_boot_device', 'dism', 'sfc'],
    title: 'Windows UEFI Boot / BitLocker / Image Corruption',
    plainAction: 'Validate BIOS/UEFI storage mode and BitLocker recovery key availability first, then repair EFI boot files and run DISM/SFC image verification.'
  },
  {
    id: 'INC-004',
    keywords: ['ospf', 'bgp', 'bfd', 'adjacen', 'mtu', 'exstart'],
    title: 'OSPF / BGP Routing Adjacency Flap or MTU Mismatch',
    plainAction: 'Compare interface L2/L3 MTU, timers, and HMAC-SHA-256 keychain settings on both peers before clearing routing neighbors.'
  },
  {
    id: 'INC-005',
    keywords: ['csp', 'sri', 'subresource integrity', 'blocked script', 'blank page'],
    title: 'Strict CSP / Subresource Integrity Asset Rejection',
    plainAction: 'Recompute the base64 SHA-256 integrity digest for the modified static asset and update both the HTML integrity attribute and manifest.'
  },
  {
    id: 'INC-006',
    keywords: ['prompt injection', 'auth anomaly', 'brute force', '401', '403'],
    title: 'Auth Anomaly Burst & AI Prompt-Injection Guardrail Trigger',
    plainAction: 'Quarantine the unapproved prompt or source pattern cleanly, inspect sanitized auth failure counts, and escalate only with redacted evidence.'
  },
  {
    id: 'INC-007',
    keywords: ['kerberos', 'clock skew', 'ntp', 'nla', 'rdp'],
    title: 'Kerberos Clock Skew & NLA Authentication Rejection',
    plainAction: 'Check NTP stratum synchronization across domain controllers, switches, and endpoints to eliminate drift exceeding 5 minutes.'
  },
  {
    id: 'INC-008',
    keywords: ['dhcp', '169.254', 'apipa', 'ip helper', 'relay', 'dns'],
    title: 'DHCP APIPA (169.254.x.x) / IP Helper Relay Drop',
    plainAction: 'Verify VLAN SVI ip helper-address forwarding, DHCP pool lease utilization, and DNS resolver reachability on the access segment.'
  },
  {
    id: 'INC-009',
    keywords: ['bitcoin', 'ibd', 'dbcache', 'full node', 'mempool'],
    title: 'Bitcoin Full-Node Initial Block Download & I/O Bottleneck',
    plainAction: 'Tune dbcache within safe RAM headroom and verify NVMe/storage queue health without exposing RPC ports to untrusted networks.'
  },
  {
    id: 'INC-010',
    keywords: ['usb-c', 'dock', 'offload', 'sleep', 'bsod', 'nic'],
    title: 'USB-C Dock NIC Offload & Modern Standby BSOD',
    plainAction: 'Disable buggy dock NIC power-saving/checksum offloads in driver settings and deploy vendor dock firmware via staged ITIL pilot ring.'
  }
];

/**
 * Masks IPv4 addresses, emails, and PEM private keys before downstream handling.
 * @param {string} text
 * @returns {string}
 */
export function sanitizePromptInput(text = '') {
  let clean = String(text);
  for (const re of SENSITIVE_PATTERNS) {
    clean = clean.replace(re, '[REDACTED]');
  }
  return clean;
}

/**
 * Routes a sanitized prompt to the matching domain module with approval gating.
 * @param {string} prompt
 */
export function routeAssistantIntent(prompt = '') {
  const safePrompt = sanitizePromptInput(prompt);
  const lower = safePrompt.toLowerCase();

  let domain = 'general';
  let suggestedModule = 'core-helper';
  let requiresHumanApproval = false;

  if (/(switch|vlan|ospf|bgp|cisco|aruba|mtu|ping|dhcp|ntp|kerberos)/.test(lower)) {
    domain = 'networking';
    suggestedModule = 'switch-remote-config-lab';
    requiresHumanApproval = /(apply|push|reload|shutdown|delete|write)/.test(lower);
  } else if (/(budget|cashflow|expense|runway|etf|savings)/.test(lower)) {
    domain = 'budgeting';
    suggestedModule = 'budget-cashflow-starter';
  } else if (/(bitcoin|hash|sha256|merkle|bech32|quantum|csp|sri)/.test(lower)) {
    domain = 'cryptography-security';
    suggestedModule = 'bitcoin-cryptography-verifier';
  } else if (/(incident|outage|windows|boot|502|504|bsod|itil|error|uefi|dism)/.test(lower)) {
    domain = 'itil-troubleshooting';
    suggestedModule = 'itil-incident-kedb-engine';
  }

  return {
    mark: 'Mark II',
    domain,
    suggestedModule,
    requiresHumanApproval,
    sanitizedPrompt: safePrompt,
    plainResponse: `Routed cleanly to ${domain} (${suggestedModule})${requiresHumanApproval ? ' — paused for human approval before execution.' : '.'}`
  };
}

/**
 * Matches a sanitized symptom description against ITIL KEDB runbook entries (INC-001..INC-010).
 * @param {string} symptom
 */
export function lookupRunbookStep(symptom = '') {
  const cleanSymptom = sanitizePromptInput(symptom);
  const lower = cleanSymptom.toLowerCase();

  for (const entry of RUNBOOK_CATALOG) {
    if (entry.keywords.some((kw) => lower.includes(kw))) {
      return {
        matched: true,
        runbookId: entry.id,
        title: entry.title,
        plainAction: entry.plainAction,
        sanitizedSymptom: cleanSymptom
      };
    }
  }

  return {
    matched: false,
    runbookId: null,
    title: 'General ITIL Triage',
    plainAction: 'Capture exact error code, scope of affected users, and recent change window before escalating.',
    sanitizedSymptom: cleanSymptom
  };
}

/**
 * Combines intent routing, ITIL KEDB lookup, and human-approval gating into a plain-language brief.
 * @param {{ prompt?: string, approved?: boolean }} options
 */
export function generatePlainOpsBrief({ prompt = '', approved = false } = {}) {
  const route = routeAssistantIntent(prompt);
  const runbook = lookupRunbookStep(route.sanitizedPrompt);
  const safeToExecute = !route.requiresHumanApproval || Boolean(approved);

  const nextStep = safeToExecute
    ? runbook.plainAction
    : `Paused for explicit operator approval before running ${route.suggestedModule}. ${runbook.plainAction}`;

  return {
    mark: 'Mark II',
    domain: route.domain,
    suggestedModule: route.suggestedModule,
    runbookId: runbook.runbookId,
    safeToExecute,
    summary: `[${route.mark}] ${runbook.title} -> ${route.suggestedModule} (${route.domain}).`,
    nextStep
  };
}
