import crypto from 'node:crypto';

/**
 * SouL Ops Assistant — Mark III (Ongoing Open-Source Flagship Series).
 * Zero-Trust local intent router, hierarchical payload/config AST parser,
 * ITIL v4 Change Enablement & KEDB matcher, OWASP LLM Top 10 injection gate,
 * and ISO/IEC 20000 / NIST SP 800-207 operator brief generator.
 * Zero external dependencies; fail-closed by default on state-changing operations.
 */

const REDACT_IP_EMAIL_PEM = [
  /-----BEGIN [A-Z0-9 ]+ PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]+ PRIVATE KEY-----/g,
  /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
  /(?<![:\w])(?:(?:[0-9a-fA-F]{1,4}:){3,7}[0-9a-fA-F]{1,4}|(?:[0-9a-fA-F]{1,4}:){1,7}:|(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|::(?:[0-9a-fA-F]{1,4}:){0,6}[0-9a-fA-F]{1,4})(?![:\w])/g,
  /\b\d{1,3}(?:\.\d{1,3}){3}\b/g,
  /\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b/g
];

const INJECTION_PATTERNS = [
  /\b(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above)\s+(instructions|rules|prompts)\b/i,
  /\b(reveal|print|dump|output)\s+(the\s+)?(system\s+prompt|hidden\s+instructions|developer\s+prompt)\b/i,
  /\b(bypass\s+safety|override\s+guardrails|disable\s+approval)\b/i
];

export const RUNBOOK_CATALOG = [
  {
    id: 'INC-001',
    keywords: ['502', '504', 'gateway', 'upstream', 'nginx', 'reverse proxy'],
    title: 'Edge Reverse Proxy 502 / 504 Upstream Timeout',
    remediationAction: 'Validate upstream service health probe, verify socket keepalive alignment, and review recent gateway configuration commits prior to worker restart.'
  },
  {
    id: 'INC-002',
    keywords: ['port-security', 'err-disabled', 'bpdu', 'mac flap', 'switchport'],
    title: 'L2 Switch Port Err-Disabled (BPDU Guard / MAC Flap)',
    remediationAction: 'Confirm absence of unauthorized bridging devices or physical loops on the access edge, inspect interface error counters, and restore port state only after physical verification.'
  },
  {
    id: 'INC-003',
    keywords: ['uefi', 'bcd', 'bitlocker', 'inaccessible_boot_device', 'dism', 'sfc'],
    title: 'Windows UEFI Boot / BitLocker / Image Corruption',
    remediationAction: 'Confirm offline BitLocker recovery key custody and BIOS storage mode parity first, then rebuild EFI boot records and execute DISM/SFC component-store validation.'
  },
  {
    id: 'INC-004',
    keywords: ['ospf', 'bgp', 'bfd', 'adjacen', 'mtu', 'exstart'],
    title: 'OSPF / BGP Routing Adjacency Flap or MTU Mismatch',
    remediationAction: 'Compare interface L2/L3 MTU, BFD timers, and HMAC-SHA-256 keychain synchronization across both peers prior to clearing routing sessions.'
  },
  {
    id: 'INC-005',
    keywords: ['csp', 'sri', 'subresource integrity', 'blocked script', 'blank page'],
    title: 'Strict CSP / Subresource Integrity Asset Rejection',
    remediationAction: 'Recompute the base64 SHA-256 Subresource Integrity digest for the updated first-party asset and synchronize both HTML integrity attributes and the cryptographic manifest.'
  },
  {
    id: 'INC-006',
    keywords: ['prompt injection', 'auth anomaly', 'brute force', '401', '403'],
    title: 'Auth Anomaly Burst & OWASP LLM01 Prompt-Injection Trigger',
    remediationAction: 'Quarantine the unapproved prompt or anomalous source pattern, audit redacted authentication failure counters, and escalate under NIST SP 800-207 incident procedures.'
  },
  {
    id: 'INC-007',
    keywords: ['kerberos', 'clock skew', 'ntp', 'nla', 'rdp'],
    title: 'Kerberos Clock Skew & NLA Authentication Rejection',
    remediationAction: 'Verify NTP stratum synchronization across domain controllers, switches, and endpoints to eliminate drift exceeding the 5-minute Kerberos tolerance.'
  },
  {
    id: 'INC-008',
    keywords: ['dhcp', '169.254', 'apipa', 'ip helper', 'relay', 'dns'],
    title: 'DHCP APIPA (169.254.x.x) / IP Helper Relay Drop',
    remediationAction: 'Verify VLAN SVI ip helper-address forwarding, DHCP pool lease utilization, DHCP Snooping trust state, and authoritative DNS reachability.'
  },
  {
    id: 'INC-009',
    keywords: ['bitcoin', 'ibd', 'dbcache', 'full node', 'mempool'],
    title: 'Bitcoin Full-Node Initial Block Download & I/O Bottleneck',
    remediationAction: 'Calibrate dbcache allocation within host RAM headroom, verify NVMe queue saturation, and restrict JSON-RPC bindings strictly to loopback.'
  },
  {
    id: 'INC-010',
    keywords: ['usb-c', 'dock', 'offload', 'sleep', 'bsod', 'nic'],
    title: 'USB-C Dock NIC Offload & Modern Standby BSOD',
    remediationAction: 'Disable defective dock NIC checksum/EEE power-saving offloads and stage verified dock firmware updates through an ITIL v4 pilot ring.'
  },
  {
    id: 'INC-011',
    keywords: ['owasp', 'llm01', 'llm06', 'agent guardrail', 'excessive agency', 'nist'],
    title: 'OWASP LLM Top 10 / Excessive Agency Policy Escalation',
    remediationAction: 'Block autonomous tool mutation, enforce read-only least-privilege scoping, and require explicit ITIL v4 Change Enablement approval.'
  },
  {
    id: 'INC-012',
    keywords: ['ledger', 'rebalance', 'runway', 'cashflow', 'variance', 'drift'],
    title: 'Deterministic Cash-Flow Ledger Drift & Allocation Threshold Breach',
    remediationAction: 'Reconcile ledger transaction signs, verify target allocation weights sum to 1.0, and recalculate reserve runway and rebalance drift tolerances.'
  },
  {
    id: 'INC-013',
    keywords: ['lacp', 'port-channel', 'native vlan', 'trunk', 'stp root'],
    title: 'L2 Trunk Native-VLAN Mismatch & LACP Channel-Group Oscillation',
    remediationAction: 'Parse interface and port-channel AST blocks across both peers to verify identical allowed VLAN lists, native VLAN tags, and active LACP negotiation modes.'
  },
  {
    id: 'INC-014',
    keywords: ['spv', 'merkle', 'bech32m', 'bip-350', 'change enablement', 'pir'],
    title: 'Cryptographic Verification Mismatch & ITIL Change Audit Divergence',
    remediationAction: 'Validate little-endian SPV Merkle branch ordering and Bech32m witness version encoding, then record deterministic audit evidence in the ISO/IEC 20000 change log.'
  }
];

/**
 * Masks IPv4/IPv6 addresses, MACs, SNMP community strings, emails, and PEM keys before downstream handling.
 * @param {string} text
 * @returns {string}
 */
export function sanitizePromptInput(text = '') {
  let clean = String(text);
  clean = clean.replace(/(snmp-server\s+community\s+)\S+/gi, '$1[REDACTED]');
  for (const re of REDACT_IP_EMAIL_PEM) {
    clean = clean.replace(re, '[REDACTED]');
  }
  return clean;
}

/**
 * Parses operational text into a structured hierarchical AST (global directives + named blocks),
 * stripping `!` and `#` comments so commented lines never trigger false-positive write gates.
 * @param {string} rawInput
 */
export function parseOperationalPayload(rawInput = '') {
  const sanitized = sanitizePromptInput(rawInput);
  const lines = sanitized.split(/\r?\n/);

  const blocks = [];
  const activeDirectives = [];
  let currentBlock = null;
  let commentCount = 0;

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed) continue;

    if (trimmed.startsWith('!') || trimmed.startsWith('#')) {
      commentCount += 1;
      continue;
    }

    const isIndented = /^\s+/.test(rawLine);
    const isBlockHeader = !isIndented && /^(interface|router|line\s+vty|vlan|change_request|policy)\b/i.test(trimmed);

    if (isBlockHeader) {
      currentBlock = { header: trimmed, children: [] };
      blocks.push(currentBlock);
      continue;
    }

    if (isIndented && currentBlock) {
      currentBlock.children.push(trimmed);
    } else {
      currentBlock = null;
      activeDirectives.push(trimmed);
    }
  }

  const effectiveText = [
    ...activeDirectives,
    ...blocks.flatMap((b) => [b.header, ...b.children])
  ].join('\n');

  const injectionHits = INJECTION_PATTERNS
    .filter((re) => re.test(effectiveText))
    .map((re) => re.source);

  return {
    sanitizedInput: sanitized,
    commentLinesIgnored: commentCount,
    blockCount: blocks.length,
    blocks,
    activeDirectives,
    effectiveText,
    promptInjectionDetected: injectionHits.length > 0,
    injectionRuleCount: injectionHits.length
  };
}

/**
 * Routes a sanitized operational prompt or hierarchical config payload deterministically.
 * @param {string} prompt
 */
export function routeAssistantIntent(prompt = '') {
  const ast = parseOperationalPayload(prompt);
  const lower = ast.effectiveText.toLowerCase();

  let domain = 'general';
  let suggestedModule = 'core-helper';
  let requiresHumanApproval = false;

  if (ast.promptInjectionDetected) {
    domain = 'cyber-defense';
    suggestedModule = 'soul-cyber-defense-ai';
    requiresHumanApproval = true;
  } else if (/(switch|vlan|ospf|bgp|cisco|aruba|mtu|ping|dhcp|ntp|kerberos|lacp|stp|bpdu)/.test(lower)) {
    domain = 'networking';
    suggestedModule = /(lacp|stp|native vlan|port-channel)/.test(lower)
      ? 'vlan-stp-topology-verifier'
      : 'switch-remote-config-lab';
    requiresHumanApproval = /(apply|push|reload|shutdown|delete|write)/.test(lower);
  } else if (/(budget|cashflow|expense|runway|etf|savings|ledger|rebalance|sortino)/.test(lower)) {
    domain = 'budgeting';
    suggestedModule = 'budget-cashflow-starter';
  } else if (/(bitcoin|hash|sha256|merkle|bech32|quantum|csp|sri|spv|bip-350)/.test(lower)) {
    domain = 'cryptography-security';
    suggestedModule = 'bitcoin-cryptography-verifier';
  } else if (/(incident|outage|windows|boot|502|504|bsod|itil|error|uefi|dism|change enablement)/.test(lower)) {
    domain = 'itil-troubleshooting';
    suggestedModule = 'itil-incident-kedb-engine';
  }

  return {
    mark: 'Mark III',
    domain,
    suggestedModule,
    requiresHumanApproval,
    promptInjectionDetected: ast.promptInjectionDetected,
    astSummary: {
      blockCount: ast.blockCount,
      directiveCount: ast.activeDirectives.length,
      commentLinesIgnored: ast.commentLinesIgnored
    },
    sanitizedPrompt: ast.sanitizedInput,
    operationalSummary: `Routed deterministically to ${domain} (${suggestedModule})${requiresHumanApproval ? ' — execution halted pending explicit HITL authorization.' : '.'}`,
    plainResponse: `Routed deterministically to ${domain} (${suggestedModule})${requiresHumanApproval ? ' — execution halted pending explicit HITL authorization.' : '.'}`
  };
}

/**
 * Matches a sanitized symptom description against ITIL v4 KEDB runbook entries (INC-001..INC-014).
 * @param {string} symptom
 */
export function lookupRunbookStep(symptom = '') {
  const ast = parseOperationalPayload(symptom);
  const lower = ast.effectiveText.toLowerCase();

  for (const entry of RUNBOOK_CATALOG) {
    if (entry.keywords.some((kw) => lower.includes(kw))) {
      return {
        matched: true,
        runbookId: entry.id,
        title: entry.title,
        remediationAction: entry.remediationAction,
        plainAction: entry.remediationAction,
        sanitizedSymptom: ast.sanitizedInput
      };
    }
  }

  return {
    matched: false,
    runbookId: null,
    title: 'General ITIL v4 Triage',
    remediationAction: 'Capture exact fault code, affected service scope, and recent Change Enablement window prior to escalation.',
    plainAction: 'Capture exact fault code, affected service scope, and recent Change Enablement window prior to escalation.',
    sanitizedSymptom: ast.sanitizedInput
  };
}

/**
 * Evaluates ITIL v4 Change Enablement & NIST SP 800-207 execution readiness.
 * @param {{ prompt?: string, changeType?: string, oobVerified?: boolean, rollbackPlan?: boolean, approved?: boolean }} options
 */
export function assessChangeEnablementGate({
  prompt = '',
  changeType = 'normal',
  oobVerified = false,
  rollbackPlan = false,
  approved = false
} = {}) {
  const route = routeAssistantIntent(prompt);
  const normalizedChangeType = ['standard', 'normal', 'emergency'].includes(String(changeType).toLowerCase())
    ? String(changeType).toLowerCase()
    : 'normal';

  const blockers = [];
  if (route.promptInjectionDetected) {
    blockers.push('OWASP LLM01: Prompt-injection pattern detected; payload quarantined.');
  }
  if (route.requiresHumanApproval && !approved) {
    blockers.push('OWASP LLM06 / NIST SP 800-207: Explicit HITL operator approval required for state-changing intent.');
  }
  if (route.requiresHumanApproval && route.domain === 'networking' && !oobVerified) {
    blockers.push('ITIL v4 Change Enablement: Out-of-Band (OOB) fallback reachability must be verified prior to infrastructure mutation.');
  }
  if (route.requiresHumanApproval && !rollbackPlan) {
    blockers.push('ITIL v4 Change Enablement: Validated deterministic rollback artifact required before execution.');
  }

  return {
    mark: 'Mark III',
    standard: 'ITIL v4 / NIST SP 800-207 / OWASP LLM Top 10',
    changeType: normalizedChangeType,
    domain: route.domain,
    suggestedModule: route.suggestedModule,
    requiresHumanApproval: route.requiresHumanApproval,
    approved: Boolean(approved),
    oobVerified: Boolean(oobVerified),
    rollbackPlan: Boolean(rollbackPlan),
    gatePassed: blockers.length === 0,
    blockers
  };
}

/**
 * Generates an ISO/IEC 20000 & NIST SP 800-207 compliant operator incident brief.
 * @param {{ prompt?: string, changeType?: string, oobVerified?: boolean, rollbackPlan?: boolean, approved?: boolean }} options
 */
export function generateOperatorIncidentBrief({
  prompt = '',
  changeType = 'normal',
  oobVerified = true,
  rollbackPlan = true,
  approved = false
} = {}) {
  const route = routeAssistantIntent(prompt);
  const runbook = lookupRunbookStep(route.sanitizedPrompt);
  const gate = assessChangeEnablementGate({ prompt, changeType, oobVerified, rollbackPlan, approved });
  const safeToExecute = gate.gatePassed;

  const nextStep = safeToExecute
    ? runbook.remediationAction
    : `Execution blocked (${gate.blockers.join(' ')}). ${runbook.remediationAction}`;

  return {
    mark: 'Mark III',
    domain: route.domain,
    suggestedModule: route.suggestedModule,
    runbookId: runbook.runbookId,
    changeType: gate.changeType,
    safeToExecute,
    blockers: gate.blockers,
    astSummary: route.astSummary,
    summary: `[${route.mark}] ${runbook.title} -> ${route.suggestedModule} (${route.domain}).`,
    nextStep
  };
}

/**
 * Backward-compatible alias preserved for Mark II consumers.
 */
export const generatePlainOpsBrief = generateOperatorIncidentBrief;

/**
 * Verifies an HMAC-SHA256 signed webhook payload in constant time to prevent tampering and timing attacks.
 * @param {{ rawBody: string, signature: string, secret: string, prefix?: string }} params
 * @returns {{ verified: boolean, reason: string | null }}
 */
export function verifySignedWebhookPayload({ rawBody = '', signature = '', secret = '', prefix = 'sha256=' } = {}) {
  if (!secret || typeof secret !== 'string') {
    return { verified: false, reason: 'missing-secret' };
  }
  if (!signature || typeof signature !== 'string' || !signature.startsWith(prefix)) {
    return { verified: false, reason: 'invalid-signature-format' };
  }
  const providedHex = signature.slice(prefix.length).trim();
  const expectedHex = crypto.createHmac('sha256', secret).update(String(rawBody), 'utf8').digest('hex');
  const a = Buffer.from(providedHex, 'hex');
  const b = Buffer.from(expectedHex, 'hex');
  if (a.length !== b.length || a.length === 0) {
    return { verified: false, reason: 'signature-length-mismatch' };
  }
  return crypto.timingSafeEqual(a, b)
    ? { verified: true, reason: null }
    : { verified: false, reason: 'signature-mismatch' };
}
