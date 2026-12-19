import {
  assessChangeEnablementGate,
  generateOperatorIncidentBrief,
  lookupRunbookStep,
  parseOperationalPayload,
  routeAssistantIntent,
  sanitizePromptInput
} from './assistant.js';

const [, , cmd = 'help', ...args] = process.argv;
const input = args.join(' ') || 'Check switch VLAN 20 dry-run and verify STP status';

if (cmd === '--help' || cmd === '-h' || cmd === 'help') {
  console.log(`soul-ops (Mark III) — Zero-Trust Local AIOps & ITIL v4 CLI

Usage:
  soul-ops route "<prompt>"     Deterministic domain routing + HITL check
  soul-ops runbook "<symptom>"  ITIL v4 KEDB lookup (INC-001..INC-014)
  soul-ops brief "<prompt>"     ISO/IEC 20000 & NIST SP 800-207 operator brief
  soul-ops gate "<prompt>"      ITIL v4 Change Enablement readiness gate
  soul-ops parse "<config>"     Hierarchical AST parser (strips !/# comments)
  soul-ops sanitize "<text>"    Mask IPv4/IPv6, MAC, SNMP, emails & PEM keys`);
} else if (cmd === 'sanitize') {
  console.log(sanitizePromptInput(input));
} else if (cmd === 'parse') {
  console.log(JSON.stringify(parseOperationalPayload(input), null, 2));
} else if (cmd === 'runbook') {
  console.log(JSON.stringify(lookupRunbookStep(input), null, 2));
} else if (cmd === 'gate') {
  console.log(JSON.stringify(assessChangeEnablementGate({ prompt: input }), null, 2));
} else if (cmd === 'brief') {
  console.log(JSON.stringify(generateOperatorIncidentBrief({ prompt: input }), null, 2));
} else {
  console.log(JSON.stringify(routeAssistantIntent(input), null, 2));
}
