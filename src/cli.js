import {
  generatePlainOpsBrief,
  lookupRunbookStep,
  routeAssistantIntent,
  sanitizePromptInput
} from './assistant.js';

const [, , cmd, ...args] = process.argv;
const input = args.join(' ') || 'Check switch VLAN 20 dry-run and summarize cleanly';

if (cmd === 'sanitize') {
  console.log(sanitizePromptInput(input));
} else if (cmd === 'runbook') {
  console.log(JSON.stringify(lookupRunbookStep(input), null, 2));
} else if (cmd === 'brief') {
  console.log(JSON.stringify(generatePlainOpsBrief({ prompt: input }), null, 2));
} else {
  console.log(JSON.stringify(routeAssistantIntent(input), null, 2));
}
