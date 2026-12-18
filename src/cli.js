import { routeAssistantIntent, sanitizePromptInput } from './assistant.js';

const [, , cmd, ...args] = process.argv;
const input = args.join(' ') || 'Check switch VLAN 20 dry-run and summarize cleanly';

if (cmd === 'sanitize') {
  console.log(sanitizePromptInput(input));
} else {
  console.log(JSON.stringify(routeAssistantIntent(input), null, 2));
}
