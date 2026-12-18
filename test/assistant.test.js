import test from 'node:test';
import assert from 'node:assert/strict';
import { sanitizePromptInput, routeAssistantIntent } from '../src/assistant.js';

test('sanitizePromptInput masks IPv4 and emails before processing', () => {
  const out = sanitizePromptInput('Host 10.20.30.40 failed and notify admin@example.org');
  assert.equal(out, 'Host [REDACTED] failed and notify [REDACTED]');
});

test('routeAssistantIntent classifies domains and flags destructive network actions for approval', () => {
  const net = routeAssistantIntent('Apply new VLAN 40 config on Cisco switch');
  assert.equal(net.domain, 'networking');
  assert.equal(net.suggestedModule, 'switch-remote-config-lab');
  assert.equal(net.requiresHumanApproval, true);

  const itil = routeAssistantIntent('Troubleshoot 502 gateway error via ITIL runbook');
  assert.equal(itil.domain, 'itil-troubleshooting');
  assert.equal(itil.requiresHumanApproval, false);
});
