import test from 'node:test';
import assert from 'node:assert/strict';
import {
  sanitizePromptInput,
  routeAssistantIntent,
  lookupRunbookStep,
  generatePlainOpsBrief
} from '../src/assistant.js';

test('sanitizePromptInput masks IPv4 and emails before processing', () => {
  const out = sanitizePromptInput('Host 10.20.30.40 failed and notify admin@example.org');
  assert.equal(out, 'Host [REDACTED] failed and notify [REDACTED]');
});

test('routeAssistantIntent classifies domains and flags destructive network actions for approval', () => {
  const net = routeAssistantIntent('Apply new VLAN 40 config on Cisco switch');
  assert.equal(net.mark, 'Mark II');
  assert.equal(net.domain, 'networking');
  assert.equal(net.suggestedModule, 'switch-remote-config-lab');
  assert.equal(net.requiresHumanApproval, true);

  const itil = routeAssistantIntent('Troubleshoot 502 gateway error via ITIL runbook');
  assert.equal(itil.domain, 'itil-troubleshooting');
  assert.equal(itil.requiresHumanApproval, false);
});

test('lookupRunbookStep matches KEDB entries and redacts sensitive tokens', () => {
  const dhcp = lookupRunbookStep('Client 192.168.10.25 getting 169.254 APIPA address');
  assert.equal(dhcp.matched, true);
  assert.equal(dhcp.runbookId, 'INC-008');
  assert.equal(dhcp.sanitizedSymptom, 'Client [REDACTED] getting 169.254 APIPA address');

  const uefi = lookupRunbookStep('Windows endpoint shows UEFI BitLocker recovery prompt');
  assert.equal(uefi.matched, true);
  assert.equal(uefi.runbookId, 'INC-003');
});

test('generatePlainOpsBrief enforces human approval on state-changing tasks', () => {
  const gated = generatePlainOpsBrief({ prompt: 'Push OSPF MTU change on switch', approved: false });
  assert.equal(gated.safeToExecute, false);
  assert.equal(gated.runbookId, 'INC-004');
  assert.match(gated.nextStep, /Paused for explicit operator approval/);

  const approved = generatePlainOpsBrief({ prompt: 'Push OSPF MTU change on switch', approved: true });
  assert.equal(approved.safeToExecute, true);
});
