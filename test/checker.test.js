import test from 'node:test';
import assert from 'node:assert/strict';
import {
  analyzePassword,
  findCommonPasswordMatches,
  findSequentialPatterns,
  findKeyboardPatterns,
  findRepeatedChars,
  estimateEntropyBits,
} from '../src/checker.js';

test('empty password returns neutral result', () => {
  const result = analyzePassword('');
  assert.equal(result.score, 0);
  assert.equal(result.label, 'Enter a password');
  assert.equal(result.length, 0);
  assert.ok(Array.isArray(result.checks));
  assert.ok(Array.isArray(result.findings));
});

test('very weak common password is flagged', () => {
  const result = analyzePassword('password');
  assert.equal(result.label, 'Very weak');
  assert.ok(result.score < 30);
  assert.ok(result.details.commonMatches.includes('password'));
  assert.ok(result.findings.some((f) => /common password/i.test(f.text)));
});

test('common password with leetspeak is detected', () => {
  const result = analyzePassword('P@ssw0rd');
  assert.ok(result.score < 45);
  const hasCommonOrLeet = result.findings.some((f) => /common password|substitutions/i.test(f.text));
  assert.ok(hasCommonOrLeet, 'expected common/leetspeak finding');
});

test('short numeric password is weak', () => {
  const result = analyzePassword('123456');
  assert.ok(result.score < 30);
  assert.equal(result.checks.find((c) => c.id === 'min-length').pass, false);
  assert.ok(result.details.commonMatches.length > 0 || result.details.sequentialMatches.length > 0);
});

test('sequential patterns are detected', () => {
  const seqs = findSequentialPatterns('myabcdpass', 4);
  assert.ok(seqs.some((s) => s.toLowerCase() === 'abcd'));
});

test('keyboard patterns are detected', () => {
  const patterns = findKeyboardPatterns('helloQWERTY99');
  assert.ok(patterns.length > 0);
});

test('repeated characters are detected', () => {
  const repeats = findRepeatedChars('aaabbbcccZ1!');
  assert.ok(repeats.includes('aaa'));
});

test('strong password scores well', () => {
  // A long, mixed, non-dictionary password
  const result = analyzePassword('T7!mQ2#vLp9@xR4$');
  assert.ok(result.score >= 75, `expected strong score, got ${result.score}`);
  assert.ok(['Good', 'Strong'].includes(result.label));
  assert.equal(result.checks.find((c) => c.id === 'min-length').pass, true);
  assert.equal(result.checks.find((c) => c.id === 'recommended-length').pass, true);
  assert.equal(result.checks.find((c) => c.id === 'lowercase').pass, true);
  assert.equal(result.checks.find((c) => c.id === 'uppercase').pass, true);
  assert.equal(result.checks.find((c) => c.id === 'digit').pass, true);
  assert.equal(result.checks.find((c) => c.id === 'symbol').pass, true);
});

test('long passphrase-like input can score fairly well', () => {
  const result = analyzePassword('correct horse battery staple style');
  assert.ok(result.score >= 50, `expected decent score, got ${result.score}`);
  assert.equal(result.checks.find((c) => c.id === 'min-length').pass, true);
  assert.equal(result.checks.find((c) => c.id === 'recommended-length').pass, true);
});

test('entropy estimate increases with length and variety', () => {
  const low = estimateEntropyBits('aaaa');
  const mid = estimateEntropyBits('Abcd1234');
  const high = estimateEntropyBits('Abcd1234!@#ZxYw');
  assert.ok(mid > low);
  assert.ok(high > mid);
});

test('common password matcher finds exact and partial matches', () => {
  const exact = findCommonPasswordMatches('admin');
  assert.ok(exact.some((m) => m.value === 'admin' && m.exact === true));

  const partial = findCommonPasswordMatches('myadmin123!');
  assert.ok(partial.some((m) => m.value === 'admin'));
});
