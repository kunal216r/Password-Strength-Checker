import './styles.css';
import { analyzePassword } from './checker.js';

// --- Elements ---
const passwordInput = document.getElementById('password');
const toggleBtn = document.getElementById('toggle');
const generateBtn = document.getElementById('generate-btn');
const meterBar = document.getElementById('meterBar');
const strengthText = document.getElementById('strengthText');
const scoreText = document.getElementById('scoreText');
const entropyText = document.getElementById('entropyText');
const checksList = document.getElementById('checksList');
const findingsList = document.getElementById('findingsList');
const patternMeta = document.getElementById('patternMeta');
const meterTrack = document.querySelector('.meter-track');

function escapeHtml(str) {
  return String(str).replace(/[&<>"']/g, (c) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
  }[c]));
}

function render(result) {
  // Meter
  meterBar.style.width = result.score + '%';
  meterBar.style.backgroundColor = result.color;
  meterTrack.setAttribute('aria-valuenow', String(result.score));
  strengthText.textContent = result.label;
  strengthText.style.color = result.length === 0 ? '#6b7280' : result.color;
  scoreText.textContent = `Score: ${result.score} / 100`;
  entropyText.textContent = result.length === 0
    ? 'Estimated guess resistance: —'
    : `Estimated guess resistance: ${result.entropyLabel} (${result.entropyBits} bits)`;

  // Checks
  checksList.innerHTML = '';
  for (const c of result.checks) {
    const li = document.createElement('li');
    li.className = 'check';
    const iconClass = result.length === 0 ? 'neutral' : (c.pass ? 'pass' : 'fail');
    const iconText = result.length === 0 ? '•' : (c.pass ? '✓' : '✕');
    li.innerHTML =
      `<span class="icon ${iconClass}" aria-hidden="true">${iconText}</span>` +
      `<div>` +
        `<div class="check-label">${escapeHtml(c.label)}</div>` +
        `<div class="check-detail">${escapeHtml(c.detail)}</div>` +
      `</div>`;
    checksList.appendChild(li);
  }

  // Findings
  findingsList.innerHTML = '';
  if (result.length === 0) {
    const li = document.createElement('li');
    li.className = 'finding info';
    li.textContent = 'Start typing to see pattern analysis.';
    findingsList.appendChild(li);
    patternMeta.textContent = '';
    return;
  }

  const order = { bad: 0, warn: 1, info: 2, good: 3 };
  const sorted = result.findings.slice().sort((a, b) => order[a.type] - order[b.type]);
  for (const f of sorted) {
    const li = document.createElement('li');
    li.className = `finding ${f.type}`;
    li.textContent = f.text;
    findingsList.appendChild(li);
  }

  patternMeta.textContent =
    'Checks performed: length, character mix, common passwords, leetspeak substitutions, sequences, keyboard patterns, repeats, and date-like patterns.';
}

function update() {
  render(analyzePassword(passwordInput.value));
}

// --- Password generator (simple, local) ---
function generatePassword(length = 16) {
  const lowers = 'abcdefghijklmnopqrstuvwxyz';
  const uppers = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  const digits = '0123456789';
  const symbols = '!@#$%^&*()-_=+[]{}:,.?';
  const all = lowers + uppers + digits + symbols;

  // Ensure at least one of each category
  const picks = [
    lowers[Math.floor(Math.random() * lowers.length)],
    uppers[Math.floor(Math.random() * uppers.length)],
    digits[Math.floor(Math.random() * digits.length)],
    symbols[Math.floor(Math.random() * symbols.length)],
  ];

  const remaining = length - picks.length;
  const values = new Uint32Array(remaining);
  crypto.getRandomValues(values);
  for (let i = 0; i < remaining; i++) {
    picks.push(all[values[i] % all.length]);
  }

  // Shuffle (Fisher-Yates)
  const shuffleValues = new Uint32Array(picks.length);
  crypto.getRandomValues(shuffleValues);
  for (let i = picks.length - 1; i > 0; i--) {
    const j = shuffleValues[i] % (i + 1);
    [picks[i], picks[j]] = [picks[j], picks[i]];
  }

  return picks.join('');
}

// --- Events ---
passwordInput.addEventListener('input', update);

toggleBtn.addEventListener('click', () => {
  const isHidden = passwordInput.type === 'password';
  passwordInput.type = isHidden ? 'text' : 'password';
  toggleBtn.textContent = isHidden ? 'Hide' : 'Show';
  toggleBtn.setAttribute('aria-pressed', String(isHidden));
  toggleBtn.setAttribute('aria-label', isHidden ? 'Hide password' : 'Show password');
  passwordInput.focus();
});

generateBtn.addEventListener('click', () => {
  const pw = generatePassword(16);
  passwordInput.value = pw;
  // Show the generated password so the user can see/copy it
  passwordInput.type = 'text';
  toggleBtn.textContent = 'Hide';
  toggleBtn.setAttribute('aria-pressed', 'true');
  toggleBtn.setAttribute('aria-label', 'Hide password');
  update();
  passwordInput.focus();
  passwordInput.select();
});

// Initial render
render(analyzePassword(''));
