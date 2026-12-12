/**
 * Password strength checker
 * - Pure functions (no DOM) so they can be tested and reused.
 * - Heuristic scoring: useful for guidance, not a guarantee of security.
 */

export const MIN_LENGTH = 8;
export const GOOD_LENGTH = 12;
export const STRONG_LENGTH = 16;

// Common passwords / fragments (lowercased). Small but practical list.
export const COMMON_PASSWORDS = [
  'password', 'passw0rd', 'p@ssword', 'p@ssw0rd', 'password1', 'password123',
  '123456', '1234567', '12345678', '123456789', '1234567890', '12345',
  'qwerty', 'qwerty123', 'qwertyuiop', 'asdfgh', 'zxcvbn', 'qazwsx',
  'letmein', 'welcome', 'welcome1', 'admin', 'administrator', 'root',
  'iloveyou', 'monkey', 'dragon', 'master', 'sunshine', 'princess',
  'football', 'baseball', 'soccer', 'hockey', 'batman', 'superman',
  'trustno1', 'whatever', 'login', 'abc123', 'abcd1234', '1q2w3e4r',
  'pass', 'test', 'guest', 'changeme', 'secret', 'default',
  'admin123', 'root123', 'user', 'pass123', 'hello', 'charlie', 'donald',
  'shadow', 'killer', 'lovely', 'michael', 'jennifer', 'jordan',
  '111111', '000000', '123123', '654321', '696969', '987654321',
  'access', 'flower', 'starwars', 'freedom', 'whatever1'
];

const KEYBOARD_ROWS = [
  '`1234567890-=',
  'qwertyuiop[]\\',
  'asdfghjkl;\'',
  'zxcvbnm,./',
];

const ALPHA_SEQ = 'abcdefghijklmnopqrstuvwxyz';
const DIGIT_SEQ = '0123456789';

const COMMON_WORDS = [
  'love', 'summer', 'winter', 'spring', 'autumn', 'hello', 'welcome',
  'admin', 'user', 'login', 'pass', 'password', 'secret', 'qwerty',
  'letmein', 'monkey', 'dragon', 'master', 'google', 'apple', 'microsoft',
  'football', 'baseball', 'soccer'
];

const LEET_MAP = {
  '@': 'a', '4': 'a',
  '3': 'e',
  '1': 'i', '!': 'i',
  '0': 'o',
  '$': 's', '5': 's',
  '7': 't', '+': 't',
};

export function hasLower(s) { return /[a-z]/.test(s); }
export function hasUpper(s) { return /[A-Z]/.test(s); }
export function hasDigit(s) { return /[0-9]/.test(s); }
export function hasSymbol(s) { return /[^A-Za-z0-9\s]/.test(s); }
export function hasSpace(s) { return /\s/.test(s); }

export function uniqueCharCount(s) {
  return new Set(String(s)).size;
}

export function charPoolSize(pw) {
  let pool = 0;
  if (hasLower(pw)) pool += 26;
  if (hasUpper(pw)) pool += 26;
  if (hasDigit(pw)) pool += 10;
  if (hasSymbol(pw)) pool += 33; // rough printable ASCII symbols
  if (hasSpace(pw)) pool += 1;
  // Non-ASCII chars (e.g. accented letters) increase the space; rough bump.
  if (/[^\x00-\x7F]/.test(pw)) pool += 100;
  return pool || 1;
}

export function estimateEntropyBits(pw) {
  if (!pw) return 0;
  const pool = charPoolSize(pw);
  const raw = pw.length * Math.log2(pool);
  // Penalize low uniqueness (e.g. "aaaaaaa1")
  const uniqRatio = uniqueCharCount(pw) / pw.length;
  const penalty = uniqRatio < 0.5 ? 0.75 : (uniqRatio < 0.7 ? 0.9 : 1);
  return Math.max(0, Math.round(raw * penalty));
}

export function entropyLabel(bits) {
  if (bits <= 0) return '—';
  if (bits < 28) return 'Very weak';
  if (bits < 36) return 'Weak';
  if (bits < 50) return 'Fair';
  if (bits < 65) return 'Good';
  return 'Strong';
}

function normalizeLeet(pw) {
  const lower = String(pw).toLowerCase();
  let changed = false;
  const normalized = lower.replace(/[@431!0$57+]/g, (c) => {
    changed = true;
    return LEET_MAP[c] || c;
  });
  return { normalized, changed };
}

export function findSequentialPatterns(pw, minLen = 4) {
  const lower = String(pw).toLowerCase();
  const results = [];
  const rows = [...KEYBOARD_ROWS, ALPHA_SEQ, DIGIT_SEQ];

  for (const row of rows) {
    for (let i = 0; i <= row.length - minLen; i++) {
      const chunk = row.slice(i, i + minLen);
      const rev = chunk.split('').reverse().join('');
      if (lower.includes(chunk)) results.push(chunk);
      if (lower.includes(rev)) results.push(rev);
    }
  }
  return Array.from(new Set(results)).slice(0, 8);
}

export function findKeyboardPatterns(pw) {
  const lower = String(pw).toLowerCase();
  const named = ['qwerty', 'qwertz', 'azerty', 'asdfgh', 'zxcvbn', 'qazwsx', '1qaz', '2wsx'];
  const found = [];

  for (const p of named) {
    const rev = p.split('').reverse().join('');
    if (lower.includes(p) || lower.includes(rev)) found.push(p);
  }

  // Also catch keyboard-row sequences of length >= 4 (excluding pure alpha/digit sequences)
  const seqs = findSequentialPatterns(pw, 4).filter((s) => {
    const sl = s.toLowerCase();
    const revA = ALPHA_SEQ.split('').reverse().join('');
    const revD = DIGIT_SEQ.split('').reverse().join('');
    return !(ALPHA_SEQ.includes(sl) || revA.includes(sl) || DIGIT_SEQ.includes(sl) || revD.includes(sl));
  });

  return Array.from(new Set(found.concat(seqs))).slice(0, 8);
}

export function findRepeatedChars(pw) {
  const m = String(pw).match(/(.)\1{2,}/g);
  return m ? Array.from(new Set(m)).slice(0, 6) : [];
}

export function findRepeatedSequences(pw) {
  const lower = String(pw).toLowerCase();
  const matches = [];
  for (let size = 2; size <= Math.floor(lower.length / 2); size++) {
    for (let i = 0; i <= lower.length - size * 2; i++) {
      const chunk = lower.slice(i, i + size);
      if (chunk.repeat(2) === lower.slice(i, i + size * 2)) {
        // ignore same-char repeats (handled by findRepeatedChars)
        if (new Set(chunk).size > 1) {
          matches.push(chunk + chunk);
        }
      }
    }
  }
  return Array.from(new Set(matches)).slice(0, 6);
}

export function findCommonPasswordMatches(pw) {
  const lower = String(pw).toLowerCase();
  if (!lower) return [];
  const found = [];

  for (const common of COMMON_PASSWORDS) {
    if (common.length < 4) continue;
    if (lower === common) {
      found.push({ value: common, exact: true });
    } else if (lower.includes(common)) {
      found.push({ value: common, exact: false });
    }
  }

  found.sort((a, b) => (Number(b.exact) - Number(a.exact)) || (b.value.length - a.value.length));
  const seen = new Set();
  const out = [];
  for (const f of found) {
    if (seen.has(f.value)) continue;
    seen.add(f.value);
    out.push(f);
    if (out.length >= 6) break;
  }
  return out;
}

export function findDateLike(pw) {
  const s = String(pw);
  const patterns = [
    /\b(19[5-9]\d|20[0-3]\d)\b/, // years 1950-2039
    /\b(0?[1-9]|1[0-2])[\/\-_.](0?[1-9]|[12]\d|3[01])[\/\-_.](\d{2,4})\b/,
    /\b(0?[1-9]|[12]\d|3[01])[\/\-_.](0?[1-9]|1[0-2])[\/\-_.](\d{2,4})\b/,
  ];
  for (const p of patterns) {
    const m = s.match(p);
    if (m) return m[0];
  }
  return null;
}

export function findCommonWordMatches(pw) {
  const lower = String(pw).toLowerCase();
  const found = [];
  for (const w of COMMON_WORDS) {
    if (lower.includes(w) && w.length >= 4) found.push(w);
  }
  return Array.from(new Set(found)).slice(0, 6);
}

function clamp(n, min, max) {
  return Math.max(min, Math.min(max, n));
}

/**
 * Analyze a password and return a structured result for the UI.
 * @param {string} password
 */
export function analyzePassword(password) {
  const pw = String(password ?? '');
  const length = pw.length;
  const lower = hasLower(pw);
  const upper = hasUpper(pw);
  const digit = hasDigit(pw);
  const symbol = hasSymbol(pw);
  const space = hasSpace(pw);
  const categories = [lower, upper, digit, symbol].filter(Boolean).length;
  const unique = uniqueCharCount(pw);
  const entropyBits = estimateEntropyBits(pw);

  const findings = [];
  let score = 0;

  // Length scoring (up to 40)
  if (length === 0) {
    score += 0;
  } else if (length < MIN_LENGTH) {
    score += Math.min(10, length * 1.2);
    findings.push({ type: 'bad', text: `Too short (${length} character${length === 1 ? '' : 's'}). Use at least ${MIN_LENGTH} characters; ${GOOD_LENGTH}+ is better.` });
  } else if (length < GOOD_LENGTH) {
    score += 18 + (length - MIN_LENGTH) * 1.5;
    findings.push({ type: 'warn', text: `Length is okay (${length} characters), but ${GOOD_LENGTH}+ characters is recommended.` });
  } else if (length < STRONG_LENGTH) {
    score += 28 + (length - GOOD_LENGTH) * 1.5;
    findings.push({ type: 'good', text: `Good length (${length} characters).` });
  } else {
    score += 40;
    findings.push({ type: 'good', text: `Strong length (${length} characters).` });
  }

  // Complexity scoring (up to 30)
  score += categories * 6;
  if (length >= 10 && categories >= 3) score += 6;
  if (length > 0) {
    if (categories <= 1) {
      findings.push({ type: 'bad', text: 'Uses only one character type. Mix uppercase, lowercase, numbers, and symbols.' });
    } else if (categories === 2) {
      findings.push({ type: 'warn', text: 'Limited character variety. Adding more character types makes it harder to guess.' });
    } else {
      findings.push({ type: 'good', text: 'Good character variety (mix of character types).' });
    }
  }

  // Uniqueness/distribution (up to 10)
  if (length > 0) {
    const uniqRatio = unique / length;
    if (uniqRatio >= 0.75) score += 10;
    else if (uniqRatio >= 0.6) score += 7;
    else if (uniqRatio >= 0.4) score += 4;
    else {
      score += 1;
      findings.push({ type: 'warn', text: 'Many repeated characters reduce unpredictability.' });
    }
  }

  // Entropy bonus (up to 20)
  if (entropyBits >= 60) score += 20;
  else if (entropyBits >= 45) score += 14;
  else if (entropyBits >= 36) score += 8;
  else if (entropyBits >= 28) score += 4;

  // Pattern detections
  const commonMatches = findCommonPasswordMatches(pw);
  const straightSeqs = findSequentialPatterns(pw, 4).filter((s) => {
    const sl = s.toLowerCase();
    const revA = ALPHA_SEQ.split('').reverse().join('');
    const revD = DIGIT_SEQ.split('').reverse().join('');
    return ALPHA_SEQ.includes(sl) || revA.includes(sl) || DIGIT_SEQ.includes(sl) || revD.includes(sl);
  });
  const keyboardMatches = findKeyboardPatterns(pw);
  const repeats = findRepeatedChars(pw);
  const repeatPatterns = findRepeatedSequences(pw);
  const dateMatch = findDateLike(pw);
  const { normalized, changed } = normalizeLeet(pw);
  const leetMatches = changed ? findCommonPasswordMatches(normalized) : [];
  const newLeetMatches = leetMatches.filter((m) => !commonMatches.some((c) => c.value === m.value));
  const commonWordMatches = findCommonWordMatches(pw);

  let penalty = 0;

  if (commonMatches.length > 0) {
    const exact = commonMatches.some((m) => m.exact);
    penalty += exact ? 35 : 20;
    const names = commonMatches.map((m) => `"${m.value}"`).join(', ');
    findings.push({
      type: 'bad',
      text: `${exact ? 'Contains a very common password' : 'Contains common password words/patterns'}: ${names}.`,
    });
  }

  if (newLeetMatches.length > 0) {
    penalty += 15;
    const names = newLeetMatches.slice(0, 3).map((m) => `"${m.value}"`).join(', ');
    findings.push({
      type: 'bad',
      text: `Looks like a common password with simple substitutions (e.g. @ for a, 0 for o): ${names}.`,
    });
  } else if (changed && commonMatches.length === 0 && commonWordMatches.length > 0) {
    // Mild note: leetspeak was used but the base word is still common
    const baseWords = commonWordMatches.slice(0, 3).map((w) => `"${w}"`).join(', ');
    findings.push({
      type: 'warn',
      text: `Contains common words (${baseWords}). Simple letter substitutions are easy for attackers to try.`,
    });
  }

  if (straightSeqs.length > 0) {
    penalty += 15;
    const names = straightSeqs.slice(0, 4).map((s) => `"${s}"`).join(', ');
    findings.push({ type: 'bad', text: `Contains sequential characters: ${names}. Sequences are easy to guess.` });
  }

  if (keyboardMatches.length > 0) {
    penalty += 15;
    const names = keyboardMatches.slice(0, 4).map((s) => `"${s}"`).join(', ');
    findings.push({ type: 'bad', text: `Contains keyboard patterns: ${names}.` });
  }

  if (repeats.length > 0) {
    penalty += 10;
    const names = repeats.map((s) => `"${s}"`).join(', ');
    findings.push({ type: 'warn', text: `Contains repeated characters: ${names}.` });
  }

  if (repeatPatterns.length > 0) {
    penalty += 10;
    const names = repeatPatterns.slice(0, 4).map((s) => `"${s}"`).join(', ');
    findings.push({ type: 'warn', text: `Contains repeated sequences: ${names}.` });
  }

  if (dateMatch) {
    penalty += 10;
    findings.push({ type: 'warn', text: `Contains a date-like pattern ("${dateMatch}"). Dates are often guessable.` });
  }

  if (space) {
    findings.push({ type: 'info', text: 'Contains spaces. Spaces can work well in passphrases, but make sure the password is still long and unique.' });
  }

  // Extra penalty for single-category passwords of decent length (e.g. all digits)
  if (length >= 8 && categories === 1) {
    penalty += 10;
  }

  // Short + patterned is especially bad
  if (length > 0 && length < MIN_LENGTH && (commonMatches.length > 0 || straightSeqs.length > 0 || keyboardMatches.length > 0)) {
    penalty += 10;
  }

  score = clamp(Math.round(score - penalty), 0, 100);

  // Label
  let label;
  let color;
  if (length === 0) {
    label = 'Enter a password';
    color = '#9ca3af';
    score = 0;
  } else if (score < 25) {
    label = 'Very weak';
    color = '#dc2626';
  } else if (score < 45) {
    label = 'Weak';
    color = '#ea580c';
  } else if (score < 65) {
    label = 'Fair';
    color = '#d97706';
  } else if (score < 80) {
    label = 'Good';
    color = '#65a30d';
  } else {
    label = 'Strong';
    color = '#16a34a';
  }

  // Cap very short passwords
  if (length > 0 && length < 6) {
    label = 'Very weak';
    color = '#dc2626';
    score = Math.min(score, 15);
  }

  const checks = [
    {
      id: 'min-length',
      label: `At least ${MIN_LENGTH} characters`,
      pass: length >= MIN_LENGTH,
      detail: `${length} character${length === 1 ? '' : 's'}`,
    },
    {
      id: 'recommended-length',
      label: `${GOOD_LENGTH}+ characters (recommended)`,
      pass: length >= GOOD_LENGTH,
      detail: length >= GOOD_LENGTH ? 'Meets recommendation' : 'Longer is stronger',
    },
    {
      id: 'lowercase',
      label: 'Lowercase letter (a-z)',
      pass: lower,
      detail: lower ? 'Found' : 'Missing',
    },
    {
      id: 'uppercase',
      label: 'Uppercase letter (A-Z)',
      pass: upper,
      detail: upper ? 'Found' : 'Missing',
    },
    {
      id: 'digit',
      label: 'Number (0-9)',
      pass: digit,
      detail: digit ? 'Found' : 'Missing',
    },
    {
      id: 'symbol',
      label: 'Symbol (e.g. !@#$)',
      pass: symbol,
      detail: symbol ? 'Found' : 'Missing',
    },
    {
      id: 'no-common',
      label: 'No common passwords/words',
      pass: commonMatches.length === 0 && newLeetMatches.length === 0,
      detail: (commonMatches.length === 0 && newLeetMatches.length === 0) ? 'No common match found' : 'Common match detected',
    },
    {
      id: 'no-sequences',
      label: 'No obvious sequences or keyboard patterns',
      pass: straightSeqs.length === 0 && keyboardMatches.length === 0,
      detail: (straightSeqs.length === 0 && keyboardMatches.length === 0) ? 'None detected' : 'Pattern detected',
    },
  ];

  // Suggestions
  if (length > 0 && score < 65) {
    const suggestions = [];
    if (length < GOOD_LENGTH) suggestions.push('make it longer (12+ characters)');
    if (!upper) suggestions.push('add an uppercase letter');
    if (!lower) suggestions.push('add a lowercase letter');
    if (!digit) suggestions.push('add a number');
    if (!symbol) suggestions.push('add a symbol');
    if (commonMatches.length > 0 || straightSeqs.length > 0 || keyboardMatches.length > 0 || newLeetMatches.length > 0) {
      suggestions.push('avoid common words and predictable patterns');
    }
    if (suggestions.length > 0) {
      findings.push({ type: 'info', text: `Suggestions: ${suggestions.join(', ')}.` });
    }
  }

  if (length > 0 && score >= 80 && commonMatches.length === 0 && straightSeqs.length === 0 && keyboardMatches.length === 0 && newLeetMatches.length === 0) {
    findings.push({ type: 'good', text: 'No common patterns detected. Make sure this password is unique and not reused on other sites.' });
  }

  return {
    score,
    label,
    color,
    entropyBits,
    entropyLabel: entropyLabel(entropyBits),
    length,
    categories,
    checks,
    findings,
    details: {
      hasLower: lower,
      hasUpper: upper,
      hasDigit: digit,
      hasSymbol: symbol,
      hasSpace: space,
      uniqueChars: unique,
      commonMatches: commonMatches.map((m) => m.value),
      sequentialMatches: straightSeqs,
      keyboardMatches,
      repeatedChars: repeats,
      repeatedSequences: repeatPatterns,
      dateMatch,
    },
  };
}
