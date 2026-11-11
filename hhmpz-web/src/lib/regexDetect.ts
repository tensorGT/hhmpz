export interface DetectedKeyPattern {
  prefix: string;
  regexPattern: string;
  minEntropy: number;
  recommendedEntropy: number;
  charsetLabel: string;
  suffixLengths: string;
}

export function shannonEntropy(s: string): number {
  if (!s.length) return 0;
  const counts = new Map<string, number>();
  for (let i = 0; i < s.length; i++) {
    counts.set(s[i], (counts.get(s[i]) ?? 0) + 1);
  }
  let entropy = 0;
  for (const c of counts.values()) {
    const p = c / s.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function escapeRegex(literal: string): string {
  return literal.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function detectCharClass(chars: string): { pattern: string; label: string } {
  if (/^[0-9]+$/.test(chars)) return { pattern: "[0-9]", label: "digits (0-9)" };
  if (/^[a-f0-9]+$/.test(chars)) return { pattern: "[a-f0-9]", label: "lowercase hex" };
  if (/^[A-F0-9]+$/.test(chars)) return { pattern: "[A-F0-9]", label: "uppercase hex" };
  if (/^[A-Fa-f0-9]+$/.test(chars)) return { pattern: "[A-Fa-f0-9]", label: "mixed hex" };
  if (/^[A-Za-z0-9]+$/.test(chars)) return { pattern: "[A-Za-z0-9]", label: "alphanumeric" };
  if (/^[A-Za-z0-9_-]+$/.test(chars)) return { pattern: "[A-Za-z0-9_-]", label: "URL-safe base64 / token" };
  return { pattern: "[A-Za-z0-9_+/=-]", label: "general token" };
}

export function detectPatternFromSamples(rawInput: string): DetectedKeyPattern | null {
  const samples = rawInput
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter((s) => s.length >= 6);

  if (samples.length === 0) return null;

  let prefix = "";
  if (samples.length === 1) {
    // Single sample: split on last '_' or '-' if it leaves at least 3 chars for prefix and 8+ for suffix.
    const idx = Math.max(samples[0].lastIndexOf("_"), samples[0].lastIndexOf("-"));
    if (idx >= 2 && samples[0].length - idx - 1 >= 8) {
      prefix = samples[0].slice(0, idx + 1);
    } else {
      prefix = samples[0].slice(0, 4);
    }
  } else {
    // Multiple samples: longest common prefix, trimmed back to a delimiter if possible.
    let lcp = samples[0];
    for (let i = 1; i < samples.length; i++) {
      let j = 0;
      while (j < lcp.length && j < samples[i].length && lcp[j] === samples[i][j]) j++;
      lcp = lcp.slice(0, j);
    }
    const delim = Math.max(lcp.lastIndexOf("_"), lcp.lastIndexOf("-"));
    if (delim >= 2) {
      lcp = lcp.slice(0, delim + 1);
    }
    if (lcp.length < 3) {
      lcp = samples[0].slice(0, 3);
    }
    prefix = lcp;
  }

  const suffixes = samples.map((s) => s.slice(prefix.length));
  const combinedSuffix = suffixes.join("");
  const { pattern: charClass, label: charsetLabel } = detectCharClass(combinedSuffix);

  const lengths = suffixes.map((s) => s.length);
  const minLen = Math.min(...lengths);
  const maxLen = Math.max(...lengths);
  const quantifier = minLen === maxLen ? `{${minLen}}` : `{${minLen},${maxLen}}`;
  const suffixLengths = minLen === maxLen ? `${minLen} chars` : `${minLen}-${maxLen} chars`;

  const entropies = samples.map(shannonEntropy);
  const minEntropy = Math.min(...entropies);
  const recommendedEntropy = Math.max(2.5, Math.min(4.5, Number((minEntropy - 0.5).toFixed(1))));

  const regexPattern = `\\b${escapeRegex(prefix)}${charClass}${quantifier}\\b`;

  return {
    prefix,
    regexPattern,
    minEntropy: Number(minEntropy.toFixed(2)),
    recommendedEntropy,
    charsetLabel,
    suffixLengths,
  };
}
