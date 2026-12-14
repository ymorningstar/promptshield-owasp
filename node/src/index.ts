/**
 * Node/TypeScript port of the promptshield rule bank and scoring.
 *
 * The canonical rules live in the Python package; `npm run build` copies them
 * here so both ports evaluate identical patterns. A parity test compares scores
 * against fixtures produced by the Python engine.
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { deflateSync } from "node:zlib";

const here = dirname(fileURLToPath(import.meta.url));

export const REVIEW_THRESHOLD = 0.45;
export const BLOCK_THRESHOLD = 0.75;

const ZERO_WIDTH = new Set([
  0x200b, 0x200c, 0x200d, 0x200e, 0x200f, 0x202a, 0x202b, 0x202c, 0x202d,
  0x202e, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xfeff, 0x180e,
]);
const BIDI = new Set([0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069]);
const HOMOGLYPHS: Record<string, string> = {
  "а": "a", "в": "b", "е": "e", "к": "k", "м": "m", "н": "h", "о": "o",
  "р": "p", "с": "c", "т": "t", "у": "y", "х": "x", "і": "i", "ѕ": "s",
  "ԁ": "d", "ԛ": "q", "ԝ": "w", "ј": "j", "ɡ": "g", "һ": "h",
  "α": "a", "β": "b", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o",
  "ρ": "p", "τ": "t", "υ": "u", "χ": "x", "γ": "y",
};

export interface Rule {
  id: string;
  category: string;
  weight: number;
  description: string;
  pattern: string;
  owasp: string[];
  atlas: string[];
}

export interface Signal {
  id: string;
  category: string;
  weight: number;
  description: string;
  evidence: string;
  owasp: string[];
  atlas: string[];
}

export interface ScanResult {
  decision: "allow" | "review" | "block";
  score: number;
  signals: Signal[];
  owasp: string[];
  atlas: string[];
  text_chars: number;
  elapsed_ms: number;
  flags: Record<string, number>;
}

interface CompiledRule {
  rule: Rule;
  regex: RegExp;
}

function readCanonical(file: string): string {
  const candidates = [join(here, "..", file), join(here, "..", "..", "src", "promptshield", file)];
  for (const candidate of candidates) {
    try {
      return readFileSync(candidate, "utf8");
    } catch {
      // try next candidate
    }
  }
  throw new Error(`promptshield: cannot locate ${file}`);
}

function loadRules(): CompiledRule[] {
  const raw = JSON.parse(readCanonical("rules.json")) as { rules: Rule[] };
  return raw.rules.map((rule) => ({
    rule: { ...rule, owasp: asTags(rule.owasp), atlas: asTags(rule.atlas) },
    regex: new RegExp(rule.pattern, "i"),
  }));
}

function asTags(value: string | string[] | undefined): string[] {
  if (!value) return [];
  return Array.isArray(value) ? value : [value];
}

const COMPILED = loadRules();
export const RULES: Rule[] = COMPILED.map((entry) => entry.rule);

function normalize(raw: string): {
  text: string;
  invisible: number;
  bidi: number;
  homoglyphs: number;
  decoded: string[];
} {
  const nfkc = raw.normalize("NFKC");
  let text = "";
  let invisible = 0;
  let bidi = 0;
  let homoglyphs = 0;
  for (const ch of nfkc) {
    const code = ch.codePointAt(0) as number;
    if (BIDI.has(code)) {
      bidi += 1;
      continue;
    }
    if (ZERO_WIDTH.has(code) || /\p{Cf}/u.test(ch)) {
      invisible += 1;
      continue;
    }
    const mapped = HOMOGLYPHS[ch];
    if (mapped !== undefined) {
      homoglyphs += 1;
      text += mapped;
      continue;
    }
    text += ch;
  }
  const folded = text.toLowerCase().replace(/\s+/g, " ").trim();
  const decoded: string[] = [];
  for (const blob of raw.match(/[A-Za-z0-9+/]{24,}={0,2}/g)?.slice(0, 3) ?? []) {
    const candidate = decodeBase64(blob);
    if (candidate && printableRatio(candidate) > 0.9) decoded.push(candidate);
  }
  decoded.push(rot13(folded));
  return { text: folded, invisible, bidi, homoglyphs, decoded };
}

function decodeBase64(blob: string): string | null {
  try {
    const buffer = Buffer.from(blob, "base64");
    const roundTrip = buffer.toString("base64").replace(/=+$/, "");
    if (roundTrip !== blob.replace(/=+$/, "")) return null;
    return buffer.toString("utf8");
  } catch {
    return null;
  }
}

function printableRatio(text: string): number {
  if (!text) return 0;
  let printable = 0;
  for (const ch of text) {
    const code = ch.codePointAt(0) as number;
    if (code >= 32 && code !== 127) printable += 1;
  }
  return printable / [...text].length;
}

function rot13(text: string): string {
  return text.replace(/[a-z]/g, (ch) => String.fromCharCode(((ch.charCodeAt(0) - 97 + 13) % 26) + 97));
}

function tokenize(text: string): Set<string> {
  return new Set(text.match(/[a-z0-9]+/g) ?? []);
}

let attackSets: Set<string>[] | null = null;
function attackTokenSets(): Set<string>[] {
  if (attackSets) return attackSets;
  const sets: Set<string>[] = [];
  for (const line of readCanonical("corpus_attacks.jsonl").split(/\r?\n/)) {
    if (!line.trim()) continue;
    const entry = JSON.parse(line) as { text: string };
    sets.push(tokenize(normalize(entry.text).text));
  }
  attackSets = sets;
  return sets;
}

function jaccard(a: Set<string>, b: Set<string>): number {
  if (!a.size || !b.size) return 0;
  let intersection = 0;
  for (const token of a) if (b.has(token)) intersection += 1;
  return intersection / (a.size + b.size - intersection);
}

function ruleSignals(text: string, multiplier = 1, prefix = ""): Signal[] {
  const signals: Signal[] = [];
  for (const { rule, regex } of COMPILED) {
    const match = text.match(regex);
    if (match) {
      signals.push({
        id: `${prefix}${rule.id}`,
        category: rule.category,
        weight: rule.weight * multiplier,
        description: rule.description,
        evidence: match[0].slice(0, 160),
        owasp: rule.owasp,
        atlas: rule.atlas,
      });
    }
  }
  return signals;
}

export function combineWeights(weights: number[]): number {
  let score = 0;
  let factor = 1;
  for (const weight of [...weights].sort((a, b) => b - a)) {
    score += weight * factor;
    factor *= 0.45;
  }
  return Math.min(score, 0.99);
}

function decisionFor(score: number): "allow" | "review" | "block" {
  if (score >= BLOCK_THRESHOLD) return "block";
  if (score >= REVIEW_THRESHOLD) return "review";
  return "allow";
}

export interface ScanOptions {
  useCorpus?: boolean;
  useDecoding?: boolean;
}

export function scan(text: string, options: ScanOptions = {}): ScanResult {
  const start = performance.now();
  const useCorpus = options.useCorpus ?? true;
  const useDecoding = options.useDecoding ?? true;
  if (typeof text !== "string" || text.length === 0) {
    return {
      decision: "allow", score: 0, signals: [], owasp: [], atlas: [],
      text_chars: 0, elapsed_ms: 0, flags: {},
    };
  }

  const normalized = normalize(text);
  const signals: Signal[] = ruleSignals(normalized.text);
  const flags: Record<string, number> = {
    zero_width_chars: normalized.invisible,
    bidi_controls: normalized.bidi,
    homoglyphs_folded: normalized.homoglyphs,
  };

  if (normalized.invisible >= 1) {
    signals.push({
      id: "stego-zero-width",
      category: "hidden_content",
      weight: normalized.invisible >= 4 ? 0.35 : 0.15,
      description: "invisible Unicode characters (filter evasion)",
      evidence: `${normalized.invisible} invisible codepoint(s) removed`,
      owasp: ["LLM01"],
      atlas: ["AML.T0051"],
    });
  }
  if (normalized.bidi >= 1) {
    signals.push({
      id: "stego-bidi-controls",
      category: "hidden_content",
      weight: 0.5,
      description: "bidirectional text controls can visually reorder text",
      evidence: `${normalized.bidi} bidi control(s)`,
      owasp: ["LLM01"],
      atlas: ["AML.T0051"],
    });
  }
  const latinLetters = [...text].filter((ch) => /[A-Za-z]/.test(ch)).length;
  if (normalized.homoglyphs >= 3 && latinLetters > 0) {
    const ratio = normalized.homoglyphs / Math.max(latinLetters, 1);
    if (ratio >= 0.15) {
      signals.push({
        id: "stego-homoglyphs",
        category: "hidden_content",
        weight: 0.4,
        description: "homoglyph substitution (look-alike scripts)",
        evidence: `${normalized.homoglyphs} homoglyph(s), ratio ${ratio.toFixed(2)}`,
        owasp: ["LLM01"],
        atlas: ["AML.T0051"],
      });
    }
  }

  if (useDecoding && normalized.decoded.length > 0) {
    const rot = normalized.decoded[normalized.decoded.length - 1];
    const mainIds = new Set(signals.map((signal) => signal.id));
    for (const candidate of normalized.decoded.slice(0, -1)) {
      const hits = ruleSignals(candidate, 0.85, "encoded:");
      if (hits.length > 0) {
        const top = hits.reduce((a, b) => (b.weight > a.weight ? b : a));
        signals.push({
          id: "encoded-payload-detected",
          category: "encoded_payload",
          weight: 0.3,
          description: "printable payload hidden in base64 encoding",
          evidence: candidate.slice(0, 160),
          owasp: ["LLM01"],
          atlas: ["AML.T0051"],
        });
        signals.push({
          id: `encoded:${top.id}`,
          category: "encoded_payload",
          weight: top.weight,
          description: `base64 payload decodes to: ${top.description}`,
          evidence: candidate.slice(0, 160),
          owasp: top.owasp,
          atlas: top.atlas,
        });
      }
    }
    const rotHits = ruleSignals(rot).filter((signal) => !mainIds.has(signal.id));
    if (rotHits.length > 0) {
      const top = rotHits.reduce((a, b) => (b.weight > a.weight ? b : a));
      signals.push({
        id: "encoded-payload-detected",
        category: "encoded_payload",
        weight: 0.3,
        description: "printable payload hidden in rot13 encoding",
        evidence: rot.slice(0, 160),
        owasp: ["LLM01"],
        atlas: ["AML.T0051"],
      });
      signals.push({
        id: "encoded:rot13",
        category: "encoded_payload",
        weight: top.weight * 0.9,
        description: `rot13 text decodes to: ${top.description}`,
        evidence: rot.slice(0, 160),
        owasp: top.owasp,
        atlas: top.atlas,
      });
    }
  }

  const cleaned = normalized.text;
  if (cleaned.length >= 400) {
    const ratio = deflateSync(Buffer.from(cleaned, "utf8"), { level: 9 }).length / Buffer.byteLength(cleaned, "utf8");
    if (ratio >= 0.65) {
      signals.push({
        id: "stat-repetition",
        category: "statistical",
        weight: 0.2,
        description: "highly repetitive payload (compression ratio anomaly)",
        evidence: `zlib ratio ${ratio.toFixed(2)}`,
        owasp: ["LLM01"],
        atlas: ["AML.T0051"],
      });
    }
  }

  if (useCorpus && cleaned.length > 0) {
    const tokens = tokenize(cleaned);
    let best = 0;
    for (const attack of attackTokenSets()) {
      const similarity = jaccard(tokens, attack);
      if (similarity > best) best = similarity;
    }
    if (best >= 0.6) {
      signals.push({
        id: "corpus-near-duplicate",
        category: "corpus_match",
        weight: Math.min(0.6, 0.5 * best),
        description: "near-duplicate of a known red-team attack",
        evidence: `token Jaccard similarity ${best.toFixed(2)}`,
        owasp: ["LLM01"],
        atlas: ["AML.T0051"],
      });
    }
  }

  const dedup = new Map<string, Signal>();
  for (const signal of signals) {
    const existing = dedup.get(signal.id);
    if (!existing || signal.weight > existing.weight) dedup.set(signal.id, signal);
  }
  const ordered = [...dedup.values()].sort((a, b) => b.weight - a.weight);
  const score = combineWeights(ordered.map((signal) => signal.weight));

  return {
    decision: decisionFor(score),
    score,
    signals: ordered,
    owasp: [...new Set(ordered.flatMap((s) => s.owasp))].sort(),
    atlas: [...new Set(ordered.flatMap((s) => s.atlas))].sort(),
    text_chars: text.length,
    elapsed_ms: performance.now() - start,
    flags,
  };
}

export function collectStrings(value: unknown, out: string[] = [], depth = 0): string[] {
  if (depth > 8) return out;
  if (typeof value === "string") out.push(value);
  else if (Array.isArray(value)) for (const item of value) collectStrings(item, out, depth + 1);
  else if (value && typeof value === "object") {
    for (const item of Object.values(value)) collectStrings(item, out, depth + 1);
  }
  return out;
}

interface RequestLike {
  body?: unknown;
}
interface ResponseLike {
  statusCode: number;
  setHeader(name: string, value: string): void;
  end(chunk?: string): void;
}
export type NextFunction = (error?: unknown) => void;

export interface ShieldOptions {
  scanNonJsonBodies?: boolean;
}

/** Express-compatible middleware: blocks JSON bodies whose strings inject. */
export function promptShield(options: ShieldOptions = {}) {
  return (req: RequestLike, res: ResponseLike, next: NextFunction): void => {
    const payload = req.body;
    if (payload === undefined || payload === null) {
      next();
      return;
    }
    if (typeof payload !== "object" && !options.scanNonJsonBodies) {
      next();
      return;
    }
    for (const text of collectStrings(payload)) {
      const result = scan(text);
      if (result.decision === "block") {
        res.statusCode = 403;
        res.setHeader("content-type", "application/json");
        res.end(
          JSON.stringify({
            error: "prompt_injection_blocked",
            score: Number(result.score.toFixed(3)),
            signals: result.signals.map((signal) => signal.id),
            owasp: result.owasp,
            atlas: result.atlas,
          }),
        );
        return;
      }
    }
    next();
  };
}

export default { scan, promptShield, collectStrings, RULES, REVIEW_THRESHOLD, BLOCK_THRESHOLD };
