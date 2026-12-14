// Copy the canonical Python rule bank and corpora next to the built package so
// both language ports always evaluate the exact same rules.
import { copyFileSync, existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const source = join(here, "..", "..", "src", "promptshield");
const target = join(here, "..");

for (const file of ["rules.json", "corpus_attacks.jsonl", "corpus_benign.jsonl"]) {
  const from = join(source, file);
  if (!existsSync(from)) {
    throw new Error(`missing canonical file: ${from}`);
  }
  copyFileSync(from, join(target, file));
}
console.log("synced rule bank and corpora from the Python package");
