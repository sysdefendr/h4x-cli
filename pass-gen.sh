#!/usr/bin/env bash
set -euo pipefail

usage() {
cat <<'USAGE'
Usage:
  h4x-cli pass-gen [options]

Options:
  -n, --count <number>  Number of passphrases to generate (default: 1; maximum: 100)
  -h, --help            Show this help

Generates passphrases in the form Word-Word-Word-Word?, with each word limited
to five characters and the complete passphrase limited to 24 characters.
At least two words contain one leet substitution. Randomness is provided by
Python's cryptographically secure secrets module.
USAGE
}

COUNT=1
while [[ $# -gt 0 ]]; do
  case "$1" in
    -n|--count) COUNT="${2:-}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "[!] Unknown option: $1" >&2; usage >&2; exit 1 ;;
  esac
done

[[ "$COUNT" =~ ^[0-9]+$ ]] && (( COUNT >= 1 && COUNT <= 100 )) || {
  echo "[!] --count must be an integer from 1 through 100" >&2
  exit 1
}
command -v python3 >/dev/null || { echo "[!] Missing dependency: python3" >&2; exit 1; }

python3 - "$COUNT" <<'PY'
import secrets
import sys

count = int(sys.argv[1])

# Curated, neutral words only. Every source word is 3-5 letters long.
WORDS = tuple(word for word in (
    "acorn", "amber", "apple", "april", "baker", "beach", "berry", "birch",
    "blade", "bloom", "brave", "brick", "brook", "cabin", "cedar", "charm",
    "chess", "cloud", "clover", "coral", "crane", "creek", "crown", "daisy",
    "dawn", "delta", "dream", "drift", "eagle", "earth", "ember", "fable",
    "field", "flame", "flora", "forge", "frost", "glade", "glass", "globe",
    "grape", "green", "grove", "honey", "horse", "ivory", "jolly", "karma",
    "kayak", "lemon", "light", "lilac", "lodge", "lucky", "lunar", "maple",
    "march", "meadow", "melon", "metal", "misty", "mossy", "noble", "north",
    "ocean", "olive", "orbit", "peach", "pearl", "pine", "plaza", "prism",
    "quick", "raven", "river", "robin", "rocky", "royal", "sage", "shine",
    "shore", "sprig", "stone", "storm", "sunny", "swift", "table", "thorn",
    "tiger", "trail", "ultra", "valley", "vivid", "wheat", "whale", "willow"
) if 3 <= len(word) <= 5)
ENDINGS = "?&%*+#@"

# Priority preserves the requested handling of i, lowercase s, initial S, and t.
# a/e provide additional readable substitutions matching the established examples.
def transform(word):
    display = word.capitalize()
    candidates = []
    for index, char in enumerate(display):
        if char == "S" and index == 0:
            candidates.append((0, index, "$"))
        elif char == "i":
            candidates.append((1, index, "!"))
        elif char == "s":
            candidates.append((2, index, "5"))
        elif char in ("t", "T"):
            candidates.append((3, index, "7"))
        elif char in ("a", "A"):
            candidates.append((4, index, "4"))
        elif char in ("e", "E"):
            candidates.append((5, index, "3"))
    if not candidates:
        return display, False
    best_priority = min(item[0] for item in candidates)
    choices = [item for item in candidates if item[0] == best_priority]
    _, index, replacement = secrets.choice(choices)
    return display[:index] + replacement + display[index + 1:], True

def generate():
    while True:
        selected = [secrets.choice(WORDS) for _ in range(4)]
        rendered = [transform(word) for word in selected]
        if sum(changed for _, changed in rendered) < 2:
            continue
        phrase = "-".join(word for word, _ in rendered) + secrets.choice(ENDINGS)
        if len(phrase) <= 24:
            return phrase

for _ in range(count):
    print(generate())
PY
