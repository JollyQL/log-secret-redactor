import { readdirSync, readFileSync, writeFileSync } from 'node:fs';

// Three byte-level passes, in the brief's exact order, each one reproducing
// the corresponding global regex replacement byte for byte:
//
//   1. /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g            -> [KEY]
//   2. /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g -> [EMAIL]
//   3. /\b(?:\d{4}[- ]?){3}\d{4}\b/g               -> [CARD]
//
// All three patterns are pure ASCII, and \b without the u flag only knows
// [A-Za-z0-9_], so working on raw bytes is exact even for UTF-8 input:
// every byte of a multi-byte character is >= 128 and simply never matches.
//
// The email regex is the expensive one (its domain part backtracks over
// every dotted token in a log), so no regex runs at all. Passes 1 and 2
// jump between trigger bytes ('_' and '@') with Buffer.indexOf, a native
// memchr, and only inspect the neighbourhood of each trigger. Pass 3 is a
// single sweep that only tries to parse a card at a digit that starts a
// word. Unmatched spans are copied with Buffer.copy, never built as
// strings, and each pass writes into one preallocated buffer.

const inDir = process.env.MAKEFUN_INPUT_DIR || '/input';
const outDir = process.env.MAKEFUN_OUTPUT_DIR || '/output';
const files = readdirSync(inDir);
let name = files[0];
for (let k = 0; k < files.length; k++) {
  if (files[k].endsWith('.in')) { name = files[k]; break; }
}
let buf = readFileSync(inDir + '/' + name);

// Character classes as byte predicates.
function isToken(b) { // [A-Za-z0-9_-]
  return (b >= 48 && b <= 57) || (b >= 65 && b <= 90) ||
    (b >= 97 && b <= 122) || b === 95 || b === 45;
}
function isLocal(b) { // [A-Za-z0-9._%+-]
  return (b >= 48 && b <= 57) || (b >= 65 && b <= 90) ||
    (b >= 97 && b <= 122) || b === 46 || b === 95 || b === 37 ||
    b === 43 || b === 45;
}
function isDomain(b) { // [A-Za-z0-9.-]
  return (b >= 48 && b <= 57) || (b >= 65 && b <= 90) ||
    (b >= 97 && b <= 122) || b === 46 || b === 45;
}
function isLetter(b) {
  return (b >= 65 && b <= 90) || (b >= 97 && b <= 122);
}
function isWord(b) { // \w without the u flag
  return (b >= 48 && b <= 57) || (b >= 65 && b <= 90) ||
    (b >= 97 && b <= 122) || b === 95;
}

// Pass 1: API keys. A key is anchored by its '_': the two or three bytes
// before it must spell sk, pk or mfk, and at least 12 token bytes must
// follow. '_' triggers arrive left to right, which is also the order of
// the match starts they can anchor, so the first candidate that holds is
// the regex's leftmost match. A candidate whose token run is shorter than
// 12 cannot hide a later key inside the run: any '_' in the run anchors a
// strictly shorter suffix of the same run.
{
  const n = buf.length;
  const out = Buffer.allocUnsafe(n);
  let op = 0;   // write position in out
  let pos = 0;  // input before pos is already copied or replaced
  let i = -1;
  while ((i = buf.indexOf(95, i + 1)) >= 0) { // '_'
    let start = -1;
    if (i >= 2 && buf[i - 1] === 107 && (buf[i - 2] === 115 || buf[i - 2] === 112)) {
      start = i - 2; // sk_ or pk_
    } else if (i >= 3 && buf[i - 1] === 107 && buf[i - 2] === 102 && buf[i - 3] === 109) {
      start = i - 3; // mfk_
    }
    if (start < pos) continue;
    let end = i + 1;
    while (end < n && isToken(buf[end])) end++;
    if (end - i - 1 < 12) continue;
    op += buf.copy(out, op, pos, start);
    out[op++] = 91; out[op++] = 75; out[op++] = 69; out[op++] = 89; out[op++] = 93; // [KEY]
    pos = end;
    i = end - 1;
  }
  op += buf.copy(out, op, pos, n);
  buf = out.subarray(0, op);
}

// Pass 2: emails, anchored by '@'. The local part is the maximal run of
// local bytes ending just before the '@' (clipped at the previous match).
// For the domain, the regex's greedy [A-Za-z0-9.-]+ backtracks to the
// rightmost '.' that still leaves at least two letters after it, with at
// least one domain byte before that dot; the match then ends after the
// run of letters following the dot, even if domain bytes continue past
// them (a@b.co1 matches as a@b.co, leaving the 1).
{
  const n = buf.length;
  // [EMAIL] is one byte longer than the shortest possible match (a@b.co),
  // so leave a little headroom; matches are at least 6 bytes apart.
  const out = Buffer.allocUnsafe(n + (n >> 3) + 64);
  let op = 0;
  let pos = 0;
  let i = -1;
  while ((i = buf.indexOf(64, i + 1)) >= 0) { // '@'
    if (i < pos) continue;
    let start = i;
    while (start > pos && isLocal(buf[start - 1])) start--;
    if (start === i) continue; // empty local part
    let de = i + 1;
    while (de < n && isDomain(buf[de])) de++;
    // Rightmost usable dot in the domain run (i+1 .. de-1), needing one
    // domain byte before it and two letters after it.
    let end = -1;
    for (let p = de - 1; p > i + 1; p--) {
      if (buf[p] !== 46) continue; // '.'
      if (p + 2 < de && isLetter(buf[p + 1]) && isLetter(buf[p + 2])) {
        end = p + 3;
        while (end < de && isLetter(buf[end])) end++;
        break;
      }
    }
    if (end < 0) continue;
    op += buf.copy(out, op, pos, start);
    out[op++] = 91; out[op++] = 69; out[op++] = 77; out[op++] = 65;
    out[op++] = 73; out[op++] = 76; out[op++] = 93; // [EMAIL]
    pos = end;
    i = end - 1;
  }
  op += buf.copy(out, op, pos, n);
  buf = out.subarray(0, op);
}

// Pass 3: cards. A match starts at a digit with a word boundary before
// it, then four groups of four digits with an optional single '-' or ' '
// between groups, then a word boundary. Given a start the parse is
// forced: a separator, when present, must be consumed to reach the next
// group, and without one the next byte must be a digit. Starts inside a
// digit run have no boundary, so only run starts (and digits after a
// separator) are ever tried.
{
  const n = buf.length;
  const out = Buffer.allocUnsafe(n);
  let op = 0;
  let pos = 0;
  let i = 0;
  while (i < n) {
    const b = buf[i];
    if (b < 48 || b > 57) { i++; continue; }
    if (i > 0) {
      const p = buf[i - 1];
      if ((p >= 48 && p <= 57) || (p >= 65 && p <= 90) ||
          (p >= 97 && p <= 122) || p === 95) {
        // No boundary inside a word: skip to the end of this digit run,
        // since no digit inside it can start a card either.
        i++;
        while (i < n && buf[i] >= 48 && buf[i] <= 57) i++;
        continue;
      }
    }
    // Try to parse four groups of four digits starting at i.
    let j = i;
    let ok = true;
    for (let g = 0; g < 4; g++) {
      for (let d = 0; d < 4; d++) {
        const c = j < n ? buf[j] : 0;
        if (c < 48 || c > 57) { ok = false; break; }
        j++;
      }
      if (!ok) break;
      if (g < 3 && j < n && (buf[j] === 45 || buf[j] === 32)) j++;
    }
    if (ok && j < n && isWord(buf[j])) ok = false; // trailing \b
    if (!ok) { i++; continue; }
    op += buf.copy(out, op, pos, i);
    out[op++] = 91; out[op++] = 67; out[op++] = 65; out[op++] = 82;
    out[op++] = 68; out[op++] = 93; // [CARD]
    pos = j;
    i = j;
  }
  op += buf.copy(out, op, pos, n);
  buf = out.subarray(0, op);
}

writeFileSync(outDir + '/' + name.slice(0, -3) + '.out', buf);
