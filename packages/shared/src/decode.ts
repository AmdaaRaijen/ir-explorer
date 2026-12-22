// Pure decode helpers shared by the api (url.decoded fallback) and the web decode tools. Log values are hostile:
// everything here returns plain strings, callers must render them as text only.

/** length of the well-formed UTF-8 sequence starting at i (1 for ASCII), or 0 if the bytes there are not valid UTF-8 */
function utf8Len(b: Uint8Array, i: number): number {
  const c = b[i];
  const cont = (k: number, lo = 0x80, hi = 0xbf) => i + k < b.length && b[i + k] >= lo && b[i + k] <= hi;
  if (c < 0x80) return 1;
  if (c >= 0xc2 && c <= 0xdf) return cont(1) ? 2 : 0;
  if (c >= 0xe0 && c <= 0xef) {
    const lo = c === 0xe0 ? 0xa0 : 0x80; // no overlongs
    const hi = c === 0xed ? 0x9f : 0xbf; // no surrogates
    return cont(1, lo, hi) && cont(2) ? 3 : 0;
  }
  if (c >= 0xf0 && c <= 0xf4) {
    const lo = c === 0xf0 ? 0x90 : 0x80;
    const hi = c === 0xf4 ? 0x8f : 0xbf; // <= U+10FFFF
    return cont(1, lo, hi) && cont(2) && cont(3) ? 4 : 0;
  }
  return 0;
}

const ENC = new TextEncoder();
const DEC = new TextDecoder("utf-8");

/** per sequence: valid UTF-8 sequences are decoded as UTF-8, every other byte as latin1 (byte -> U+00XX) */
export function bytesToText(b: Uint8Array): string {
  let s = "";
  let runStart = 0;
  for (let i = 0; i < b.length; ) {
    const n = utf8Len(b, i);
    if (n === 0) {
      if (i > runStart) s += DEC.decode(b.subarray(runStart, i));
      s += String.fromCharCode(b[i++]);
      runStart = i;
    } else {
      i += n;
    }
  }
  if (runStart < b.length) s += DEC.decode(b.subarray(runStart));
  return s;
}

const isHex2 = (s: string) => /^[0-9a-fA-F]{2}$/.test(s);

/**
 * Percent-decode to bytes (invalid %xx stays literal), optionally plus-as-space and Apache mod_log_config escapes
 * (`\\`, `\"`, `\xhh`), then bytesToText. Never throws.
 */
export function percentDecode(s: string, o: { plus?: boolean; apache?: boolean } = {}): string {
  if (!s.includes("%") && !(o.plus && s.includes("+")) && !(o.apache && s.includes("\\"))) return s;
  const out: number[] = [];
  for (let i = 0; i < s.length; ) {
    const c = s[i];
    if (c === "%" && isHex2(s.slice(i + 1, i + 3))) {
      out.push(parseInt(s.slice(i + 1, i + 3), 16));
      i += 3;
    } else if (o.apache && c === "\\" && (s[i + 1] === "\\" || s[i + 1] === '"')) {
      out.push(s.charCodeAt(i + 1));
      i += 2;
    } else if (o.apache && c === "\\" && s[i + 1] === "x" && isHex2(s.slice(i + 2, i + 4))) {
      out.push(parseInt(s.slice(i + 2, i + 4), 16));
      i += 4;
    } else if (o.plus && c === "+") {
      out.push(32);
      i++;
    } else {
      const code = s.charCodeAt(i);
      if (code < 0x80) {
        out.push(code);
        i++;
      } else {
        const ch = String.fromCodePoint(s.codePointAt(i)!);
        out.push(...ENC.encode(ch));
        i += ch.length;
      }
    }
  }
  return bytesToText(Uint8Array.from(out));
}

export const urlDecode = (s: string) => percentDecode(s, { plus: true });

/** url.decoded for an access-log url.original: Apache unescape + URL decode with plus-as-space */
export const decodeLoggedUrl = (s: string) => percentDecode(s, { plus: true, apache: true });

/** accepts standard and url-safe alphabets, optional padding and whitespace; throws on anything else */
export function base64Decode(s: string): string {
  const t = s.replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/").replace(/=+$/, "");
  if (!/^[A-Za-z0-9+/]*$/.test(t) || t.length % 4 === 1) throw new Error("not valid base64");
  const bin = atob(t + "=".repeat((4 - (t.length % 4)) % 4));
  return bytesToText(Uint8Array.from(bin, (c) => c.charCodeAt(0)));
}

/**
 * Text hidden as base64 in a URL (`/api/export/txt/ZmlsZTovLy9ldGMvaG9zdHM=` -> `file:///etc/hosts`): every path segment and query
 * value of 12+ base64 characters that decodes to readable text (no control characters, >= 90% printable ASCII), joined with " | ".
 * Ids, hashes and words decode to binary noise and are left out. null when there is none.
 */
export function urlBase64Parts(url: string): string | null {
  const parts = url.split(/[/?&=#]/).map((p) => percentDecode(p)).filter((p) => p.length >= 12 && /^[A-Za-z0-9+/_-]+={0,2}$/.test(p));
  const out: string[] = [];
  for (const p of parts) {
    let t: string;
    try { t = base64Decode(p); } catch { continue; }
    // C0 controls other than tab/CR/LF, DEL, C1 controls or U+FFFD: binary, not text
    if (!t || /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f�]/.test(t)) continue;
    if ((t.match(/[\x20-\x7e\t\r\n]/g)?.length ?? 0) / t.length < 0.9) continue;
    out.push(t);
  }
  return out.length ? out.join(" | ") : null;
}

/** accepts `41 42`, `0x4142`, `\x41\x42`, `%41%42`, `41:42`; throws on odd length or non-hex */
export function hexDecode(s: string): string {
  const t = s.trim().replace(/^0x/i, "").replace(/\\x|%|[\s:,]/gi, "");
  if (!/^[0-9a-fA-F]*$/.test(t) || t.length % 2) throw new Error("not valid hex");
  return bytesToText(Uint8Array.from(t.match(/../g) ?? [], (h) => parseInt(h, 16)));
}
