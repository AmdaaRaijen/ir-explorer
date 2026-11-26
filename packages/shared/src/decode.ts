// Pure decode helpers shared by the api (url.decoded fallback) and the web decode tools. Log values are hostile:
// everything here returns plain strings, callers must render them as text only.

/** UTF-8 if the bytes are valid, otherwise latin1 (byte -> U+00XX) */
export function bytesToText(b: Uint8Array): string {
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(b);
  } catch {
    let s = "";
    for (const x of b) s += String.fromCharCode(x);
    return s;
  }
}

const isHex2 = (s: string) => /^[0-9a-fA-F]{2}$/.test(s);

/**
 * Percent-decode to bytes (invalid %xx stays literal), optionally plus-as-space and Apache mod_log_config escapes
 * (`\\`, `\"`, `\xhh`), then bytesToText. Never throws.
 */
export function percentDecode(s: string, o: { plus?: boolean; apache?: boolean } = {}): string {
  const out: number[] = [];
  const enc = new TextEncoder();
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
      const ch = String.fromCodePoint(s.codePointAt(i)!);
      out.push(...enc.encode(ch));
      i += ch.length;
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

/** accepts `41 42`, `0x4142`, `\x41\x42`, `%41%42`, `41:42`; throws on odd length or non-hex */
export function hexDecode(s: string): string {
  const t = s.trim().replace(/^0x/i, "").replace(/\\x|%|[\s:,]/gi, "");
  if (!/^[0-9a-fA-F]*$/.test(t) || t.length % 2) throw new Error("not valid hex");
  return bytesToText(Uint8Array.from(t.match(/../g) ?? [], (h) => parseInt(h, 16)));
}
