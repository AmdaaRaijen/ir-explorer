import { describe, expect, it } from "vitest";
import { base64Decode, decodeLoggedUrl, hexDecode, percentDecode, urlBase64Parts, urlDecode } from "../src/decode.js";

describe("urlDecode", () => {
  it("decodes percent escapes and plus-as-space", () => expect(urlDecode("a+b%2Bc%20d%C3%A9")).toBe("a b+c dé"));
  it("keeps invalid escapes literal", () => expect(urlDecode("%zz%")).toBe("%zz%"));
  it("lone invalid byte falls back to latin1", () => expect(urlDecode("/x%a5")).toBe("/x¥"));
  it("valid UTF-8 mixed with an invalid byte: per sequence", () => {
    expect(urlDecode("%c3%a9%a5")).toBe("é¥");
    expect(urlDecode("/caf%c3%a9%ff/%e2%82%ac")).toBe("/caféÿ/€");
  });
  it("decodes per sequence: truncated, overlong, surrogate and out-of-range sequences become latin1 bytes", () => {
    expect(urlDecode("%c3")).toBe("Ã");
    expect(urlDecode("%e2%82")).toBe("â");
    expect(urlDecode("%c0%af")).toBe("À¯");
    expect(urlDecode("%ed%a0%80")).toBe("í ");
    expect(urlDecode("%f4%90%80%80")).toBe("ô");
    expect(urlDecode("%f0%9f%98%80")).toBe("😀");
    expect(urlDecode("%c3%28")).toBe("Ã(");
  });
  it("never returns U+FFFD", () => expect(urlDecode("%ff%fe%00")).not.toContain("�"));
});

describe("decodeLoggedUrl (apache escapes)", () => {
  it("unescapes backslash, quote and \\xhh", () => {
    expect(decodeLoggedUrl(String.raw`/a\"b\\c\x41`)).toBe(String.raw`/a"b\cA`);
  });
  it("an escaped backslash followed by x41 stays literal", () => {
    expect(decodeLoggedUrl(String.raw`\\x41`)).toBe(String.raw`\x41`);
  });
  it("plain percentDecode does not touch backslash escapes", () => {
    expect(percentDecode(String.raw`\x41`)).toBe(String.raw`\x41`);
  });
});

describe("base64Decode", () => {
  it("decodes standard, url-safe and unpadded input", () => {
    expect(base64Decode("aGVsbG8=")).toBe("hello");
    expect(base64Decode("aGVsbG8")).toBe("hello");
    expect(base64Decode("Pz8_")).toBe("???");
    expect(base64Decode("aGVs\nbG8=")).toBe("hello");
  });
  it("decodes UTF-8", () => expect(base64Decode("w6k=")).toBe("é"));
  it("throws on garbage", () => {
    expect(() => base64Decode("a$b")).toThrow();
    expect(() => base64Decode("a")).toThrow();
  });
});

describe("hexDecode", () => {
  it("accepts common notations", () => {
    for (const s of ["4142", "41 42", "0x4142", String.raw`\x41\x42`, "%41%42", "41:42"]) expect(hexDecode(s)).toBe("AB");
  });
  it("throws on odd length or non-hex", () => {
    expect(() => hexDecode("414")).toThrow();
    expect(() => hexDecode("zz")).toThrow();
  });
});

describe("urlBase64Parts", () => {
  const b64 = (s: string) => Buffer.from(s).toString("base64");
  it("decodes base64 path segments and query values that hold text", () => {
    expect(urlBase64Parts(`/api/export/txt/${b64("file:///etc/hosts")}`)).toBe("file:///etc/hosts");
    expect(urlBase64Parts(`/x/${encodeURIComponent(b64("php://filter/convert.base64-encode/resource=/var/www/.env"))}?u=${b64("http://169.254.169.254/")}`))
      .toBe("php://filter/convert.base64-encode/resource=/var/www/.env | http://169.254.169.254/");
  });
  it("ignores ids, hashes, words and binary", () => {
    expect(urlBase64Parts("/api/user/avatar/3a9d7c21-5b8e-4f60-a2d4-91e0c6b7f835")).toBeNull();
    expect(urlBase64Parts("/api/report/detail/c4a1e92b07d35f68a0b9e1d2f7c84a63")).toBeNull();
    expect(urlBase64Parts(`/img/${Buffer.from([0, 1, 2, 250, 251, 252, 3, 4, 5, 6, 7, 8]).toString("base64")}`)).toBeNull();
    expect(urlBase64Parts("/")).toBeNull();
  });
});
