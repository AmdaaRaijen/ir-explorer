import { describe, expect, it } from "vitest";
import { base64Decode, decodeLoggedUrl, hexDecode, percentDecode, urlDecode } from "../src/decode.js";

describe("urlDecode", () => {
  it("decodes percent escapes and plus-as-space", () => expect(urlDecode("a+b%2Bc%20d%C3%A9")).toBe("a b+c dé"));
  it("keeps invalid escapes literal", () => expect(urlDecode("%zz%")).toBe("%zz%"));
  it("lone invalid byte falls back to latin1", () => expect(urlDecode("/x%a5")).toBe("/x¥"));
  it("valid UTF-8 mixed with an invalid byte: whole string as latin1", () => expect(urlDecode("%c3%a9%a5")).toBe("Ã©¥"));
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
