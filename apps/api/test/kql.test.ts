import { describe, expect, it } from "vitest";
import { ALIASES, FIELDS, KqlError, compileKql, parseIso } from "../src/kql.js";

const c = (q: string) => compileKql(q);
const err = (q: string) => {
  try {
    compileKql(q);
  } catch (e) {
    expect(e).toBeInstanceOf(KqlError);
    return e as KqlError;
  }
  throw new Error(`expected an error for: ${q}`);
};

describe("kql basics", () => {
  it("empty query = no filter", () => {
    expect(c("")).toEqual({ where: "TRUE", params: [] });
    expect(c("   ")).toEqual({ where: "TRUE", params: [] });
  });

  it("bare term and bare phrase search message", () => {
    expect(c("select")).toEqual({ where: `COALESCE(message ILIKE ? ESCAPE '\\', false)`, params: ["%select%"] });
    expect(c(`"union select"`).params).toEqual(["%union select%"]);
  });

  it("text equality is case-insensitive; quoted phrase is literal", () => {
    expect(c("method:get")).toEqual({ where: `COALESCE(lower("http.request.method") = lower(?), false)`, params: ["get"] });
    expect(c(`url:"/a b*c"`).params).toEqual(["/a b*c"]);
  });

  it("field:* is IS NOT NULL and NOT field:* negates it", () => {
    expect(c("user.name:*").where).toBe(`("user.name" IS NOT NULL)`);
    expect(c("NOT user.name:*").where).toBe(`(NOT ("user.name" IS NOT NULL))`);
  });

  it("wildcards become ILIKE with % and _ escaped", () => {
    const r = c("message:*50%_x*");
    expect(r.where).toContain("ILIKE ? ESCAPE");
    expect(r.params).toEqual(["%50\\%\\_x%"]);
    expect(c("path:/shop/*.php").params).toEqual(["/shop/%.php"]);
    expect(c(`50%_`).params).toEqual(["%50\\%\\_%"]);
    expect(c(`"a\\b"`).params).toEqual(["%a\\\\b%"]);
  });

  it("numeric equality and comparisons cast the value", () => {
    expect(c("status:404")).toEqual({ where: `COALESCE("http.response.status_code" = CAST(? AS BIGINT), false)`, params: ["404"] });
    expect(c("status >= 400").where).toContain(`>= CAST(? AS BIGINT)`);
    expect(c("status>=400 AND status<500").params).toEqual(["400", "500"]);
    for (const op of [">", "<", "<=", ">="]) expect(c(`http.response.body.bytes ${op} 10`).where).toContain(`${op} CAST`);
  });

  it("timestamp comparisons take ISO values", () => {
    const r = c("@timestamp >= 2026-01-01T00:00:00Z AND @timestamp < 2026-01-02");
    expect(r.params).toEqual(["2026-01-01T00:00:00.000Z", "2026-01-02T00:00:00.000Z"]);
    expect(r.where).toContain(`"@timestamp" >= CAST(? AS TIMESTAMPTZ)`);
  });

  it("every alias maps to its column", () => {
    for (const [alias, col] of Object.entries(ALIASES)) {
      const v = FIELDS[col] === "int" || FIELDS[col] === "bigint" ? "1" : "x";
      expect(c(`${alias}:${v}`).where).toContain(`"${col}"`);
      expect(c(`${alias.toUpperCase()}:${v}`).where).toContain(`"${col}"`);
    }
  });

  it("AND / OR / NOT are case-insensitive", () => {
    expect(c("a and b").where).toBe(c("a AND b").where);
    expect(c("a Or b").where).toBe(c("a OR b").where);
    expect(c("not a").where).toBe(c("NOT a").where);
  });
});

describe("kql precedence", () => {
  const m = `COALESCE(message ILIKE ? ESCAPE '\\', false)`;
  it("AND binds tighter than OR", () => {
    expect(c("a OR b AND c")).toEqual({ where: `(${m} OR (${m} AND ${m}))`, params: ["%a%", "%b%", "%c%"] });
    expect(c("a AND b OR c").where).toBe(`((${m} AND ${m}) OR ${m})`);
  });
  it("parentheses override", () => expect(c("(a OR b) AND c").where).toBe(`((${m} OR ${m}) AND ${m})`));
  it("implicit AND between adjacent terms", () => {
    expect(c("a b").where).toBe(c("a AND b").where);
    expect(c("status:200 ip:192.0.2.1 NOT method:post").where).toBe(c("status:200 AND ip:192.0.2.1 AND NOT method:post").where);
  });
  it("NOT with parentheses and double NOT", () => {
    expect(c("NOT (a OR b)").where).toBe(`(NOT (${m} OR ${m}))`);
    expect(c("NOT NOT a").where).toBe(`(NOT (NOT ${m}))`);
    expect(c("a AND NOT b").where).toBe(`(${m} AND (NOT ${m}))`);
  });
  it("NOT field:value does not exclude rows where the field is NULL (COALESCE inside)", () =>
    expect(c("NOT status:200").where).toBe(`(NOT COALESCE("http.response.status_code" = CAST(? AS BIGINT), false))`));
});

describe("kql field groups field:( ... )", () => {
  const ip = `COALESCE(lower("source.ip") = lower(?), false)`;
  it("OR / AND / NOT / nested parens inside apply to the field", () => {
    expect(c("source.ip: (10.10.10.1 OR 10.10.10.2 OR 10.10.10.3)")).toEqual({ where: `((${ip} OR ${ip}) OR ${ip})`, params: ["10.10.10.1", "10.10.10.2", "10.10.10.3"] });
    expect(c("ip:(a or b)").where).toBe(c("ip:a OR ip:b").where);
    expect(c("ip:(a and not b)").where).toBe(c("ip:a AND NOT ip:b").where);
    expect(c(`ip:(a OR (b AND "c d"))`)).toEqual(c(`ip:a OR (ip:b AND ip:"c d")`));
    expect(c("status:(200 OR 404) AND method:get").where).toBe(c("(status:200 OR status:404) AND method:get").where);
    expect(c("NOT ip:(a OR b)").where).toBe(c("NOT (ip:a OR ip:b)").where);
  });
  it("wildcards, :* and values containing ':' stay values", () => {
    expect(c("ip:(10.* OR ::1)").params).toEqual(["10.%", "::1"]);
    expect(c("url:(http://x/a OR *)")).toEqual({ where: `(COALESCE(lower("url.decoded") = lower(?), false) OR ("url.decoded" IS NOT NULL))`, params: ["http://x/a"] });
  });
  it("errors: empty group, missing ), keyword as value, bad value for the field, comparison with a group", () => {
    expect(err("ip:()").position).toBe(4);
    expect(err("ip:(a OR b").message).toContain(")");
    expect(err("ip:(a OR)").position).toBe(8);
    expect(err("status:(200 OR abc)").position).toBe(15);
    expect(err("nope:(a OR b)").position).toBe(0);
    err("status >= (1 OR 2)");
  });
});

describe("kql errors carry positions", () => {
  it("unknown field", () => {
    const e = err("status:200 AND nope:1");
    expect(e.message).toContain("unknown field");
    expect(e.position).toBe(15);
  });
  it("non-numeric value on a numeric field", () => {
    const e = err("status:abc");
    expect(e.position).toBe(7);
    err("status:20*");
    err("status >= x");
  });
  it("comparison on a text field", () => expect(err("ip > 3").position).toBe(5));
  it("bad timestamp", () => expect(err("@timestamp >= yesterday").position).toBe(14));
  it("equality on a timestamp", () => err("@timestamp:2026-01-01"));
  it("syntax errors", () => {
    expect(err(`a "unterminated`).position).toBe(2);
    expect(err("(a OR b").message).toContain(")");
    expect(err("a )").position).toBe(2);
    expect(err("a AND").message).toContain("end");
    expect(err("status:").message).toContain("value");
    expect(err("OR a").position).toBe(0);
    expect(err("a OR OR b").position).toBe(5);
  });
  it("limits", () => {
    err("a".repeat(2001));
    err("(".repeat(100) + "a" + ")".repeat(100));
  });
});

describe("kql injection attempts never reach the SQL text", () => {
  const evil = [
    `ua:"x' OR 1=1 --"`,
    `message:"'; DROP TABLE events; --"`,
    `url:x') OR ('1'='1`,
    `"x' OR 1=1 --"`,
    `1=1) OR (1=1`,
    `ip:\\"; select 1`,
  ];
  for (const q of evil) {
    it(q, () => {
      let r;
      try {
        r = c(q);
      } catch (e) {
        expect(e).toBeInstanceOf(KqlError);
        return;
      }
      expect(r.where).not.toMatch(/DROP|1=1|OR 1|select/i);
      expect(r.where.replace(/\?/g, "").replace(/"[a-z@._]+"/g, "")).not.toContain("'x");
    });
  }

  it("field names come only from the whitelist", () => {
    for (const q of [`message) OR (1=1:x`, `"message":x`, `x" OR "1"="1:5`, `__proto__:x`, `constructor:x`, `toString:1`, `id;drop:x`, `message ) :x`]) {
      expect(() => c(q), q).toThrow(KqlError);
    }
    expect(err("nope:1").position).toBe(0);
  });
});

describe("parseIso", () => {
  it("accepts ISO forms, zone-less means UTC", () => {
    expect(parseIso("2026-01-01")).toBe("2026-01-01T00:00:00.000Z");
    expect(parseIso("2026-01-01T07:00:00+07:00")).toBe("2026-01-01T00:00:00.000Z");
    expect(parseIso("2026-01-01 07:00")).toBe("2026-01-01T07:00:00.000Z");
    expect(parseIso("2026-01-01T00:00:00Z")).toBe("2026-01-01T00:00:00.000Z");
  });
  it("rejects anything else", () => {
    for (const v of ["yesterday", "1", "2026-13-45", "2026-01-01; DROP"]) expect(parseIso(v)).toBeUndefined();
  });
});
