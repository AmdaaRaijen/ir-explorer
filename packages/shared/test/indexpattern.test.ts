import { describe, expect, it } from "vitest";
import { defaultCols, indexSuggestions, matchIndex } from "../src/indexpattern";

const DS = ["apache.access", "apache.access.unparsed", "apache.error", "apache.error.unparsed", "auditd.log", "system.auth", "system.syslog"];

describe("index patterns", () => {
  it("matchIndex: * and empty match all, * is a wildcard, commas are OR, dots are literal", () => {
    expect(DS.every((d) => matchIndex("", d) && matchIndex("*", d))).toBe(true);
    expect(DS.filter((d) => matchIndex("apache.access*", d))).toEqual(["apache.access", "apache.access.unparsed"]);
    expect(DS.filter((d) => matchIndex("system.*,auditd.log", d))).toEqual(["auditd.log", "system.auth", "system.syslog"]);
    expect(matchIndex("apacheXaccess", "apache.access")).toBe(false);
    expect(matchIndex("apache.access", "apache.access.unparsed")).toBe(false); // no wildcard, exact
  });

  it("suggestions: all, each source with several families, each family with its .unparsed", () =>
    expect(indexSuggestions(DS)).toEqual(["*", "apache.*", "system.*", "apache.access*", "apache.error*", "auditd.log*", "system.auth*", "system.syslog*"]));

  it("default columns follow the family; mixed families get dataset + message", () => {
    expect(defaultCols("apache.access*", DS)).toContain("url.decoded");
    expect(defaultCols("apache.error*", DS)).toEqual(["log.level", "source.ip", "ir.code.symbol", "message"]);
    expect(defaultCols("system.*", DS)).toEqual(defaultCols("system.auth", DS)); // auth + syslog share their columns
    expect(defaultCols("system.auth", DS)).toContain("event.outcome");
    expect(defaultCols("auditd.log", DS)[0]).toBe("event.action");
    expect(defaultCols("auditd.log", DS)).toContain("process.command_line");
    expect(defaultCols("laravel.log*,codeigniter.log*", ["laravel.log", "laravel.log.unparsed", "codeigniter.log"])).toEqual(["log.level", "ir.code.symbol", "message"]);
    expect(defaultCols("*", DS)).toEqual(["event.dataset", "message"]);
    expect(defaultCols("nothing*", DS)).toEqual(["event.dataset", "message"]);
    const MORE = [...DS, "mysql.error", "postgresql.log", "oracle.listener", "oracle.audit", "oracle.alert", "oracle.sql_export", "java.logback", "app.log", "sangfor.alert", "wazuh.alert", "sophos.edr", "system.login", "system.package", "other.ntp", "other.tuned", "anti_agentic.detection", "anti_agentic.detection.unparsed", "akamai.siem", "aws.waf", "kubernetes.audit", "dynatrace.log", "cortex.xdr"];
    expect(defaultCols("mysql.error*", MORE)[0]).toBe("log.level"); // not the apache/nginx .error columns
    expect(defaultCols("postgresql.log*", MORE)).toContain("service.name");
    expect(defaultCols("system.login", MORE)).toEqual(defaultCols("system.auth", MORE));
    expect(defaultCols("system.package", MORE)).toContain("package.name");
    expect(defaultCols("other.*", MORE)).toEqual(["event.dataset", "log.level", "process.name", "message"]);
    expect(defaultCols("anti_agentic.detection*", MORE)).toContain("anti_agentic.actor_class");
    expect(defaultCols("akamai.siem*", MORE)).toContain("source.geo.country_iso_code");
    expect(defaultCols("aws.waf*", MORE)).toContain("rule.id");
    expect(defaultCols("kubernetes.audit*", MORE)).toContain("kubernetes.resource");
    expect(defaultCols("dynatrace.log*", MORE)).toContain("device.id");
    expect(defaultCols("cortex.xdr*", MORE)).toContain("extra.action_process_image_command_line");
    expect(defaultCols("oracle.listener*", MORE)).toContain("source.ip");
    expect(defaultCols("oracle.audit*", MORE)).toContain("extra.privilege");
    expect(defaultCols("oracle.alert*", MORE)).toContain("rule.id");
    expect(defaultCols("oracle.sql_export*", MORE)).toContain("rule.id");
    expect(defaultCols("java.logback*", MORE)).toContain("source.ip");
    expect(defaultCols("app.log*", MORE)).toContain("service.name");
    expect(defaultCols("sangfor.alert*", MORE)).toContain("threat.technique.id");
    expect(defaultCols("wazuh.alert*", MORE)).toContain("process.command_line");
    expect(defaultCols("sophos.edr*", MORE)).toContain("threat.technique.id");
  });
});
