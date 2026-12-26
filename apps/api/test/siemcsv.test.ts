import { mkdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { incidentDb, rows } from "../src/db.js";
import { idle } from "../src/import.js";
import { parseKibanaTs, sniffSiemCsv } from "../src/siemcsv.js";
import { buildApp } from "../src/server.js";
import { useTmp } from "./helpers.js";

const t = useTmp();

describe("Sangfor & Wazuh Kibana CSV parsers", () => {
  it("parses Kibana @timestamp and Grafana Time strings", () => {
    expect(parseKibanaTs("Dec 26, 2026 @ 07:03:50.523", "+07:00")).toBe("2026-12-26T07:03:50.523+07:00");
    expect(parseKibanaTs("2026-12-26 07:09:15.675", "+07:00")).toBe("2026-12-26T07:09:15.675+07:00");
  });

  it("sniffs and imports Sangfor alerts/incidents and Wazuh Windows JSON + Sysmon/Security text rows", async () => {
    const root = path.join(t.dir, "DB01_siem");
    mkdirSync(root, { recursive: true });

    const sangforFile = path.join(root, "sangfor-alerts.csv");
    const sAlert = JSON.stringify({
      uuId: "alert-001",
      name: "Exec_34a (T1059) suspicious command",
      firstTime: 1798242438,
      lastTime: 1798242440,
      severity: 70,
      confidence: 80,
      alertRuleId: "08021204999999",
      attackState: 3,
      threatClassDesc: "Suspicious Endpoint Behavior",
      threatTypeDesc: "Execution",
      threatSubTypeDesc: "Command Line",
      devUidDesc: ["EDR-Test"],
      attckTechnique: [],
      srcIp: ["198.51.100.10"],
      srcPort: [54321],
      dstIp: ["192.0.2.30"],
      dstPort: [3389],
      hostIp: "192.0.2.30",
      gptResultDescription: "Malware Infection",
      description: "Detected command execution",
    });
    const sInc = JSON.stringify({
      uuId: "incident-002",
      name: "Sudden threats (SSH scan)",
      startTime: 1798233123,
      endTime: 1798233508,
      incidentSeverity: 4,
      hostIp: "192.0.2.29",
      riskTag: ["SSH Scan"],
      dataSource: ["NDR"],
      gptResultDescription: "Endpoint Compromise",
      description: "Host scanned SSH",
    });
    const qCsv = (s: string) => `"${s.replace(/"/g, '""')}"`;
    writeFileSync(
      sangforFile,
      [
        `"@timestamp","event.original"`,
        `${qCsv("Dec 26, 2026 @ 07:03:50.523")},${qCsv(`2026-12-26T08:03:29Z custom_dataopen app: ${sAlert}`)}`,
        `${qCsv("Dec 26, 2026 @ 05:51:27.000")},${qCsv(`2026-12-26T05:51:27Z custom_dataopen app: ${sInc}`)}`,
      ].join("\n") + "\n",
    );

    const wazuhFile = path.join(root, "wazuh-events.csv");
    const winJson = JSON.stringify({
      win: {
        system: {
          providerName: "Microsoft-Windows-Sysmon",
          eventID: "1",
          systemTime: "2026-12-25T23:52:33.119Z",
          channel: "Microsoft-Windows-Sysmon/Operational",
          computer: "DB01.example.test",
          severityValue: "INFORMATION",
          message: "Process Create",
        },
        eventdata: {
          utcTime: "2026-12-25 23:52:33.119",
          processId: "5924",
          image: "C:\\\\Windows\\\\System32\\\\cmd.exe",
          commandLine: "cmd.exe /c whoami",
          user: "EXAMPLE\\\\svc_db",
          hashes: "MD5=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA,SHA256=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
          parentImage: "C:\\\\Windows\\\\System32\\\\services.exe",
        },
      },
    });
    const sysmonTxt = [
      "\"Process Create:",
      "RuleName: T1059",
      "UtcTime: 2026-12-25 23:52:19.006",
      "ProcessId: 12764",
      "Image: C:\\Windows\\System32\\powershell.exe",
      "CommandLine: powershell.exe -enc AAAA",
      "User: NT AUTHORITY\\SYSTEM",
      "Hashes: MD5=11111111111111111111111111111111,SHA256=2222222222222222222222222222222222222222222222222222222222222222",
      "ParentImage: C:\\Windows\\System32\\cmd.exe\"",
    ].join("\n");
    const logonTxt = [
      "\"An account was successfully logged on.",
      "",
      "Subject:",
      "\tAccount Name:\t\tDB01$",
      "\tAccount Domain:\t\tEXAMPLE",
      "",
      "Logon Information:",
      "\tLogon Type:\t\t3",
      "",
      "New Logon:",
      "\tAccount Name:\t\tadmin_test",
      "\tAccount Domain:\t\tEXAMPLE",
      "",
      "Network Information:",
      "\tSource Network Address:\t203.0.113.88",
      "\tSource Port:\t\t51234\"",
    ].join("\n");
    const netTxt = [
      "\"Network connection detected:",
      "RuleName: -",
      "UtcTime: 2026-12-25 23:52:15.000",
      "ProcessId: 400",
      "Image: C:\\Windows\\System32\\curl.exe",
      "User: EXAMPLE\\svc_web",
      "Protocol: tcp",
      "SourceIp: 192.0.2.29",
      "SourceHostname: WEB01.example.test",
      "SourcePort: 50001",
      "DestinationIp: 198.51.100.99",
      "DestinationPort: 443\"",
    ].join("\n");
    const crtTxt = [
      "\"CreateRemoteThread detected:",
      "RuleName: -",
      "UtcTime: 2026-12-25 23:52:16.000",
      "SourceProcessId: 900",
      "SourceImage: C:\\Temp\\loader.exe",
      "TargetProcessId: 756",
      "TargetImage: C:\\Windows\\System32\\lsass.exe\"",
    ].join("\n");
    const failLogonTxt = [
      "\"An account failed to log on.",
      "",
      "Account For Which Logon Failed:",
      "\tAccount Name:\t\tbaduser",
      "\tAccount Domain:\t\tEXAMPLE",
      "",
      "Failure Information:",
      "\tFailure Reason:\t\tUnknown user name or bad password.",
      "",
      "Network Information:",
      "\tSource Network Address:\t198.51.100.77\"",
    ].join("\n");
    writeFileSync(
      wazuhFile,
      [
        `"Time","data.win.system.systemTime","agent.ip","agent.name","data.win.system.message","full_log","_index"`,
        `${qCsv("2026-12-26 06:52:35.069")},${qCsv("2026-12-25T23:52:33.119Z")},"192.0.2.30","DB01",${qCsv("Process Create")},${qCsv(winJson)},${qCsv("wazuh-windows-2026.12.25")}`,
        `${qCsv("2026-12-26 06:52:20.077")},"","192.0.2.30","DB01",${qCsv(sysmonTxt)},"",${qCsv("wazuh-alerts-4.x-2026.12.25")}`,
        `${qCsv("2026-12-26 06:52:20.004")},"","192.0.2.30","DB01",${qCsv(logonTxt)},"",${qCsv("wazuh-alerts-4.x-2026.12.25")}`,
        `${qCsv("2026-12-26 06:52:15.000")},"","192.0.2.29","WEB01",${qCsv(netTxt)},"",${qCsv("wazuh-alerts-4.x-2026.12.25")}`,
        `${qCsv("2026-12-26 06:52:16.000")},"","192.0.2.29","WEB01",${qCsv(crtTxt)},"",${qCsv("wazuh-alerts-4.x-2026.12.25")}`,
        `${qCsv("2026-12-26 06:52:17.000")},"","192.0.2.29","WEB01",${qCsv(failLogonTxt)},"",${qCsv("wazuh-alerts-4.x-2026.12.25")}`,
      ].join("\n") + "\n",
    );

    const sophosFile = path.join(root, "sophos-edr.csv");
    const spRow = JSON.stringify({
      name: "Malware cleaned up: 'Exec_34b (T1059.001)' at 'C:\\Windows\\System32\\cmd.exe'",
      id: "sp-001",
      type: "Event::Endpoint::CoreClean",
      severity: "high",
      threat: "Exec_34b (T1059.001)",
      source_info: { ip: "192.0.2.83" },
      endpoint_id: "ep-uuid-1",
      endpoint_type: "server",
      core_remedy_items: { items: [{ type: "process", result: "SUCCESS", descriptor: "10512:999", processPath: "C:\\Windows\\System32\\cmd.exe" }] },
      group: "MALWARE",
      datastream: "event",
      dhost: "SRV01",
      rt: "2026-12-26T03:24:07.620Z",
      end: "2026-12-26T03:24:07.235Z",
      suser: "n/a",
    });
    writeFileSync(
      sophosFile,
      [
        `"@timestamp","message"`,
        `${qCsv("Dec 26, 2026 @ 10:24:07.620")},${qCsv(spRow)}`,
      ].join("\n") + "\n",
    );

    expect(await sniffSiemCsv(sangforFile)).toBe("sangfor");
    expect(await sniffSiemCsv(wazuhFile)).toBe("wazuh");
    expect(await sniffSiemCsv(sophosFile)).toBe("sophos");

    const app = buildApp();
    await app.inject({ method: "POST", url: "/api/incidents", payload: { name: "SiemCsvTest" } });
    const imp = await app.inject({ method: "POST", url: "/api/incidents/siemcsvtest/import", payload: { path: root, as: "DB01_siem" } });
    expect(imp.statusCode).toBe(202);
    await idle("siemcsvtest");

    const inc = await incidentDb("siemcsvtest");
    const ds = await rows<{ d: string; n: string }>(inc, `SELECT "event.dataset" AS d, count(*) AS n FROM events GROUP BY 1 ORDER BY 1`);
    expect(ds).toEqual([
      { d: "sangfor.alert", n: "2" },
      { d: "sophos.edr", n: "1" },
      { d: "wazuh.alert", n: "6" },
    ]);

    const sf = await rows<{ lvl: string; host: string; tech: string; ip: string; dip: string; dport: number; extra: string }>(
      inc,
      `SELECT "log.level" AS lvl, "host.hostname" AS host, "threat.technique.id" AS tech, "source.ip" AS ip, "destination.ip" AS dip, "destination.port" AS dport, extra FROM events WHERE "event.dataset" = 'sangfor.alert' ORDER BY line_no`,
    );
    expect(sf[0]).toMatchObject({ lvl: "high", host: "192.0.2.30", tech: "T1059", ip: "198.51.100.10", dip: "192.0.2.30", dport: 3389 });
    expect(JSON.parse(sf[0].extra)).toMatchObject({ gpt_description: "Malware Infection", record_type: "alert" });
    expect(sf[1]).toMatchObject({ lvl: "high", host: "192.0.2.29" });

    const wz = await rows<{ host: string; act: string; proc: string; cmd: string; user: string; ip: string; extra: string }>(
      inc,
      `SELECT "host.hostname" AS host, "event.action" AS act, "process.name" AS proc, "process.command_line" AS cmd, "user.name" AS user, "source.ip" AS ip, extra FROM events WHERE "event.dataset" = 'wazuh.alert' ORDER BY line_no`,
    );
    expect(wz[0]).toMatchObject({ host: "DB01", act: "process_create", proc: "cmd.exe", cmd: "cmd.exe /c whoami", user: "EXAMPLE\\svc_db" });
    expect(JSON.parse(wz[0].extra)).toMatchObject({ md5: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", agent_ip: "192.0.2.30", computer: "DB01.example.test" });
    expect(wz[1]).toMatchObject({ host: "DB01", act: "process_create", proc: "powershell.exe", cmd: "powershell.exe -enc AAAA", user: "NT AUTHORITY\\SYSTEM" });
    expect(wz[2]).toMatchObject({ host: "DB01", act: "logon", user: "admin_test", ip: "203.0.113.88" });
    expect(wz[3]).toMatchObject({ host: "WEB01", act: "network_connect", proc: "curl.exe", ip: "192.0.2.29" });
    expect(wz[4]).toMatchObject({ host: "WEB01", act: "create_remote_thread", proc: "loader.exe" });
    expect(wz[5]).toMatchObject({ host: "WEB01", act: "logon_failed", user: "baduser", ip: "198.51.100.77" });

    const sp = await rows<{ host: string; ip: string; tech: string; proc: string; pid: number; out: string; dev: string }>(
      inc,
      `SELECT "host.hostname" AS host, "source.ip" AS ip, "threat.technique.id" AS tech, "process.name" AS proc, "process.pid" AS pid, "event.outcome" AS out, "device.id" AS dev FROM events WHERE "event.dataset" = 'sophos.edr'`,
    );
    expect(sp).toEqual([{ host: "SRV01", ip: "192.0.2.83", tech: "T1059.001", proc: "cmd.exe", pid: 10512, out: "success", dev: "ep-uuid-1" }]);

    await app.close();
  });
});
