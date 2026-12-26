import { describe, expect, it } from "vitest";
import { parseMermaid } from "../src/mermaid";

describe("zero-dependency Mermaid parser & layout", () => {
  it("parses flowchart TD with quoted labels, <br/>, escaped backslashes, branching, and pulls secondary entry roots closer", () => {
    const src = `
      flowchart TD
        A["Recon external (Nov 2026)<br/>Nmap, probe phpinfo"] --> B["Path traversal<br/>from 198.51.100.29"]
        A2["Initial logon<br/>via sqlservr"] --> C
        B --> C["Initial Access<br/>T1190 on WEB01"]
        C --> D["Webshell at D:\\\\App\\\\portal<br/>cmd.aspx"]
        D --> E["Exec as SYSTEM"]
        E --> F["EDR cleaned webshell"]
        E --> G["Tool transfer: curl.exe"]
        E --> H["Lateral movement to DB01"]
        H --> I["Credential dump T1003"]
    `;
    const out = parseMermaid(src);
    expect(out?.kind).toBe("flowchart");
    if (!out || out.kind !== "flowchart") return;

    expect(out.nodes.length).toBe(10);
    expect(out.edges.length).toBe(9);
    const d = out.nodes.find((n) => n.id === "D")!;
    expect(d.lines.join("\n")).toContain("D:\\App\\portal");
    expect(d.lines.length).toBeGreaterThanOrEqual(2);

    // A2 has no parents and points to C (layer 2), so A2 is pulled down to layer 1 beside B
    const a2 = out.nodes.find((n) => n.id === "A2")!;
    const c = out.nodes.find((n) => n.id === "C")!;
    expect(c.layer).toBe(2);
    expect(a2.layer).toBe(1);
    expect(out.width).toBeGreaterThan(300);
    expect(out.height).toBeGreaterThan(300);
    expect(out.edges.every((e) => e.path.startsWith("M "))).toBe(true);
  });

  it("supports LR direction, shapes, edge labels, subgraphs, and cycles without infinite loops", () => {
    const src = `
      graph LR
        subgraph DMZ["Web Tier"]
          U([Attacker]) -->|HTTP POST| W{WAF}
        end
        W -.->|Bypass| S[(Database)]
        S ==> U
    `;
    const out = parseMermaid(src);
    expect(out?.kind).toBe("flowchart");
    if (!out || out.kind !== "flowchart") return;
    expect(out.dir).toBe("LR");
    expect(out.nodes.find((n) => n.id === "U")?.shape).toBe("stadium");
    expect(out.nodes.find((n) => n.id === "W")?.shape).toBe("diamond");
    expect(out.nodes.find((n) => n.id === "S")?.shape).toBe("cylinder");
    expect(out.edges.map((e) => [e.style, e.label])).toEqual([
      ["solid", "HTTP POST"],
      ["dashed", "Bypass"],
      ["thick", undefined],
    ]);
    expect(out.subgraphs).toHaveLength(1);
    expect(out.subgraphs[0].title).toBe("Web Tier");
  });

  it("parses sequenceDiagram and returns null for unsupported diagram types", () => {
    const seq = parseMermaid(`
      sequenceDiagram
        participant A as Attacker
        participant W as WebServer
        A->>W: POST /upload.php
        W-->>A: 200 OK
    `);
    expect(seq?.kind).toBe("sequence");
    if (seq?.kind === "sequence") {
      expect(seq.participants).toHaveLength(2);
      expect(seq.messages).toHaveLength(2);
      expect(seq.messages[1].dashed).toBe(true);
    }
    expect(parseMermaid("gantt\n  title Demo")).toBeNull();
  });
});
