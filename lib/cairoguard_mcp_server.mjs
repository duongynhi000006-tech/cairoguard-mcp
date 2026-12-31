/**
 * CairoGuard-MCP v1.0.0 -- Loopback Streamable-HTTP (2025-03-26) MCP JSON-RPC 2.0 Server
 * Pure Node.js (>= 22) stdlib, zero external dependencies, MIT license.
 *
 * Exposes 3 deterministic Starknet / Cairo 2.x security tools:
 *   1. audit_cairo_contract  -- Run all 16 CG-01..CG-16 rules on Cairo 2.x source
 *   2. generate_cairo_sarif  -- Emit SARIF 2.1.0 report for GitHub Code Scanning / CI
 *   3. list_cairoguard_rules -- Return full machine-readable CG-01..CG-16 rule catalog
 */

import http from "node:http";
import {
  ANALYZER_VERSION,
  CAIROGUARD_RULES,
  analyzeCairoSource,
  toSarif210,
} from "./cairo_static_analyzer.mjs";

export const MCP_PROTOCOL_VERSION = "2025-03-26";
export const MAX_REQUEST_BYTES = 131072; // 128 KB hard cap

export const MCP_TOOLS = Object.freeze([
  {
    name: "audit_cairo_contract",
    description:
      "Run deterministic static security analysis (16 Cairo 2.x / Starknet rules CG-01..CG-16) on Cairo contract source code.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["source"],
      properties: {
        source: { type: "string", minLength: 1, maxLength: 100000, description: "Cairo 2.x source code to audit" },
        filename: { type: "string", maxLength: 120, description: "Optional virtual filename for line references" },
      },
    },
  },
  {
    name: "generate_cairo_sarif",
    description:
      "Analyze Cairo 2.x / Starknet source code and emit a SARIF 2.1.0 JSON report compatible with GitHub Code Scanning.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["source"],
      properties: {
        source: { type: "string", minLength: 1, maxLength: 100000, description: "Cairo 2.x source code to audit" },
        filename: { type: "string", maxLength: 120, description: "Optional virtual filename for SARIF locations" },
      },
    },
  },
  {
    name: "list_cairoguard_rules",
    description: "List all 16 CairoGuard-MCP Starknet / Cairo 2.x security rules with severity, CWE, and remediation.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {},
    },
  },
]);

export function handleMcpJsonRpc(payload) {
  if (!payload || typeof payload !== "object" || payload.jsonrpc !== "2.0" || typeof payload.method !== "string") {
    return {
      jsonrpc: "2.0",
      id: payload && payload.id !== undefined ? payload.id : null,
      error: { code: -32600, message: "Invalid JSON-RPC 2.0 request" },
    };
  }
  const id = payload.id ?? null;

  if (payload.method === "initialize") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: MCP_PROTOCOL_VERSION,
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: "cairoguard-mcp", version: ANALYZER_VERSION },
      },
    };
  }

  if (payload.method === "notifications/initialized" || payload.method === "ping") {
    return { jsonrpc: "2.0", id, result: {} };
  }

  if (payload.method === "tools/list") {
    return { jsonrpc: "2.0", id, result: { tools: MCP_TOOLS } };
  }

  if (payload.method === "tools/call") {
    const params = payload.params && typeof payload.params === "object" ? payload.params : {};
    const toolName = params.name;
    const args = params.arguments && typeof params.arguments === "object" ? params.arguments : {};

    try {
      if (toolName === "list_cairoguard_rules") {
        const data = { version: ANALYZER_VERSION, rules_count: CAIROGUARD_RULES.length, rules: CAIROGUARD_RULES };
        return {
          jsonrpc: "2.0",
          id,
          result: { content: [{ type: "text", text: JSON.stringify(data) }], structuredContent: data },
        };
      }
      if (toolName === "audit_cairo_contract") {
        if (typeof args.source !== "string" || !args.source.trim()) {
          return { jsonrpc: "2.0", id, error: { code: -32602, message: "Missing non-empty 'source' string" } };
        }
        const filename = typeof args.filename === "string" && args.filename.trim() ? args.filename.trim().slice(0, 120) : "contract.cairo";
        const audit = analyzeCairoSource(args.source, { filename });
        return {
          jsonrpc: "2.0",
          id,
          result: { content: [{ type: "text", text: JSON.stringify(audit) }], structuredContent: audit },
        };
      }
      if (toolName === "generate_cairo_sarif") {
        if (typeof args.source !== "string" || !args.source.trim()) {
          return { jsonrpc: "2.0", id, error: { code: -32602, message: "Missing non-empty 'source' string" } };
        }
        const filename = typeof args.filename === "string" && args.filename.trim() ? args.filename.trim().slice(0, 120) : "contract.cairo";
        const sarif = toSarif210(analyzeCairoSource(args.source, { filename }));
        return {
          jsonrpc: "2.0",
          id,
          result: { content: [{ type: "text", text: JSON.stringify(sarif) }], structuredContent: sarif },
        };
      }
      return { jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown tool: ${String(toolName)}` } };
    } catch (err) {
      return { jsonrpc: "2.0", id, error: { code: -32603, message: err && err.message ? err.message : "Tool execution error" } };
    }
  }

  return { jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${payload.method}` } };
}

const SECURITY_HEADERS = Object.freeze({
  "content-type": "application/json; charset=utf-8",
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "referrer-policy": "no-referrer",
  "cache-control": "no-store",
});

export function createCairoGuardHttpServer() {
  return http.createServer((req, res) => {
    const urlPath = (req.url || "/").split("?")[0];
    if (req.method === "GET" && urlPath === "/health") {
      res.writeHead(200, SECURITY_HEADERS);
      res.end(JSON.stringify({ ok: true, server: "cairoguard-mcp", version: ANALYZER_VERSION, rules: CAIROGUARD_RULES.length }));
      return;
    }
    if (urlPath !== "/mcp") {
      res.writeHead(404, SECURITY_HEADERS);
      res.end(JSON.stringify({ error: "NOT_FOUND" }));
      return;
    }
    if (req.method !== "POST") {
      res.writeHead(405, { ...SECURITY_HEADERS, allow: "POST" });
      res.end(JSON.stringify({ error: "METHOD_NOT_ALLOWED" }));
      return;
    }
    const chunks = [];
    let total = 0;
    let exceeded = false;
    req.on("data", (chunk) => {
      total += chunk.length;
      if (total > MAX_REQUEST_BYTES) {
        exceeded = true;
        res.writeHead(413, SECURITY_HEADERS);
        res.end(JSON.stringify({ error: "PAYLOAD_TOO_LARGE", max_bytes: MAX_REQUEST_BYTES }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (exceeded) return;
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        const resp = handleMcpJsonRpc(parsed);
        res.writeHead(200, SECURITY_HEADERS);
        res.end(JSON.stringify(resp));
      } catch (_e) {
        res.writeHead(400, SECURITY_HEADERS);
        res.end(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }));
      }
    });
  });
}
