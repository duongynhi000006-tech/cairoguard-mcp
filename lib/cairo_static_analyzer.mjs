/**
 * CairoGuard-MCP v1.0.0 -- Deterministic Cairo 2.x / Starknet Static Security Analyzer
 * Pure Node.js (>= 22) stdlib, zero external dependencies, MIT license.
 *
 * Implements 16 high-precision Cairo 2.x / Starknet security detectors (CG-01..CG-16)
 * with comment-aware lexical stripping, exact 1-based line reporting, and SARIF 2.1.0 export.
 */

export const ANALYZER_VERSION = "1.0.0";

export const CAIROGUARD_RULES = Object.freeze([
  {
    id: "CG-01",
    severity: "CRITICAL",
    cwe: "CWE-284",
    title: "Unprotected replace_class_syscall Upgradeability",
    remediation: "Guard replace_class_syscall with ownable.assert_only_owner() or verified role-based access control.",
  },
  {
    id: "CG-02",
    severity: "CRITICAL",
    cwe: "CWE-345",
    title: "L1 Handler Missing from_address Verification",
    remediation: "Verify from_address against a stored trusted L1 bridge address inside every #[l1_handler] function.",
  },
  {
    id: "CG-03",
    severity: "CRITICAL",
    cwe: "CWE-287",
    title: "Account __execute__ Missing Zero-Caller Protocol Guard",
    remediation: "Assert get_caller_address().is_zero() in __execute__ so only the Starknet protocol invokes account execution.",
  },
  {
    id: "CG-04",
    severity: "HIGH",
    cwe: "CWE-841",
    title: "Reentrancy Risk: External Dispatcher Call Before Storage Write",
    remediation: "Follow Checks-Effects-Interactions: update all contract storage before invoking external Dispatchers.",
  },
  {
    id: "CG-05",
    severity: "HIGH",
    cwe: "CWE-284",
    title: "Unvalidated library_call_syscall Target Class Hash",
    remediation: "Restrict library_call_syscall to an immutable or governance-allowlisted class hash with caller authorization.",
  },
  {
    id: "CG-06",
    severity: "HIGH",
    cwe: "CWE-284",
    title: "Privileged Admin State Mutation Missing Caller Authorization",
    remediation: "Enforce caller authorization (assert_only_owner / accesscontrol / get_caller_address check) on privileged entrypoints.",
  },
  {
    id: "CG-07",
    severity: "HIGH",
    cwe: "CWE-190",
    title: "Unsafe felt252 Narrowing via try_into().unwrap()",
    remediation: "Validate value bounds or handle Option::None cleanly via match / expect_with explicit domain error instead of bare try_into().unwrap().",
  },
  {
    id: "CG-08",
    severity: "HIGH",
    cwe: "CWE-252",
    title: "Unchecked ERC20 transfer / transfer_from Return Value",
    remediation: "Assert the boolean result of IERC20Dispatcher::transfer and transfer_from so silent failures revert.",
  },
  {
    id: "CG-09",
    severity: "HIGH",
    cwe: "CWE-798",
    title: "Hardcoded Private Key or Secret Material in Cairo Source",
    remediation: "Never hardcode signing keys, private keys, or seed literals in contract source; manage signers off-chain.",
  },
  {
    id: "CG-10",
    severity: "MEDIUM",
    cwe: "CWE-20",
    title: "Missing Zero-Address Validation on ContractAddress Setter",
    remediation: "Validate target ContractAddress with assert(addr.is_non_zero(), 'ZERO_ADDRESS') before writing to storage.",
  },
  {
    id: "CG-11",
    severity: "MEDIUM",
    cwe: "CWE-330",
    title: "Weak On-Chain Entropy Using Sequencer Block Timestamp/Number",
    remediation: "Do not derive randomness or modulo outcomes from get_block_timestamp() or get_block_number(); use verifiable VRF.",
  },
  {
    id: "CG-12",
    severity: "MEDIUM",
    cwe: "CWE-400",
    title: "Unbounded Storage Loop Execution Step DoS",
    remediation: "Enforce an explicit pagination limit or MAX_BATCH constant on loops iterating over dynamic storage collections.",
  },
  {
    id: "CG-13",
    severity: "MEDIUM",
    cwe: "CWE-682",
    title: "Integer Precision Loss: Division Before Multiplication",
    remediation: "Perform multiplication before division (using u256 / mul_div helpers) to avoid truncation precision loss.",
  },
  {
    id: "CG-14",
    severity: "MEDIUM",
    cwe: "CWE-20",
    title: "Unvalidated send_message_to_l1_syscall L1 Recipient",
    remediation: "Assert to_address != 0 (or load from a governance-controlled L1 bridge storage slot) before sending L1 messages.",
  },
  {
    id: "CG-15",
    severity: "LOW",
    cwe: "CWE-778",
    title: "Privileged State Mutation Missing Event Emission",
    remediation: "Emit an indexed Cairo event via self.emit(...) on every critical ownership, upgrade, fee, or bridge update.",
  },
  {
    id: "CG-16",
    severity: "LOW",
    cwe: "CWE-477",
    title: "Deprecated #[external(v0)] Entrypoint Macro",
    remediation: "Migrate #[external(v0)] functions to explicit #[starknet::interface] traits implemented with #[abi(embed_v0)].",
  },
]);

const RULE_BY_ID = new Map(CAIROGUARD_RULES.map((r) => [r.id, r]));

const SEVERITY_PENALTY = Object.freeze({
  CRITICAL: 20,
  HIGH: 10,
  MEDIUM: 5,
  LOW: 2,
});

const SARIF_LEVEL = Object.freeze({
  CRITICAL: "error",
  HIGH: "error",
  MEDIUM: "warning",
  LOW: "note",
});

/**
 * Strip Cairo line/block comments while preserving exact newline structure for 1-based line accuracy.
 */
export function stripCairoCommentsPreserveLines(source) {
  const s = String(source ?? "").replace(/\r\n/g, "\n");
  let out = "";
  let i = 0;
  let inStr = null;
  while (i < s.length) {
    const ch = s[i];
    const next = s[i + 1];
    if (inStr) {
      out += ch;
      if (ch === "\\" && i + 1 < s.length) {
        out += next;
        i += 2;
        continue;
      }
      if (ch === inStr) inStr = null;
      i += 1;
      continue;
    }
    if (ch === '"' || ch === "'") {
      inStr = ch;
      out += ch;
      i += 1;
      continue;
    }
    if (ch === "/" && next === "/") {
      while (i < s.length && s[i] !== "\n") i += 1;
      continue;
    }
    if (ch === "/" && next === "*") {
      i += 2;
      while (i < s.length && !(s[i] === "*" && s[i + 1] === "/")) {
        out += s[i] === "\n" ? "\n" : " ";
        i += 1;
      }
      if (i < s.length) i += 2;
      continue;
    }
    out += ch;
    i += 1;
  }
  return out;
}

/**
 * Parse top-level / impl Cairo function blocks with attributes and exact 1-based line spans.
 */
export function extractCairoFunctions(cleanSource) {
  const lines = cleanSource.split("\n");
  const funcs = [];

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const fnMatch = line.match(/\bfn\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(/);
    if (!fnMatch) continue;
    const name = fnMatch[1];

    // Collect preceding attributes (#[l1_handler], #[external(v0)], etc.) up to 4 lines back
    const attrs = [];
    for (let k = i - 1; k >= Math.max(0, i - 4); k -= 1) {
      const t = lines[k].trim();
      if (t.startsWith("#[")) attrs.unshift(t);
      else if (t === "") continue;
      else break;
    }

    // Find opening '{' for this function signature (skip trait declarations ending in ';')
    let braceLine = i;
    let sigBuf = "";
    let foundOpen = false;
    let isTraitDecl = false;
    for (let j = i; j < Math.min(lines.length, i + 12); j += 1) {
      sigBuf += (j > i ? "\n" : "") + lines[j];
      const openIdx = lines[j].indexOf("{");
      const semiIdx = lines[j].indexOf(";");
      if (semiIdx !== -1 && (openIdx === -1 || semiIdx < openIdx)) {
        isTraitDecl = true;
        break;
      }
      if (openIdx !== -1) {
        braceLine = j;
        foundOpen = true;
        break;
      }
    }
    if (isTraitDecl || !foundOpen) continue;

    // Balance braces from braceLine to find function end
    let depth = 0;
    let endLine = braceLine;
    let started = false;
    for (let j = braceLine; j < lines.length; j += 1) {
      for (const ch of lines[j]) {
        if (ch === "{") {
          depth += 1;
          started = true;
        } else if (ch === "}") {
          depth -= 1;
        }
      }
      endLine = j;
      if (started && depth <= 0) break;
    }

    const bodyLines = lines.slice(i, endLine + 1);
    funcs.push({
      name,
      attrs,
      startLine: i + 1,
      endLine: endLine + 1,
      signature: sigBuf.split("{")[0].trim(),
      body: bodyLines.join("\n"),
      bodyLines,
    });
  }
  return funcs;
}

function hasAuthGuard(body) {
  return /\b(assert_only_owner|assert_only_role|has_role|only_owner|require_owner|check_owner)\b/.test(body) ||
    (/get_caller_address\s*\(\s*\)/.test(body) && /\b(assert!?|if\s+caller\s*!=|==\s*self\.[a-zA-Z0-9_]*owner|==\s*self\.[a-zA-Z0-9_]*admin)/.test(body));
}

function lineOfPattern(fn, regex) {
  for (let idx = 0; idx < fn.bodyLines.length; idx += 1) {
    if (regex.test(fn.bodyLines[idx])) {
      return { line: fn.startLine + idx, snippet: fn.bodyLines[idx].trim().slice(0, 140) };
    }
  }
  return { line: fn.startLine, snippet: fn.bodyLines[0].trim().slice(0, 140) };
}

export function analyzeCairoSource(source, { filename = "contract.cairo" } = {}) {
  if (typeof source !== "string" || source.trim().length === 0) {
    throw new Error("FAIL_CLOSED_EMPTY_CAIRO_SOURCE");
  }
  const clean = stripCairoCommentsPreserveLines(source);
  const lines = clean.split("\n");
  const funcs = extractCairoFunctions(clean);
  const findings = [];
  const seen = new Set();

  function addFinding(ruleId, line, snippet, detail) {
    const key = `${ruleId}:${line}`;
    if (seen.has(key)) return;
    seen.add(key);
    const meta = RULE_BY_ID.get(ruleId);
    findings.push({
      rule_id: meta.id,
      severity: meta.severity,
      cwe: meta.cwe,
      title: meta.title,
      file: filename,
      line,
      snippet: String(snippet || "").trim().slice(0, 160),
      detail,
      remediation: meta.remediation,
    });
  }

  // Whole-file line checks: CG-09 (hardcoded private key), CG-16 (#[external(v0)])
  for (let idx = 0; idx < lines.length; idx += 1) {
    const ln = lines[idx];
    const lineNo = idx + 1;
    if (/\b(?:PRIVATE_KEY|SIGNER_SECRET|ADMIN_SECRET|SEED_PHRASE)\b[^=\n]*=\s*(?:0x[a-fA-F0-9]{16,}|'[A-Za-z0-9_+/=-]{12,}'|"[A-Za-z0-9_+/=-]{12,}")/i.test(ln)) {
      addFinding("CG-09", lineNo, ln, "Hardcoded secret/private-key literal found in Cairo contract source.");
    }
    if (/#\[\s*external\s*\(\s*v0\s*\)\s*\]/.test(ln)) {
      addFinding("CG-16", lineNo, ln, "Deprecated #[external(v0)] attribute used instead of #[abi(embed_v0)] interface trait.");
    }
  }

  // Function-scoped semantic checks
  const PRIVILEGED_FN_RE = /^(?:set_owner|transfer_ownership|set_admin|set_fee|set_l1_bridge|upgrade|pause|unpause|emergency_withdraw|mint|sweep_funds)$/i;

  for (const fn of funcs) {
    const b = fn.body;
    const isL1Handler = fn.attrs.some((a) => /#\[\s*l1_handler\s*\]/.test(a));

    // CG-01: Unprotected replace_class_syscall
    if (/\breplace_class_syscall\s*\(/.test(b) && !hasAuthGuard(b)) {
      const hit = lineOfPattern(fn, /\breplace_class_syscall\s*\(/);
      addFinding("CG-01", hit.line, hit.snippet, `Function '${fn.name}' invokes replace_class_syscall without caller/owner authorization.`);
    }

    // CG-02: #[l1_handler] missing from_address validation
    if (isL1Handler) {
      const checksFrom = /\bassert!?\s*\([^)]*\bfrom_address\b/.test(b) || /\bif\s+from_address\s*!=/.test(b);
      if (!checksFrom) {
        addFinding("CG-02", fn.startLine, fn.bodyLines[0], `L1 handler '${fn.name}' does not assert from_address against a trusted L1 contract.`);
      }
    }

    // CG-03: __execute__ missing get_caller_address().is_zero() protocol check
    if (fn.name === "__execute__") {
      const hasZeroCaller =
        /get_caller_address\s*\(\s*\)\s*\.is_zero\s*\(\s*\)/.test(b) ||
        /get_caller_address\s*\(\s*\)\s*==\s*contract_address_const::<0>/.test(b) ||
        /assert_only_protocol/.test(b);
      if (!hasZeroCaller) {
        addFinding("CG-03", fn.startLine, fn.bodyLines[0], "Account __execute__ entrypoint does not enforce zero caller (protocol-only invocation).");
      }
    }

    // CG-04: External Dispatcher call before storage .write(...) (CEI violation)
    let firstDispatcherLine = -1;
    let firstDispatcherSnippet = "";
    let writeAfterDispatcher = -1;
    for (let k = 0; k < fn.bodyLines.length; k += 1) {
      const l = fn.bodyLines[k];
      if (firstDispatcherLine === -1 && /Dispatcher\s*\{[^}]*\}\s*\.\s*[a-zA-Z0-9_]+\s*\(/.test(l)) {
        firstDispatcherLine = fn.startLine + k;
        firstDispatcherSnippet = l;
      } else if (firstDispatcherLine !== -1 && /self\.[a-zA-Z0-9_.]+\.write\s*\(/.test(l)) {
        writeAfterDispatcher = fn.startLine + k;
        break;
      }
    }
    if (firstDispatcherLine !== -1 && writeAfterDispatcher !== -1) {
      addFinding(
        "CG-04",
        firstDispatcherLine,
        firstDispatcherSnippet,
        `Function '${fn.name}' executes external Dispatcher call at line ${firstDispatcherLine} before storage write at line ${writeAfterDispatcher}.`
      );
    }

    // CG-05: Unvalidated library_call_syscall
    if (/\blibrary_call_syscall\s*\(/.test(b) && !hasAuthGuard(b) && !/\ballowed_class|approved_class|whitelist/.test(b)) {
      const hit = lineOfPattern(fn, /\blibrary_call_syscall\s*\(/);
      addFinding("CG-05", hit.line, hit.snippet, `Function '${fn.name}' calls library_call_syscall without authorization or class-hash allowlist.`);
    }

    // CG-06: Privileged admin state mutation missing auth
    if (PRIVILEGED_FN_RE.test(fn.name) && /self\.[a-zA-Z0-9_.]+\.write\s*\(/.test(b) && !hasAuthGuard(b)) {
      addFinding("CG-06", fn.startLine, fn.bodyLines[0], `Privileged function '${fn.name}' mutates storage without caller/owner authorization.`);
    }

    // CG-07: Unsafe felt252 narrowing .try_into().unwrap()
    if (/\.try_into\s*\(\s*\)\s*\.unwrap\s*\(\s*\)/.test(b)) {
      const hit = lineOfPattern(fn, /\.try_into\s*\(\s*\)\s*\.unwrap\s*\(\s*\)/);
      addFinding("CG-07", hit.line, hit.snippet, `Function '${fn.name}' uses bare .try_into().unwrap() without domain error handling or bounds check.`);
    }

    // CG-08: Unchecked ERC20 transfer / transfer_from return value
    for (let k = 0; k < fn.bodyLines.length; k += 1) {
      const l = fn.bodyLines[k];
      if (/\.\s*(?:transfer|transfer_from)\s*\([^;]*\)\s*;/.test(l)) {
        const checked = /\b(assert!?|let\s+[a-zA-Z_][a-zA-Z0-9_]*\s*=|if\s+!|return\b)/.test(l);
        if (!checked) {
          addFinding("CG-08", fn.startLine + k, l, `Unchecked ERC20 transfer/transfer_from return value in '${fn.name}'.`);
        }
      }
    }

    // CG-10: Missing zero-address validation on ContractAddress parameter written to storage
    const addrParams = [...fn.signature.matchAll(/\b([a-zA-Z_][a-zA-Z0-9_]*)\s*:\s*ContractAddress\b/g)].map((m) => m[1]);
    if (addrParams.length > 0 && /self\.[a-zA-Z0-9_.]+\.write\s*\(/.test(b)) {
      for (const ap of addrParams) {
        const written = new RegExp(`\\.write\\s*\\([^)]*\\b${ap}\\b`).test(b);
        const validated =
          new RegExp(`\\b${ap}\\.is_non_zero\\s*\\(`).test(b) ||
          new RegExp(`\\b${ap}\\s*!=\\s*contract_address_const::<0>`).test(b) ||
          new RegExp(`!\\s*${ap}\\.is_zero\\s*\\(`).test(b);
        if (written && !validated) {
          const hit = lineOfPattern(fn, new RegExp(`\\.write\\s*\\([^)]*\\b${ap}\\b`));
          addFinding("CG-10", hit.line, hit.snippet, `ContractAddress parameter '${ap}' written to storage without zero-address check in '${fn.name}'.`);
          break;
        }
      }
    }

    // CG-11: Weak on-chain entropy using block timestamp/number in modulo/randomness
    if (/\b(?:get_block_timestamp|get_block_number)\s*\(\s*\)/.test(b) && (/%|\brandom\b|\bseed\b|\bwinner\b|\blottery\b/i.test(b))) {
      const hit = lineOfPattern(fn, /\b(?:get_block_timestamp|get_block_number)\s*\(\s*\)/);
      addFinding("CG-11", hit.line, hit.snippet, `Function '${fn.name}' uses sequencer-manipulable block timestamp/number for entropy/selection.`);
    }

    // CG-12: Unbounded storage loop DoS
    if (/\b(?:loop\s*\{|while\s+)/.test(b) && /(?:\.len\s*\(\s*\)|count\.read\s*\(\s*\))/.test(b) && !/\b(?:MAX_BATCH|max_items|limit|cap)\b/i.test(b)) {
      const hit = lineOfPattern(fn, /\b(?:loop\s*\{|while\s+)/);
      addFinding("CG-12", hit.line, hit.snippet, `Function '${fn.name}' loops over unbounded dynamic storage length without MAX_BATCH cap.`);
    }

    // CG-13: Precision loss division before multiplication
    if (/(?:\([^()\n]+\/[^()\n]+\)\s*\*|\b[a-zA-Z_][a-zA-Z0-9_]*\s*\/\s*[a-zA-Z0-9_]+\s*\*\s*[a-zA-Z0-9_]+)/.test(b)) {
      const hit = lineOfPattern(fn, /(?:\([^()\n]+\/[^()\n]+\)\s*\*|\b[a-zA-Z_][a-zA-Z0-9_]*\s*\/\s*[a-zA-Z0-9_]+\s*\*\s*[a-zA-Z0-9_]+)/);
      addFinding("CG-13", hit.line, hit.snippet, `Function '${fn.name}' performs integer division before multiplication (truncation precision loss).`);
    }

    // CG-14: Unvalidated send_message_to_l1_syscall
    if (/\bsend_message_to_l1_syscall\s*\(/.test(b)) {
      const validatesL1 =
        /assert!?\s*\([^)]*(?:to_address|l1_recipient|l1_bridge)[^)]*(?:!=|is_non_zero)/.test(b) ||
        /self\.l1_bridge\.read\s*\(\s*\)/.test(b);
      if (!validatesL1) {
        const hit = lineOfPattern(fn, /\bsend_message_to_l1_syscall\s*\(/);
        addFinding("CG-14", hit.line, hit.snippet, `Function '${fn.name}' calls send_message_to_l1_syscall without verifying non-zero/trusted L1 recipient.`);
      }
    }

    // CG-15: Missing self.emit(...) on privileged state mutation
    if (PRIVILEGED_FN_RE.test(fn.name) && /self\.[a-zA-Z0-9_.]+\.write\s*\(/.test(b) && !/\bself\.emit\s*\(/.test(b)) {
      addFinding("CG-15", fn.startLine, fn.bodyLines[0], `Privileged state mutation in '${fn.name}' omits self.emit(...) audit event.`);
    }
  }

  findings.sort((a, b) => (a.line - b.line) || (a.rule_id < b.rule_id ? -1 : 1));
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  let penalty = 0;
  for (const f of findings) {
    counts[f.severity] += 1;
    penalty += SEVERITY_PENALTY[f.severity];
  }
  const securityScore = Math.max(0, 100 - penalty);

  return {
    analyzer: "CairoGuard-MCP",
    version: ANALYZER_VERSION,
    file: filename,
    lines_scanned: lines.length,
    functions_scanned: funcs.length,
    rules_total: CAIROGUARD_RULES.length,
    findings_count: findings.length,
    severity_counts: counts,
    security_score: securityScore,
    status: findings.length === 0 ? "PASS_CLEAN" : counts.CRITICAL > 0 ? "FAIL_CRITICAL" : "WARN_FINDINGS",
    findings,
  };
}

export function toSarif210(auditResult) {
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "CairoGuard-MCP",
            version: ANALYZER_VERSION,
            informationUri: "https://github.com/duongynhi000006-tech/cairoguard-mcp",
            rules: CAIROGUARD_RULES.map((r) => ({
              id: r.id,
              name: r.title,
              shortDescription: { text: r.title },
              help: { text: r.remediation },
              properties: { severity: r.severity, cwe: r.cwe },
            })),
          },
        },
        results: auditResult.findings.map((f) => ({
          ruleId: f.rule_id,
          level: SARIF_LEVEL[f.severity] || "warning",
          message: { text: `${f.title}: ${f.detail}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file },
                region: { startLine: f.line },
              },
            },
          ],
        })),
      },
    ],
  };
}
