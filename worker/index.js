/**
 * lockaudit Cloudflare Worker API
 * Zero-dependency lockfile parser + OSV.dev batch vulnerability scanner.
 * Emits the shared lockaudit Finding JSON contract.
 */

import { billingStatus, checkX402Payment, emitStripeMeterEvent } from "./billing.js";

const MAX_BODY_BYTES = 2 * 1024 * 1024; // 2 MiB
const OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch";
const OSV_VULN_URL = "https://api.osv.dev/v1/vulns/";
const CHUNK_SIZE = 500;

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, PAYMENT-SIGNATURE, X-PAYMENT, X-Stripe-Customer-Id",
  "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, X-LockAudit-Payment",
};

function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...CORS_HEADERS,
      ...extraHeaders,
    },
  });
}

function parsePackageLock(content) {
  const data = JSON.parse(content);
  const pkgs = [];
  const seen = new Set();

  if (data.packages && typeof data.packages === "object") {
    const rootDeps = new Set([
      ...Object.keys((data.packages[""] && data.packages[""].dependencies) || {}),
      ...Object.keys((data.packages[""] && data.packages[""].devDependencies) || {}),
    ]);
    for (const [pkgPath, info] of Object.entries(data.packages)) {
      if (!pkgPath || !info || !info.version) continue;
      const parts = pkgPath.split("node_modules/");
      const name = info.name || parts[parts.length - 1];
      if (!name) continue;
      const key = `${name}@${info.version}`;
      if (seen.has(key)) continue;
      seen.add(key);
      pkgs.push({
        package: name,
        version: String(info.version),
        ecosystem: "npm",
        is_direct: rootDeps.has(name),
        line: null,
      });
    }
  } else if (data.dependencies && typeof data.dependencies === "object") {
    const walk = (deps, direct) => {
      for (const [name, info] of Object.entries(deps)) {
        if (info && info.version) {
          const key = `${name}@${info.version}`;
          if (!seen.has(key)) {
            seen.add(key);
            pkgs.push({
              package: name,
              version: String(info.version),
              ecosystem: "npm",
              is_direct: direct,
              line: null,
            });
          }
        }
        if (info && info.dependencies) walk(info.dependencies, false);
      }
    };
    walk(data.dependencies, true);
  }
  return pkgs;
}

function parseRequirementsTxt(content) {
  const pkgs = [];
  const seen = new Set();
  const lines = content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i].split("#")[0].trim();
    if (!raw || raw.startsWith("-")) continue;
    const m = raw.match(/^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*==\s*([^\s;]+)/);
    if (!m) continue;
    const name = m[1];
    const version = m[2];
    const key = `${name.toLowerCase()}@${version}`;
    if (seen.has(key)) continue;
    seen.add(key);
    pkgs.push({
      package: name,
      version,
      ecosystem: "PyPI",
      is_direct: true,
      line: i + 1,
    });
  }
  return pkgs;
}

function parseCargoLock(content) {
  const pkgs = [];
  const seen = new Set();
  const blocks = content.split(/\[\[package\]\]/);
  let lineOffset = 1;
  for (let b = 1; b < blocks.length; b++) {
    const block = blocks[b];
    const nameMatch = block.match(/^\s*name\s*=\s*"([^"]+)"/m);
    const verMatch = block.match(/^\s*version\s*=\s*"([^"]+)"/m);
    if (nameMatch && verMatch) {
      const key = `${nameMatch[1]}@${verMatch[1]}`;
      if (!seen.has(key)) {
        seen.add(key);
        pkgs.push({
          package: nameMatch[1],
          version: verMatch[1],
          ecosystem: "crates.io",
          is_direct: false,
          line: lineOffset,
        });
      }
    }
    lineOffset += block.split(/\r?\n/).length;
  }
  return pkgs;
}

function parseGoSum(content) {
  const pkgs = [];
  const seen = new Set();
  const lines = content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const parts = lines[i].trim().split(/\s+/);
    if (parts.length < 2) continue;
    const mod = parts[0];
    let ver = parts[1];
    if (ver.endsWith("/go.mod")) ver = ver.slice(0, -7);
    if (ver.startsWith("v")) ver = ver.slice(1);
    const key = `${mod}@${ver}`;
    if (seen.has(key)) continue;
    seen.add(key);
    pkgs.push({
      package: mod,
      version: ver,
      ecosystem: "Go",
      is_direct: false,
      line: i + 1,
    });
  }
  return pkgs;
}

function parseLockfile(filename, content) {
  const lower = (filename || "").toLowerCase();
  if (lower.endsWith("package-lock.json") || lower.endsWith(".json")) {
    return parsePackageLock(content);
  }
  if (lower.endsWith("requirements.txt") || lower.includes("requirements")) {
    return parseRequirementsTxt(content);
  }
  if (lower.endsWith("cargo.lock")) {
    return parseCargoLock(content);
  }
  if (lower.endsWith("go.sum")) {
    return parseGoSum(content);
  }
  const trimmed = content.trim();
  if (trimmed.startsWith("{")) return parsePackageLock(content);
  if (trimmed.includes("[[package]]")) return parseCargoLock(content);
  return parseRequirementsTxt(content);
}

function extractSeverity(vuln) {
  let score = null;
  let sev = "UNKNOWN";
  if (vuln.database_specific && vuln.database_specific.severity) {
    const s = String(vuln.database_specific.severity).toUpperCase();
    if (["CRITICAL", "HIGH", "MODERATE", "MEDIUM", "LOW"].includes(s)) {
      sev = s === "MODERATE" ? "MEDIUM" : s;
    }
  }
  if (Array.isArray(vuln.severity)) {
    for (const item of vuln.severity) {
      const val = parseFloat(item.score);
      if (!Number.isNaN(val)) {
        score = val;
        if (val >= 9.0) sev = "CRITICAL";
        else if (val >= 7.0) sev = "HIGH";
        else if (val >= 4.0) sev = "MEDIUM";
        else if (val > 0) sev = "LOW";
      }
    }
  }
  return { severity: sev, cvss_score: score };
}

function extractFixedVersion(vuln, pkgName) {
  if (!Array.isArray(vuln.affected)) return null;
  for (const aff of vuln.affected) {
    if (aff.package && aff.package.name && aff.package.name.toLowerCase() !== pkgName.toLowerCase()) {
      continue;
    }
    if (!Array.isArray(aff.ranges)) continue;
    for (const r of aff.ranges) {
      if (!Array.isArray(r.events)) continue;
      for (const ev of r.events) {
        if (ev.fixed) return String(ev.fixed);
      }
    }
  }
  return null;
}

async function queryOsv(packages, lockfilePath) {
  const rawMatches = [];
  for (let i = 0; i < packages.length; i += CHUNK_SIZE) {
    const chunk = packages.slice(i, i + CHUNK_SIZE);
    const queries = chunk.map((p) => ({
      package: { name: p.package, ecosystem: p.ecosystem },
      version: p.version,
    }));
    const resp = await fetch(OSV_BATCH_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ queries }),
    });
    if (!resp.ok) {
      throw new Error(`OSV querybatch failed with HTTP ${resp.status}`);
    }
    const data = await resp.json();
    const results = data.results || [];
    for (let j = 0; j < results.length; j++) {
      const vulns = results[j].vulns || [];
      for (const v of vulns) {
        rawMatches.push({ pkg: chunk[j], id: v.id });
      }
    }
  }

  const uniqueIds = [...new Set(rawMatches.map((m) => m.id))];
  const detailsMap = new Map();
  for (let i = 0; i < Math.min(uniqueIds.length, 40); i += 10) {
    const batch = uniqueIds.slice(i, i + 10);
    await Promise.all(
      batch.map(async (id) => {
        try {
          const r = await fetch(`${OSV_VULN_URL}${encodeURIComponent(id)}`);
          if (r.ok) detailsMap.set(id, await r.json());
        } catch (_) {
          // Keep minimal record if detail fetch fails
        }
      })
    );
  }

  return rawMatches.map(({ pkg, id }) => {
    const detail = detailsMap.get(id) || {};
    const { severity, cvss_score } = extractSeverity(detail);
    const fixed_version = extractFixedVersion(detail, pkg.package);
    const refs = Array.isArray(detail.references) ? detail.references : [];
    const advisory_url =
      (refs.find((r) => r.type === "ADVISORY") || refs[0] || {}).url ||
      `https://osv.dev/vulnerability/${id}`;

    return {
      id,
      package: pkg.package,
      ecosystem: pkg.ecosystem,
      installed_version: pkg.version,
      fixed_version,
      severity,
      cvss_score,
      summary: detail.summary || detail.details?.slice(0, 140) || "Vulnerability reported in OSV.dev",
      advisory_url,
      lockfile_path: lockfilePath,
      line: pkg.line,
      is_direct: pkg.is_direct,
    };
  });
}

export default {
  async fetch(request, env = {}, ctx = null) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    const url = new URL(request.url);

    if (request.method === "GET" && url.pathname === "/health") {
      return jsonResponse({ ok: true, service: "lockaudit-worker", version: "0.1.0", billing: billingStatus(env) });
    }

    if (request.method === "GET" && url.pathname === "/") {
      return jsonResponse({
        service: "lockaudit-worker",
        repo: "https://github.com/TheMoonlightLabs/lockaudit",
        endpoints: {
          "GET /health": "Health check",
          "POST /api/scan": "JSON { filename, content } -> { packages_scanned, findings: Finding[] }",
        },
      });
    }

    if (request.method === "POST" && url.pathname === "/api/scan") {
      const payment = await checkX402Payment(request, env, CORS_HEADERS);
      if (!payment.ok) {
        return payment.response;
      }
      const contentLength = Number(request.headers.get("content-length") || 0);
      if (contentLength > MAX_BODY_BYTES) {
        return jsonResponse({ ok: false, error: "Payload exceeds 2 MiB limit" }, 413);
      }
      let body;
      try {
        const text = await request.text();
        if (text.length > MAX_BODY_BYTES) {
          return jsonResponse({ ok: false, error: "Payload exceeds 2 MiB limit" }, 413);
        }
        body = JSON.parse(text);
      } catch (err) {
        return jsonResponse({ ok: false, error: "Invalid JSON body" }, 400);
      }

      const filename = String(body.filename || "requirements.txt").slice(0, 256);
      const content = typeof body.content === "string" ? body.content : "";
      if (!content.trim()) {
        return jsonResponse({ ok: false, error: "Lockfile content is empty" }, 400);
      }

      let packages;
      try {
        packages = parseLockfile(filename, content);
      } catch (err) {
        return jsonResponse({ ok: false, error: `Parse error: ${err.message}` }, 400);
      }

      if (packages.length === 0) {
        return jsonResponse({
          ok: true,
          filename,
          packages_scanned: 0,
          findings_count: 0,
          findings: [],
        });
      }

      try {
        const findings = await queryOsv(packages, filename);
        const sevRank = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, UNKNOWN: 0 };
        findings.sort((a, b) => (sevRank[b.severity] || 0) - (sevRank[a.severity] || 0));
        const meterPromise = emitStripeMeterEvent(request, env, 1);
        if (ctx && typeof ctx.waitUntil === "function") {
          ctx.waitUntil(meterPromise);
        } else {
          await meterPromise;
        }
        const extraHeaders = payment.paid ? { "X-LockAudit-Payment": "verified" } : {};
        return jsonResponse(
          {
            ok: true,
            filename,
            packages_scanned: packages.length,
            findings_count: findings.length,
            findings,
          },
          200,
          extraHeaders
        );
      } catch (err) {
        return jsonResponse({ ok: false, error: `OSV scan error: ${err.message}` }, 502);
      }
    }

    return jsonResponse({ ok: false, error: "Not found" }, 404);
  },
};
