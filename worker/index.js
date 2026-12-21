const MAX_BODY_BYTES = 512 * 1024;
const MAX_PACKAGES = 2500;
const OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch";
const OSV_VULN_URL = "https://api.osv.dev/v1/vulns/";
const CHUNK_SIZE = 500;

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type",
  "X-Content-Type-Options": "nosniff",
  "Cache-Control": "no-store",
};

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...CORS },
  });
}

function addPkg(pkgs, seen, name, version, ecosystem) {
  if (!name || !version) return;
  const key = `${ecosystem}:${name}@${version}`;
  if (seen.has(key)) return;
  seen.add(key);
  pkgs.push({ name, version, ecosystem });
}

function parsePackageLock(content) {
  const data = JSON.parse(content);
  const pkgs = [], seen = new Set();
  if (data.packages && typeof data.packages === "object") {
    for (const [k, info] of Object.entries(data.packages)) {
      if (!k || !info || typeof info !== "object" || !info.version) continue;
      let name = info.name;
      if (!name) {
        const parts = k.split("node_modules/");
        name = parts[parts.length - 1];
      }
      addPkg(pkgs, seen, name, String(info.version), "npm");
    }
  } else if (data.dependencies && typeof data.dependencies === "object") {
    const walk = (deps) => {
      for (const [name, info] of Object.entries(deps)) {
        if (!info || typeof info !== "object") continue;
        if (info.version) addPkg(pkgs, seen, name, String(info.version), "npm");
        if (info.dependencies) walk(info.dependencies);
      }
    };
    walk(data.dependencies);
  }
  return pkgs;
}

function parseRequirementsTxt(content) {
  const pkgs = [], seen = new Set();
  for (const raw of content.split(/\r?\n/)) {
    const line = raw.split("#")[0].trim();
    if (!line || line.startsWith("-")) continue;
    const m = line.match(/^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*==\s*([A-Za-z0-9_.*+-]+)/);
    if (m) addPkg(pkgs, seen, m[1].toLowerCase(), m[2], "PyPI");
  }
  return pkgs;
}

function parseCargoLock(content) {
  const pkgs = [], seen = new Set();
  for (const block of content.split("[[package]]").slice(1)) {
    const n = block.match(/^\s*name\s*=\s*"([^"]+)"/m);
    const v = block.match(/^\s*version\s*=\s*"([^"]+)"/m);
    if (n && v) addPkg(pkgs, seen, n[1], v[1], "crates.io");
  }
  return pkgs;
}

function parseGoSum(content) {
  const pkgs = [], seen = new Set();
  for (const raw of content.split(/\r?\n/)) {
    const parts = raw.trim().split(/\s+/);
    if (parts.length < 2) continue;
    const ver = parts[1].replace(/\/go\.mod$/, "").replace(/^v/, "");
    addPkg(pkgs, seen, parts[0], ver, "Go");
  }
  return pkgs;
}

function parsePoetryLock(content) {
  const pkgs = [], seen = new Set();
  for (const block of content.split("[[package]]").slice(1)) {
    const n = block.match(/^\s*name\s*=\s*"([^"]+)"/m);
    const v = block.match(/^\s*version\s*=\s*"([^"]+)"/m);
    if (n && v) addPkg(pkgs, seen, n[1].toLowerCase(), v[1], "PyPI");
  }
  return pkgs;
}

function parseComposerLock(content) {
  const data = JSON.parse(content);
  const pkgs = [], seen = new Set();
  for (const list of [data.packages || [], data["packages-dev"] || []]) {
    for (const p of list) {
      if (p && p.name && p.version) {
        addPkg(pkgs, seen, String(p.name), String(p.version).replace(/^v/, ""), "Packagist");
      }
    }
  }
  return pkgs;
}

function parseGemfileLock(content) {
  const pkgs = [], seen = new Set();
  let inSpecs = false;
  for (const raw of content.split(/\r?\n/)) {
    if (/^\s{2}specs:\s*$/.test(raw)) { inSpecs = true; continue; }
    if (inSpecs && /^\S/.test(raw)) { inSpecs = false; continue; }
    if (inSpecs) {
      const m = raw.match(/^\s{4}([A-Za-z0-9_.-]+)\s+\(([^)]+)\)/);
      if (m) addPkg(pkgs, seen, m[1], m[2].split("-")[0], "RubyGems");
    }
  }
  return pkgs;
}

function parseYarnLock(content) {
  const pkgs = [], seen = new Set();
  let curNames = [];
  for (const raw of content.split(/\r?\n/)) {
    if (!raw.trim() || raw.trim().startsWith("#")) continue;
    if (!raw.startsWith(" ") && raw.trim().endsWith(":")) {
      curNames = [];
      for (const seg of raw.trim().slice(0, -1).split(",")) {
        const s = seg.trim().replace(/^["']|["']$/g, "");
        const idx = s.lastIndexOf("@");
        if (idx > 0) curNames.push(s.slice(0, idx).replace(/@npm$/, ""));
      }
      continue;
    }
    const vm = raw.match(/^\s+version(?:\s+|: )["']?([^"'\s]+)["']?/);
    if (vm && curNames.length) {
      for (const n of curNames) addPkg(pkgs, seen, n, vm[1], "npm");
      curNames = [];
    }
  }
  return pkgs;
}

function parsePnpmLock(content) {
  const pkgs = [], seen = new Set();
  let inPkgs = false;
  for (const raw of content.split(/\r?\n/)) {
    if (/^(packages|snapshots):\s*$/.test(raw)) { inPkgs = true; continue; }
    if (inPkgs && /^\S/.test(raw)) { inPkgs = false; continue; }
    if (!inPkgs) continue;
    const m = raw.match(/^  ['"]?\/?([^'"\s(]+)['"]?:\s*$/);
    if (!m) continue;
    const key = m[1];
    let name = "", ver = "";
    const at = key.lastIndexOf("@");
    if (at > 0) { name = key.slice(0, at); ver = key.slice(at + 1); }
    else {
      const sl = key.lastIndexOf("/");
      if (sl > 0) { name = key.slice(0, sl); ver = key.slice(sl + 1); }
    }
    if (name && ver && /^\d/.test(ver)) addPkg(pkgs, seen, name, ver.split("_")[0], "npm");
  }
  return pkgs;
}

function parseLockfile(filename, content) {
  const f = (filename || "").toLowerCase();
  if (f.endsWith("composer.lock")) return parseComposerLock(content);
  if (f.endsWith("package-lock.json") || f.endsWith(".json")) return parsePackageLock(content);
  if (f.endsWith("poetry.lock")) return parsePoetryLock(content);
  if (f.endsWith("cargo.lock")) return parseCargoLock(content);
  if (f.endsWith("go.sum")) return parseGoSum(content);
  if (f.endsWith("gemfile.lock")) return parseGemfileLock(content);
  if (f.endsWith("yarn.lock")) return parseYarnLock(content);
  if (f.endsWith("pnpm-lock.yaml") || f.endsWith(".yaml")) return parsePnpmLock(content);
  if (f.endsWith("requirements.txt") || f.includes("requirements")) return parseRequirementsTxt(content);
  const t = content.trim();
  if (t.startsWith("{")) return t.includes('"packages-dev"') ? parseComposerLock(content) : parsePackageLock(content);
  if (t.includes("lockfileVersion:")) return parsePnpmLock(content);
  if (t.includes("[[package]]")) return parseCargoLock(content);
  return parseRequirementsTxt(content);
}

function extractSeverity(v) {
  if (v.database_specific && v.database_specific.severity) {
    const s = String(v.database_specific.severity).toUpperCase();
    if (["CRITICAL", "HIGH", "MODERATE", "MEDIUM", "LOW"].includes(s)) return s === "MODERATE" ? "MEDIUM" : s;
  }
  return "UNKNOWN";
}

function extractFixed(v, pkgName) {
  const fixed = new Set();
  for (const aff of v.affected || []) {
    if (aff.package && aff.package.name && aff.package.name.toLowerCase() !== pkgName.toLowerCase()) continue;
    for (const r of aff.ranges || []) {
      for (const e of r.events || []) if (e.fixed) fixed.add(e.fixed);
    }
  }
  return Array.from(fixed).sort();
}

async function queryOsv(packages, filename) {
  const vulnIds = new Set();
  const pkgVulns = [];
  for (let i = 0; i < packages.length; i += CHUNK_SIZE) {
    const chunk = packages.slice(i, i + CHUNK_SIZE);
    const res = await fetch(OSV_BATCH_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ queries: chunk.map((p) => ({ package: { name: p.name, ecosystem: p.ecosystem }, version: p.version })) }),
    });
    if (!res.ok) throw new Error(`OSV batch HTTP ${res.status}`);
    const data = await res.json();
    (data.results || []).forEach((r, idx) => {
      if (r && r.vulns && r.vulns.length) {
        pkgVulns.push({ pkg: chunk[idx], ids: r.vulns.map((v) => v.id) });
        r.vulns.forEach((v) => vulnIds.add(v.id));
      }
    });
  }
  const details = {};
  await Promise.all(Array.from(vulnIds).map(async (id) => {
    const res = await fetch(OSV_VULN_URL + encodeURIComponent(id));
    if (res.ok) details[id] = await res.json();
  }));
  const findings = [];
  for (const { pkg, ids } of pkgVulns) {
    for (const id of ids) {
      const v = details[id] || { id };
      findings.push({
        id,
        package: pkg.name,
        version: pkg.version,
        ecosystem: pkg.ecosystem,
        severity: extractSeverity(v),
        summary: v.summary || v.details?.slice(0, 140) || "",
        fixed_versions: extractFixed(v, pkg.name),
        url: `https://osv.dev/vulnerability/${id}`,
        source: filename,
      });
    }
  }
  return findings;
}

export default {
  async fetch(request) {
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS });
    const url = new URL(request.url);
    if (request.method === "GET" && url.pathname === "/health") {
      return jsonResponse({ ok: true, service: "lockaudit-worker", version: "1.3.0", ecosystems: 9 });
    }
    if (request.method === "GET" && url.pathname === "/") {
      return jsonResponse({
        service: "lockaudit-worker",
        version: "1.3.0",
        repo: "https://github.com/TheMoonlightLabs/lockaudit",
        endpoints: { "GET /health": "Health check", "POST /api/scan": "JSON { filename, content }" },
      });
    }
    if (request.method === "POST" && url.pathname === "/api/scan") {
      const cl = Number(request.headers.get("content-length") || 0);
      if (cl > MAX_BODY_BYTES) return jsonResponse({ ok: false, error: "Payload exceeds 512 KiB limit" }, 413);
      let body;
      try {
        const text = await request.text();
        if (new TextEncoder().encode(text).length > MAX_BODY_BYTES) return jsonResponse({ ok: false, error: "Payload exceeds 512 KiB limit" }, 413);
        body = JSON.parse(text);
      } catch {
        return jsonResponse({ ok: false, error: "Invalid JSON body" }, 400);
      }
      const filename = String(body.filename || "requirements.txt").slice(0, 256);
      const content = typeof body.content === "string" ? body.content : "";
      if (!content.trim()) return jsonResponse({ ok: false, error: "Lockfile content is empty" }, 400);
      let packages;
      try { packages = parseLockfile(filename, content); }
      catch (e) { return jsonResponse({ ok: false, error: `Parse error: ${e.message}` }, 400); }
      if (packages.length > MAX_PACKAGES) {
        return jsonResponse({ ok: false, error: `Package count ${packages.length} exceeds ${MAX_PACKAGES} limit` }, 413);
      }
      if (!packages.length) return jsonResponse({ ok: true, filename, packages_scanned: 0, findings: [] });
      try {
        const findings = await queryOsv(packages, filename);
        return jsonResponse({ ok: true, filename, packages_scanned: packages.length, findings });
      } catch (e) {
        return jsonResponse({ ok: false, error: `OSV error: ${e.message}` }, 502);
      }
    }
    return jsonResponse({ ok: false, error: "Not found" }, 404);
  },
};
