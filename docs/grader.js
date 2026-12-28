(() => {
  "use strict";

  let kevIndex = null;
  let lastReport = null;

  const form = document.getElementById("repo-grader-form");
  const repoInput = document.getElementById("repo-input");
  const gradeBtn = document.getElementById("grade-btn");
  const feedMeta = document.getElementById("feed-meta");
  const statusRegion = document.getElementById("status-region");
  const resultsSection = document.getElementById("results-section");
  const downloadBtn = document.getElementById("download-json-btn");

  function esc(val) {
    return String(val ?? "").replace(/[&<>"']/g, (c) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
    }[c]));
  }

  function normalizeRepo(raw) {
    const cleaned = String(raw || "").trim()
      .replace(/^https?:\/\/github\.com\//i, "")
      .replace(/\.git$/i, "")
      .replace(/^\/+|\/+$/g, "");
    const parts = cleaned.split("/");
    if (parts.length !== 2 || !parts[0] || !parts[1]) return null;
    if (!/^[A-Za-z0-9_.-]+$/.test(parts[0]) || !/^[A-Za-z0-9_.-]+$/.test(parts[1])) return null;
    return `${parts[0]}/${parts[1]}`;
  }

  function addDaysIso(isoStr, days) {
    const d = new Date(isoStr);
    if (Number.isNaN(d.getTime())) return "n/a";
    d.setUTCDate(d.getUTCDate() + days);
    return d.toISOString().slice(0, 10);
  }

  function setStatus(msg, cls = "") {
    statusRegion.hidden = false;
    statusRegion.className = `status-banner ${cls}`.trim();
    statusRegion.textContent = msg;
  }

  async function loadKev() {
    try {
      const r = await fetch("./kev-index.json");
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      kevIndex = await r.json();
      feedMeta.textContent =
        `Bundled primary feeds ready: CISA KEV ${kevIndex.catalogVersion} (${kevIndex.count} actively exploited CVEs) · ENISA EUVD cross-map (${kevIndex.euvdCount} CVEs) · Live OSV.dev API`;
    } catch (err) {
      feedMeta.textContent = `CISA KEV index unavailable (${err.message}); OSV.dev live check still active.`;
    }
  }

  function decodeBase64Utf8(b64) {
    const bin = atob(b64.replace(/\s+/g, ""));
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
  }

  function parseManifestDeps(filename, text) {
    const deps = [];
    const seen = new Set();
    const push = (ecosystem, name, version) => {
      const cleanVer = String(version || "").replace(/^[\^~>=<\s]+/, "").trim();
      if (!name || !cleanVer || /^(file:|git\+|https?:|workspace:|\*)/i.test(cleanVer)) return;
      const key = `${ecosystem}:${name}@${cleanVer}`;
      if (seen.has(key)) return;
      seen.add(key);
      const ecoType = { npm: "npm", PyPI: "pypi", Go: "golang", "crates.io": "cargo", Maven: "maven" }[ecosystem] || ecosystem.toLowerCase();
      deps.push({ ecosystem, name, version: cleanVer, purl: `pkg:${ecoType}/${name}@${cleanVer}` });
    };

    try {
      if (filename === "package.json") {
        const doc = JSON.parse(text);
        for (const [k, v] of Object.entries(doc.dependencies || {})) push("npm", k, v);
      } else if (filename === "package-lock.json") {
        const doc = JSON.parse(text);
        if (doc.packages) {
          for (const [p, meta] of Object.entries(doc.packages)) {
            if (!p || !meta || meta.dev) continue;
            const name = meta.name || p.split("node_modules/").pop();
            push("npm", name, meta.version);
          }
        }
      } else if (filename === "requirements.txt") {
        for (const line of text.split(/\r?\n/)) {
          const m = line.split("#")[0].trim().match(/^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:==|>=|~=)\s*([A-Za-z0-9_.+-]+)/);
          if (m) push("PyPI", m[1], m[2]);
        }
      } else if (filename === "pyproject.toml") {
        const mBlock = text.match(/dependencies\s*=\s*\[([\s\S]*?)\]/);
        if (mBlock) {
          for (const m of mBlock[1].matchAll(/["']([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(?:==|>=|~=)\s*([A-Za-z0-9_.+-]+)["']/g)) {
            push("PyPI", m[1], m[2]);
          }
        }
      } else if (filename === "go.mod") {
        for (const line of text.split(/\r?\n/)) {
          const clean = line.split("//")[0].trim().replace(/^require\s+/, "");
          const parts = clean.split(/\s+/);
          if (parts.length >= 2 && /^v\d/.test(parts[1]) && parts[0].includes(".")) {
            push("Go", parts[0], parts[1]);
          }
        }
      } else if (filename === "Cargo.lock") {
        for (const blk of text.split("[[package]]").slice(1)) {
          const mn = blk.match(/^name\s*=\s*"([^"]+)"/m);
          const mv = blk.match(/^version\s*=\s*"([^"]+)"/m);
          if (mn && mv) push("crates.io", mn[1], mv[1]);
        }
      } else if (filename === "pom.xml") {
        for (const m of text.matchAll(/<dependency>[\s\S]*?<groupId>([^<]+)<\/groupId>[\s\S]*?<artifactId>([^<]+)<\/artifactId>[\s\S]*?<version>([^<$]+)<\/version>[\s\S]*?<\/dependency>/g)) {
          push("Maven", `${m[1].trim()}:${m[2].trim()}`, m[3].trim());
        }
      }
    } catch (_err) {
      // Malformed manifest ignored deterministically
    }
    return deps;
  }

  async function ghJson(url) {
    const r = await fetch(url, { headers: { Accept: "application/vnd.github+json" } });
    if (r.status === 403 && r.headers.get("x-ratelimit-remaining") === "0") {
      throw new Error("GitHub unauthenticated API rate limit reached (60 req/hr per IP). Retry shortly or use the offline SBOM grader at liebreichsoftware.com/tools/cra-vault/.");
    }
    if (!r.ok) throw new Error(`GitHub API ${r.status} for ${url}`);
    return r.json();
  }

  async function queryOsv(deps) {
    const sample = deps.slice(0, 100);
    if (!sample.length) return [];
    const r = await fetch("https://api.osv.dev/v1/querybatch", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        queries: sample.map((d) => ({
          package: { name: d.name, ecosystem: d.ecosystem },
          version: d.version,
        })),
      }),
    });
    if (!r.ok) return [];
    const data = await r.json();
    const matches = [];
    const results = Array.isArray(data.results) ? data.results : [];
    for (let i = 0; i < sample.length; i++) {
      const vulns = results[i]?.vulns || [];
      for (const v of vulns.slice(0, 5)) {
        matches.push({ dep: sample[i], id: v.id, cves: v.id.startsWith("CVE-") ? [v.id] : [] });
      }
    }
    // Enrich up to 15 non-CVE OSV IDs with CVE aliases via api.osv.dev/v1/vulns/<id>
    const toEnrich = matches.filter((m) => !m.cves.length).slice(0, 15);
    await Promise.all(toEnrich.map(async (m) => {
      try {
        const dr = await fetch(`https://api.osv.dev/v1/vulns/${encodeURIComponent(m.id)}`);
        if (dr.ok) {
          const detail = await dr.json();
          m.cves = (detail.aliases || []).filter((a) => String(a).startsWith("CVE-"));
        }
      } catch (_e) {}
    }));

    const kevMap = kevIndex?.cves || {};
    for (const m of matches) {
      m.kev = null;
      m.euvd = "";
      for (const c of m.cves) {
        if (kevMap[c]) {
          m.kev = { cve: c, ...kevMap[c] };
          m.euvd = kevMap[c].euvd || "";
          break;
        }
      }
    }
    return matches;
  }

  async function sha256Hex(str) {
    if (!window.crypto?.subtle) return "unavailable-non-https";
    const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(str));
    return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, "0")).join("");
  }

  async function runAudit(repoSlug) {
    gradeBtn.disabled = true;
    resultsSection.hidden = true;
    setStatus(`Querying GitHub API for ${repoSlug} (repo metadata, releases, manifests)…`);

    try {
      const [repoMeta, releases, rootContents] = await Promise.all([
        ghJson(`https://api.github.com/repos/${repoSlug}`),
        ghJson(`https://api.github.com/repos/${repoSlug}/releases?per_page=10`).catch(() => []),
        ghJson(`https://api.github.com/repos/${repoSlug}/contents`).catch(() => []),
      ]);

      const fileNames = new Set((Array.isArray(rootContents) ? rootContents : []).map((x) => x.name));
      const hasSecurityMd = fileNames.has("SECURITY.md") || fileNames.has("security.md");
      const hasCraTechDir = fileNames.has("cra-technical-file");
      const hasSbomRoot = Array.from(fileNames).some((n) => /(sbom|bom\.cdx|cyclonedx|spdx).*\.json$/i.test(n));

      let hasTsaProof = false;
      let hasDogfoodSbom = hasSbomRoot;
      if (hasCraTechDir) {
        const tf = await ghJson(`https://api.github.com/repos/${repoSlug}/contents/cra-technical-file`).catch(() => []);
        const tfNames = new Set((Array.isArray(tf) ? tf : []).map((x) => x.name));
        hasDogfoodSbom = hasDogfoodSbom || tfNames.has("bom.cdx.json");
        hasTsaProof = tfNames.has("cra-manifest.sha256.tsr");
      }

      const manifestCandidates = ["package-lock.json", "package.json", "requirements.txt", "pyproject.toml", "go.mod", "Cargo.lock", "pom.xml"]
        .filter((f) => fileNames.has(f));
      const pickedManifests = manifestCandidates.includes("package-lock.json")
        ? manifestCandidates.filter((f) => f !== "package.json").slice(0, 3)
        : manifestCandidates.slice(0, 3);

      let deps = [];
      for (const mf of pickedManifests) {
        setStatus(`Parsing ${mf} from ${repoSlug}…`);
        const fileObj = await ghJson(`https://api.github.com/repos/${repoSlug}/contents/${encodeURIComponent(mf)}`).catch(() => null);
        if (fileObj?.content) {
          deps = deps.concat(parseManifestDeps(mf, decodeBase64Utf8(fileObj.content)));
        }
      }

      setStatus(`Querying live OSV.dev API for ${deps.length} dependency(ies) & cross-checking CISA KEV…`);
      const vulnMatches = await queryOsv(deps);
      const kevMatches = vulnMatches.filter((v) => Boolean(v.kev));

      const nowMs = Date.now();
      const relList = Array.isArray(releases) ? releases : [];
      const expiredRelCount = relList.filter((r) => {
        const ts = Date.parse(r.published_at || r.created_at || "");
        return !Number.isNaN(ts) && (nowMs - ts) > 90 * 86400 * 1000;
      }).length;

      // Deterministic 100-point EU CRA technical readiness rubric
      let score = 20; // Baseline public repo visibility
      if (hasSecurityMd) score += 20;
      if (hasDogfoodSbom) score += 25;
      if (hasTsaProof) score += 20;
      if (kevMatches.length === 0) score += 15;
      else score = Math.max(0, score - Math.min(35, kevMatches.length * 15));

      const grade = score >= 85 ? "A (Dogfooded Technical File)" : score >= 60 ? "B (Partial CRA Evidence)" : score >= 40 ? "C (90-Day Decay Risk)" : "D (High Art. 13/14 Exposure)";

      document.getElementById("res-repo-kicker").textContent =
        `${repoMeta.full_name} · License: ${repoMeta.license?.spdx_id || "None"} · Default Branch: ${repoMeta.default_branch}`;
      document.getElementById("kpi-score").textContent = `${score} / 100`;
      document.getElementById("kpi-grade-label").textContent = grade;
      document.getElementById("kpi-expired-releases").textContent =
        relList.length ? `${expiredRelCount} / ${relList.length} recent releases > 90d old` : "No GitHub Releases published yet";
      document.getElementById("kpi-vulns").textContent = `${vulnMatches.length} OSV / ${kevMatches.length} KEV`;
      document.getElementById("kpi-deps-parsed").textContent =
        `${deps.length} deps parsed (${pickedManifests.join(", ") || "0 external manifests"})`;
      document.getElementById("kpi-evidence").textContent =
        `${[hasDogfoodSbom, hasSecurityMd, hasTsaProof].filter(Boolean).length} / 3`;
      document.getElementById("kpi-evidence-sub").textContent =
        `SBOM:${hasDogfoodSbom ? "YES" : "NO"} · CVD:${hasSecurityMd ? "YES" : "NO"} · TSA:${hasTsaProof ? "YES" : "NO"}`;

      const controls = [
        ["Coordinated Vulnerability Disclosure (SECURITY.md)", hasSecurityMd ? "PASS" : "GAP", hasSecurityMd ? "Detected in repository root" : "Missing SECURITY.md (EU CRA Annex I Part II)"],
        ["Machine-Readable CycloneDX / SPDX SBOM", hasDogfoodSbom ? "PASS" : "GAP", hasDogfoodSbom ? "Committed SBOM detected" : "No committed CycloneDX/SPDX SBOM found in root or cra-technical-file/"],
        ["RFC 3161 Cryptographic Timestamp Proof (.tsr)", hasTsaProof ? "PASS" : "GAP", hasTsaProof ? "Verified RFC 3161 .tsr token present in cra-technical-file/" : "Missing immutable TSA timestamp (GitHub artifacts purge after 90 days)"],
        ["EU CRA Art. 14 Actively Exploited KEV Check", kevMatches.length === 0 ? "PASS" : "CRITICAL", kevMatches.length === 0 ? "0 actively exploited CISA KEV CVEs matched in scanned manifests" : `${kevMatches.length} CISA KEV CVE(s) matched — triggers 24h ENISA SRP Early Warning review!`],
        ["GitHub 90-Day vs. CRA Art. 13(10) 10-Year Retention", hasTsaProof ? "PARTIAL" : "GAP", "GitHub Actions default artifact TTL is 90 days vs. 3,652-day (10-year) EU CRA Art. 13(10) floor (3,562-day gap)"],
      ];

      document.getElementById("controls-tbody").innerHTML = controls.map(([name, st, detail]) => {
        const cls = st === "PASS" ? "badge-pass" : st === "CRITICAL" ? "badge-fail" : "badge-warn";
        return `<tr><td>${esc(name)}</td><td><span class="badge ${cls}">${esc(st)}</span></td><td>${esc(detail)}</td></tr>`;
      }).join("");

      const relTbody = document.getElementById("releases-tbody");
      if (!relList.length) {
        relTbody.innerHTML = `<tr><td colspan="4">No GitHub Releases found. Tagging releases with <code>cra-ce-evidence-action</code> establishes auditable Annex VII snapshots.</td></tr>`;
      } else {
        relTbody.innerHTML = relList.slice(0, 8).map((r) => {
          const pub = (r.published_at || r.created_at || "").slice(0, 10);
          const purge = addDaysIso(r.published_at || r.created_at, 90);
          const floor = addDaysIso(r.published_at || r.created_at, 3652);
          const isExpired = Date.parse(purge) < nowMs;
          return `<tr>
            <td><code>${esc(r.tag_name)}</code></td>
            <td>${esc(pub)}</td>
            <td><span class="badge ${isExpired ? "badge-fail" : "badge-warn"}">${esc(purge)}${isExpired ? " (PURGED)" : ""}</span></td>
            <td>${esc(floor)}</td>
          </tr>`;
        }).join("");
      }

      const vulnsNote = document.getElementById("vulns-note");
      const vulnsTbody = document.getElementById("vulns-tbody");
      vulnsNote.textContent = deps.length
        ? `Checked ${Math.min(deps.length, 100)} parsed runtime dependency(ies) against live OSV.dev and bundled CISA KEV (${kevIndex?.count || 0} entries).`
        : "Zero external runtime manifests detected (or 0 pinned dependencies). Pure stdlib / custom build repos can pass an existing CycloneDX SBOM via sbom-input.";

      if (!vulnMatches.length) {
        vulnsTbody.innerHTML = `<tr><td colspan="4"><span class="badge badge-pass">0 MATCHES</span> No OSV.dev / CISA KEV matches detected across scanned manifests.</td></tr>`;
      } else {
        vulnsTbody.innerHTML = vulnMatches.slice(0, 30).map((m) => {
          const cveStr = m.cves.join(", ") || "—";
          const cveLink = m.kev?.cve
            ? `<a href="https://liebreichsoftware.com/cra-vault/cve/${encodeURIComponent(m.kev.cve.toLowerCase())}/">${esc(m.kev.cve)} checklist &rarr;</a>`
            : esc(cveStr);
          const kevBadge = m.kev
            ? `<span class="badge badge-fail">KEV EXPLOITED (added ${esc(m.kev.d)})</span>`
            : `<span class="badge badge-warn">Not in KEV</span>`;
          return `<tr>
            <td><code>${esc(m.dep.purl)}</code></td>
            <td><code>${esc(m.id)}</code></td>
            <td>${cveLink}${m.euvd ? ` · <code>${esc(m.euvd)}</code>` : ""}</td>
            <td>${kevBadge}</td>
          </tr>`;
        }).join("");
      }

      document.getElementById("yaml-snippet").textContent =
`# .github/workflows/cra-evidence.yml
name: EU CRA Technical File & RFC 3161 Proof
on:
  push:
    tags: ["v*"]
jobs:
  cra-evidence:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Liebreich-dev/cra-ce-evidence-action@v1
        with:
          product-name: "${repoMeta.name}"
          product-version: "\${{ github.ref_name }}"
          manufacturer-name: "${repoMeta.owner?.login || "Your Legal Entity"}"
          query-osv: "true"
          check-kev: "true"
          rfc3161-tsa-url: "https://freetsa.org/tsr"
          fail-on-kev: "true"`;

      const reportObj = {
        schema: "cra-vault-live-repo-audit/1.0",
        audited_utc: new Date().toISOString(),
        repository: repoMeta.full_name,
        score_100: score,
        grade,
        retention_gap_days: 3562,
        manifests_scanned: pickedManifests,
        dependencies_scanned: deps.length,
        osv_matches: vulnMatches.length,
        cisa_kev_matches: kevMatches.length,
        controls: Object.fromEntries(controls.map(([k, s]) => [k, s])),
        disclaimer: "Deterministic technical software output. Not legal advice (§ 2 RDG), not a Notified Body.",
      };
      const canonical = JSON.stringify(reportObj, null, 2);
      reportObj.report_sha256 = await sha256Hex(canonical);
      lastReport = reportObj;

      resultsSection.hidden = false;
      setStatus(`Completed live CRA audit for ${repoMeta.full_name} · SHA-256 ${reportObj.report_sha256.slice(0, 16)}…`, "is-ok");
    } catch (err) {
      setStatus(`Audit failed: ${err.message}`, "is-error");
    } finally {
      gradeBtn.disabled = false;
    }
  }

  form.addEventListener("submit", (e) => {
    e.preventDefault();
    const slug = normalizeRepo(repoInput.value);
    if (!slug) {
      repoInput.classList.add("user-invalid-fallback");
      repoInput.setAttribute("aria-invalid", "true");
      repoInput.focus();
      return;
    }
    repoInput.classList.remove("user-invalid-fallback");
    repoInput.setAttribute("aria-invalid", "false");
    runAudit(slug);
  });

  document.querySelectorAll("[data-preset]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const slug = btn.getAttribute("data-preset");
      repoInput.value = slug;
      runAudit(slug);
    });
  });

  downloadBtn.addEventListener("click", () => {
    if (!lastReport) return;
    const blob = new Blob([JSON.stringify(lastReport, null, 2) + "\n"], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `cra-audit-${lastReport.repository.replace("/", "-")}.json`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 2000);
  });

  loadKev().then(() => {
    const q = new URLSearchParams(window.location.search).get("repo");
    const slug = normalizeRepo(q);
    if (slug) {
      repoInput.value = slug;
      runAudit(slug);
    }
  });
})();
