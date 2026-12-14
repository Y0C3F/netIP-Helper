/* ============================================================================
   netIP-Helper — Network Intelligence & Subnet Utility Suite
   5 Unified Tools:
     1. Public IP Analyzer (IPinfo.io / ipwho.is / ipapi.co / Offline DB + OSINT)
     2. IP / Subnet Analyzer (v4/v6 Validator, Normalizer & Public/Private)
     3. CIDR & Subnet Calculator (IPv4 & IPv6)
     4. Port Info & Validator (Ports, Ranges & Well-Known Database)
     5. Membership & Overlap Check (A in B + Batch Overlap Matrix)
   ============================================================================ */

(() => {
  const IPINFO_TOKEN_STORAGE_KEY = "netip_helper_ipinfo_api_token";
  const HISTORY_MAX = 30;
  let sessionHistory = [];
  let lastBatchResults = [];
  let lastPubIPResults = [];
  const pubIPCache = new Map();

  const KNOWN_PUBLIC_INFRA = [
    { match: (ip) => ip === "8.8.8.8" || ip === "8.8.4.4", org: "AS15169 Google LLC", hostname: "dns.google", country: "US", city: "Mountain View", region: "California", timezone: "America/Los_Angeles", note: "Google Public DNS (Anycast)" },
    { match: (ip) => ip === "1.1.1.1" || ip === "1.0.0.1", org: "AS13335 Cloudflare, Inc.", hostname: "one.one.one.one", country: "US", city: "San Francisco", region: "California", timezone: "America/Los_Angeles", note: "Cloudflare 1.1.1.1 DNS (Anycast)" },
    { match: (ip) => ip === "9.9.9.9" || ip === "149.112.112.112", org: "AS19281 Quad9 / Packet Clearing House", hostname: "dns.quad9.net", country: "CH", city: "Zurich", region: "Zurich", timezone: "Europe/Zurich", note: "Quad9 Security DNS (Anycast)" },
    { match: (ip) => ip === "208.67.222.222" || ip === "208.67.220.220", org: "AS36692 Cisco OpenDNS, LLC", hostname: "resolver1.opendns.com", country: "US", city: "San Francisco", region: "California", timezone: "America/Los_Angeles", note: "Cisco Umbrella / OpenDNS" },
    { match: (ip) => IPMath.ipInRange(ip, "104.16.0.0/12") || IPMath.ipInRange(ip, "172.64.0.0/13"), org: "AS13335 Cloudflare, Inc.", hostname: "cdn.cloudflare.net", country: "US", city: "San Francisco", region: "California", timezone: "America/Los_Angeles", note: "Cloudflare Edge CDN / WAF" },
    { match: (ip) => IPMath.ipInRange(ip, "13.64.0.0/11") || IPMath.ipInRange(ip, "20.0.0.0/8") || IPMath.ipInRange(ip, "40.64.0.0/10") || IPMath.ipInRange(ip, "52.96.0.0/12"), org: "AS8075 Microsoft Corporation", hostname: "azure.microsoft.com", country: "US", city: "Redmond", region: "Washington", timezone: "America/Los_Angeles", note: "Microsoft Azure / M365 Cloud" },
    { match: (ip) => IPMath.ipInRange(ip, "3.0.0.0/8") || IPMath.ipInRange(ip, "18.0.0.0/8") || IPMath.ipInRange(ip, "54.0.0.0/8"), org: "AS16509 Amazon.com, Inc. (AWS)", hostname: "amazonaws.com", country: "US", city: "Seattle", region: "Washington", timezone: "America/Los_Angeles", note: "Amazon Web Services (AWS)" },
    { match: (ip) => IPMath.ipInRange(ip, "34.0.0.0/8") || IPMath.ipInRange(ip, "35.184.0.0/13") || IPMath.ipInRange(ip, "142.250.0.0/15"), org: "AS15169 Google LLC", hostname: "1e100.net", country: "US", city: "Mountain View", region: "California", timezone: "America/Los_Angeles", note: "Google Cloud / Edge" },
    { match: (ip) => IPMath.ipInRange(ip, "23.0.0.0/12") || IPMath.ipInRange(ip, "184.24.0.0/13"), org: "AS20940 Akamai International B.V.", hostname: "deploy.static.akamaitechnologies.com", country: "NL", city: "Amsterdam", region: "Noord-Holland", timezone: "Europe/Amsterdam", note: "Akamai CDN" },
  ];

  const esc = (s) =>
    String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  function notifyToast(message, type = "info") {
    const container = document.getElementById("toast-container");
    if (!container) return;
    const el = document.createElement("div");
    el.className = `np-toast np-toast-${type}`;
    const icon = type === "success" ? "✓" : type === "error" ? "✕" : type === "warning" ? "!" : "i";
    el.innerHTML = `<span class="np-toast-icon">${icon}</span><span>${esc(message)}</span>`;
    container.appendChild(el);
    setTimeout(() => {
      el.classList.add("np-toast-hide");
      setTimeout(() => el.remove(), 250);
    }, 3200);
  }

  function dlBlob(content, fname, mime) {
    const blob = content instanceof Blob ? content : new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = fname;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function copyTextarea(id) {
    const el = document.getElementById(id);
    if (!el || !el.value) {
      notifyToast("Nothing to copy yet.", "warning");
      return;
    }
    navigator.clipboard
      .writeText(el.value)
      .then(() => notifyToast("Copied report to clipboard", "success"))
      .catch(() => notifyToast("Clipboard copy failed", "error"));
  }

  function addHistory(tool, summary) {
    const now = new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
    sessionHistory.unshift({ time: now, tool, summary });
    if (sessionHistory.length > HISTORY_MAX) sessionHistory.pop();
    renderHistory();
  }

  function renderHistory() {
    const countEl = document.getElementById("np-history-count");
    if (countEl) countEl.textContent = String(sessionHistory.length);
    const listEl = document.getElementById("np-history-list");
    if (!listEl) return;
    listEl.innerHTML =
      sessionHistory
        .map(
          (h) => `
      <div class="np-history-item">
        <div class="flex items-center justify-between gap-2">
          <span class="np-pill np-pill-blue">${esc(h.tool)}</span>
          <span class="text-[11px] font-mono text-slate-400">${esc(h.time)}</span>
        </div>
        <div class="text-xs text-slate-700 mt-1.5">${esc(h.summary)}</div>
      </div>`
        )
        .join("") || '<div class="text-xs text-slate-400 text-center py-6">No operations recorded in this session yet.</div>';
  }

  // ── Navigation ─────────────────────────────────────────────────────────────
  const VIEW_META = {
    pubanalyzer: { title: "Public IP Analyzer", subtitle: "Multi-source IPinfo / OSINT Geolocation, ASN & Threat Intelligence" },
    analyzer: { title: "IP / Subnet Analyzer (v4/v6)", subtitle: "Batch IPv4 & IPv6 Validator, Normalizer & Public/Private Classifier" },
    cidrcalc: { title: "CIDR & Subnet Calculator", subtitle: "Exact Network, Broadcast, Netmask, Wildcard & Usable Host Range" },
    portinfo: { title: "Port Info & Validator", subtitle: "Port & Range Validator with Risk Profile + Well-Known Ports Reference" },
    overlap: { title: "Membership & Overlap Check", subtitle: "IP-in-Subnet Containment & Batch CIDR Overlap Matrix" },
  };

  function switchView(viewId) {
    document.querySelectorAll(".np-nav-item").forEach((btn) => btn.classList.toggle("active", btn.dataset.view === viewId));
    document.querySelectorAll(".np-view").forEach((sec) => sec.classList.toggle("active", sec.id === `view-${viewId}`));
    const meta = VIEW_META[viewId] || VIEW_META.pubanalyzer;
    const tEl = document.getElementById("np-view-title");
    const sEl = document.getElementById("np-view-subtitle");
    if (tEl) tEl.textContent = meta.title;
    if (sEl) sEl.textContent = meta.subtitle;
  }

  // ── 1. Public IP Analyzer ──────────────────────────────────────────────────
  function getIpinfoToken() {
    const inp = document.getElementById("pub-ipinfo-token");
    if (inp && inp.value.trim()) return inp.value.trim();
    try {
      return localStorage.getItem(IPINFO_TOKEN_STORAGE_KEY) || "";
    } catch {
      return "";
    }
  }

  function saveIpinfoToken(val) {
    try {
      localStorage.setItem(IPINFO_TOKEN_STORAGE_KEY, String(val || "").trim());
    } catch {}
  }

  async function fetchWithTimeout(url, timeoutMs = 4500) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    try {
      const res = await fetch(url, { method: "GET", headers: { Accept: "application/json" }, signal: ctrl.signal });
      clearTimeout(timer);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      return await res.json();
    } catch (e) {
      clearTimeout(timer);
      throw e;
    }
  }

  function lookupOfflineInfra(ip) {
    for (const item of KNOWN_PUBLIC_INFRA) {
      try {
        if (item.match(ip)) {
          return {
            ip,
            hostname: item.hostname,
            org: item.org,
            country: item.country,
            region: item.region,
            city: item.city,
            loc: "—",
            timezone: item.timezone,
            note: item.note,
            source: "Built-in Infrastructure DB",
          };
        }
      } catch {}
    }
    return null;
  }

  async function fetchPublicIPIntel(ip) {
    if (pubIPCache.has(ip)) return pubIPCache.get(ip);
    const token = getIpinfoToken();

    try {
      const url = token
        ? `https://ipinfo.io/${encodeURIComponent(ip)}/json?token=${encodeURIComponent(token)}`
        : `https://ipinfo.io/${encodeURIComponent(ip)}/json`;
      const data = await fetchWithTimeout(url, 4200);
      if (data && (data.ip || data.org || data.country) && !data.error) {
        const info = {
          ip: data.ip || ip,
          hostname: data.hostname || (data.company && data.company.domain) || "—",
          org: data.org || (data.asn ? `${data.asn.asn} ${data.asn.name}` : "—"),
          country: data.country || "—",
          region: data.region || "—",
          city: data.city || "—",
          loc: data.loc || "—",
          timezone: data.timezone || "—",
          note: data.anycast ? "Anycast Network" : "Publicly Routable",
          source: "ipinfo.io",
        };
        pubIPCache.set(ip, info);
        return info;
      }
    } catch {}

    try {
      const data = await fetchWithTimeout(`https://ipwho.is/${encodeURIComponent(ip)}`, 4200);
      if (data && data.success !== false && (data.country_code || data.connection)) {
        const conn = data.connection || {};
        const asnStr = conn.asn ? `AS${conn.asn}` : "";
        const orgName = conn.org || conn.isp || "—";
        const info = {
          ip: data.ip || ip,
          hostname: conn.domain || "—",
          org: `${asnStr} ${orgName}`.trim() || "—",
          country: data.country_code ? `${data.country_code} (${data.country || ""})` : data.country || "—",
          region: data.region || "—",
          city: data.city || "—",
          loc: data.latitude && data.longitude ? `${data.latitude},${data.longitude}` : "—",
          timezone: data.timezone && data.timezone.id ? data.timezone.id : "—",
          note: data.type ? `${data.type} Public` : "Publicly Routable",
          source: "ipwho.is",
        };
        pubIPCache.set(ip, info);
        return info;
      }
    } catch {}

    try {
      const data = await fetchWithTimeout(`https://ipapi.co/${encodeURIComponent(ip)}/json/`, 4000);
      if (data && !data.error && (data.org || data.country_name)) {
        const info = {
          ip: data.ip || ip,
          hostname: data.network || "—",
          org: `${data.asn || ""} ${data.org || ""}`.trim() || "—",
          country: data.country_code ? `${data.country_code} (${data.country_name || ""})` : "—",
          region: data.region || "—",
          city: data.city || "—",
          loc: data.latitude && data.longitude ? `${data.latitude},${data.longitude}` : "—",
          timezone: data.timezone || "—",
          note: data.version || "Publicly Routable",
          source: "ipapi.co",
        };
        pubIPCache.set(ip, info);
        return info;
      }
    } catch {}

    const offline = lookupOfflineInfra(ip);
    if (offline) {
      pubIPCache.set(ip, offline);
      return offline;
    }

    return {
      ip,
      hostname: "Requires internet / IPinfo access",
      org: "Unresolved (Use OSINT links →)",
      country: "—",
      region: "—",
      city: "—",
      loc: "—",
      timezone: "—",
      note: "Publicly Routable (Offline)",
      source: "Offline Fallback",
    };
  }

  function extractCandidateIPs(rawText) {
    const directTokens = rawText
      .split(/[,;\s\r\n]+/)
      .map((x) => x.trim().replace(/^["'(\[]+|["')\].,;]+$/g, ""))
      .filter(Boolean);
    const results = [];
    const ipv4Regex = /\b(?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?\b/g;
    directTokens.forEach((tok) => {
      if (tok.includes(":") || /^\d{1,3}(?:\.\d{1,3}){3}/.test(tok)) {
        results.push(tok);
      } else {
        const m = tok.match(ipv4Regex);
        if (m) results.push(...m);
      }
    });
    return results;
  }

  async function runPublicIPAnalyzer() {
    const raw = document.getElementById("pub-input")?.value.trim();
    if (!raw) {
      notifyToast("Enter at least one IP address or log snippet.", "warning");
      return;
    }
    const tokenInp = document.getElementById("pub-ipinfo-token");
    if (tokenInp) saveIpinfoToken(tokenInp.value);

    const rawTokens = extractCandidateIPs(raw);
    if (!rawTokens.length) {
      notifyToast("No recognizable IPv4 or IPv6 addresses found.", "error");
      return;
    }

    const freqMap = new Map();
    const classifiedMap = new Map();
    const nonPublicList = [];

    rawTokens.forEach((tok) => {
      const cls = IPMath.classifyIP(tok);
      if (!cls) return;
      const cleanIp = cls.normalized && cls.normalized !== "—" ? cls.normalized.split("/")[0] : tok.split("/")[0];
      if (cls.type === "Public") {
        freqMap.set(cleanIp, (freqMap.get(cleanIp) || 0) + 1);
        if (!classifiedMap.has(cleanIp)) classifiedMap.set(cleanIp, cls);
      } else {
        nonPublicList.push({ input: tok, type: cls.type, detail: cls.detail });
      }
    });

    const uniquePublicIPs = Array.from(freqMap.keys());
    document.getElementById("pub-stat-total").textContent = String(rawTokens.length);
    document.getElementById("pub-stat-unique").textContent = String(uniquePublicIPs.length);
    document.getElementById("pub-stat-private").textContent = String(nonPublicList.length);
    document.getElementById("pub-stat-status").textContent = uniquePublicIPs.length ? "Querying..." : "No Public IPs";

    const tbody = document.getElementById("pub-table-body");
    const outArea = document.getElementById("pub-output");
    const runBtn = document.getElementById("btn-pub-analyze");
    if (runBtn) runBtn.disabled = true;

    if (!uniquePublicIPs.length) {
      tbody.innerHTML = `<tr><td colspan="6" class="text-center py-6 text-slate-400">No publicly routable IP addresses found (${nonPublicList.length} private/non-public entries filtered).</td></tr>`;
    } else {
      tbody.innerHTML = `<tr><td colspan="6" class="text-center py-6 text-sky-600 font-medium">Querying IPinfo / OSINT providers for ${uniquePublicIPs.length} unique public IP(s)...</td></tr>`;
    }

    lastPubIPResults = [];
    const maxLookup = Math.min(uniquePublicIPs.length, 30);
    for (let i = 0; i < maxLookup; i += 5) {
      const slice = uniquePublicIPs.slice(i, i + 5);
      const batchData = await Promise.all(slice.map((ip) => fetchPublicIPIntel(ip)));
      batchData.forEach((info) => {
        const cls = classifiedMap.get(info.ip) || { version: info.ip.includes(":") ? "IPv6" : "IPv4" };
        lastPubIPResults.push({ ...info, version: cls.version, count: freqMap.get(info.ip) || 1 });
      });
    }

    for (let i = maxLookup; i < uniquePublicIPs.length; i++) {
      const ip = uniquePublicIPs[i];
      const offline = lookupOfflineInfra(ip);
      lastPubIPResults.push({
        ip,
        version: ip.includes(":") ? "IPv6" : "IPv4",
        count: freqMap.get(ip) || 1,
        hostname: offline ? offline.hostname : "Batch limit (>30) — use links",
        org: offline ? offline.org : "Use OSINT links →",
        country: offline ? offline.country : "—",
        region: offline ? offline.region : "—",
        city: offline ? offline.city : "—",
        loc: "—",
        timezone: offline ? offline.timezone : "—",
        note: "Publicly Routable",
        source: offline ? offline.source : "Direct OSINT Link",
      });
    }

    if (runBtn) runBtn.disabled = false;
    document.getElementById("pub-stat-status").textContent = `${lastPubIPResults.length} Enriched`;

    if (lastPubIPResults.length > 0) {
      tbody.innerHTML = lastPubIPResults
        .map((r, idx) => {
          const encIp = encodeURIComponent(r.ip);
          const locStr = [r.city, r.region, r.country].filter((x) => x && x !== "—").join(", ") || "—";
          return `
          <tr>
            <td class="font-mono text-slate-400">${idx + 1}</td>
            <td>
              <div class="flex items-center gap-1.5">
                <code class="font-bold text-slate-800">${esc(r.ip)}</code>
                <span class="np-pill np-pill-blue">×${r.count}</span>
              </div>
              <div class="text-[11px] text-slate-500 mt-0.5">${esc(r.version)} · ${esc(r.note)}</div>
            </td>
            <td>
              <div class="font-semibold text-blue-700">${esc(r.org)}</div>
              <div class="text-[11px] text-slate-400 mt-0.5">${esc(r.source)}</div>
            </td>
            <td><code class="text-xs text-slate-700">${esc(r.hostname)}</code></td>
            <td>
              <div class="font-medium text-slate-800">${esc(locStr)}</div>
              <div class="text-[11px] text-slate-400">${esc(r.timezone)}${r.loc !== "—" ? ` · ${esc(r.loc)}` : ""}</div>
            </td>
            <td>
              <div class="flex flex-wrap gap-1">
                <a class="np-osint-link" href="https://ipinfo.io/${encIp}" target="_blank" rel="noopener noreferrer">IPinfo ↗</a>
                <a class="np-osint-link" href="https://www.abuseipdb.com/check/${encIp}" target="_blank" rel="noopener noreferrer">AbuseIPDB ↗</a>
                <a class="np-osint-link" href="https://www.virustotal.com/gui/ip-address/${encIp}" target="_blank" rel="noopener noreferrer">VirusTotal ↗</a>
                <a class="np-osint-link" href="https://www.shodan.io/host/${encIp}" target="_blank" rel="noopener noreferrer">Shodan ↗</a>
                <a class="np-osint-link" href="https://bgp.he.net/ip/${encIp}" target="_blank" rel="noopener noreferrer">BGP.he ↗</a>
              </div>
            </td>
          </tr>`;
        })
        .join("");
    }

    let report = `PUBLIC IP INTELLIGENCE & OSINT REPORT\n` + "=".repeat(68) + `\n`;
    report += `Tokens: ${rawTokens.length} | Unique Public IPs: ${uniquePublicIPs.length} | Non-Public Filtered: ${nonPublicList.length}\n\n`;
    if (lastPubIPResults.length) {
      report += `[1] ENRICHED PUBLIC IPs (${lastPubIPResults.length})\n` + "-".repeat(68) + `\n`;
      lastPubIPResults.forEach((r, i) => {
        const locStr = [r.city, r.region, r.country].filter((x) => x && x !== "—").join(", ") || "—";
        report += `${i + 1}. ${r.ip} [${r.version}] (×${r.count})\n   Org/ASN: ${r.org}\n   Hostname: ${r.hostname}\n   Location: ${locStr} (${r.timezone})\n\n`;
      });
    }
    if (nonPublicList.length) {
      report += `[2] FILTERED NON-PUBLIC ADDRESSES (${nonPublicList.length})\n` + "-".repeat(68) + `\n`;
      nonPublicList.forEach((np) => {
        report += `   • ${np.input} — ${np.type} (${np.detail})\n`;
      });
    }
    if (outArea) outArea.value = report;

    addHistory("Public IP Analyzer", `${uniquePublicIPs.length} public IP(s) enriched, ${nonPublicList.length} internal filtered`);
    notifyToast(`Enriched ${uniquePublicIPs.length} public IP(s)`, "success");
  }

  function exportPubIPCSV() {
    if (!lastPubIPResults.length) {
      notifyToast("Run Public IP Analysis before exporting.", "warning");
      return;
    }
    let csv = "IP;Version;Occurrences;Organization_ASN;Hostname;Country;Region;City;Coordinates;Timezone;Source\n";
    lastPubIPResults.forEach((r) => {
      csv += `"${r.ip}";"${r.version}";"${r.count}";"${String(r.org || "").replace(/"/g, '""')}";"${String(r.hostname || "").replace(/"/g, '""')}";"${r.country}";"${r.region}";"${r.city}";"${r.loc}";"${r.timezone}";"${r.source}"\n`;
    });
    dlBlob("\uFEFF" + csv, `netIP-Helper_Public_IP_${new Date().toISOString().slice(0, 10)}.csv`, "text/csv;charset=utf-8;");
    notifyToast("Exported Public IP CSV", "success");
  }

  // ── 2. IP / Subnet Analyzer (v4/v6) ────────────────────────────────────────
  function runIPSubnetAnalyzer() {
    const raw = document.getElementById("ana-input")?.value.trim();
    if (!raw) {
      notifyToast("Enter IPv4 or IPv6 addresses/subnets.", "warning");
      return;
    }
    const ips = raw.split(/[,;\n]+/).map((x) => x.trim()).filter(Boolean);
    let report = "IPv4 / IPv6 ANALYSIS & CLASSIFICATION REPORT\n" + "=".repeat(64) + "\n\n";
    let privCount = 0;
    let pubCount = 0;
    let invalidCount = 0;
    let v6Count = 0;
    lastBatchResults = [];

    ips.forEach((ip) => {
      const cls = IPMath.classifyIP(ip);
      if (!cls) return;
      lastBatchResults.push(cls);
      if (cls.version === "IPv6") v6Count++;
      if (cls.type === "Private") privCount++;
      else if (cls.type === "Public") pubCount++;
      else if (cls.type === "Invalid") invalidCount++;
      report += `• ${cls.input}  →  ${cls.normalized} [${cls.version}]\n  Type: ${cls.type} | ${cls.detail}\n\n`;
    });

    report += "-".repeat(64) + `\nSummary: ${pubCount} Public | ${privCount} Private | ${v6Count} IPv6 | ${invalidCount} Invalid | ${ips.length} Total`;
    document.getElementById("ana-output").value = report;
    document.getElementById("ana-stat-total").textContent = String(ips.length);
    document.getElementById("ana-stat-public").textContent = String(pubCount);
    document.getElementById("ana-stat-private").textContent = String(privCount);
    document.getElementById("ana-stat-invalid").textContent = String(invalidCount);

    document.getElementById("ana-table-body").innerHTML =
      lastBatchResults
        .map((r, idx) => {
          const pillCls =
            r.type === "Private"
              ? "np-pill-emerald"
              : r.type === "Public"
                ? "np-pill-blue"
                : r.type === "Invalid"
                  ? "np-pill-rose"
                  : "np-pill-amber";
          return `
          <tr>
            <td class="font-mono text-slate-400">${idx + 1}</td>
            <td><code class="text-slate-700">${esc(r.input)}</code></td>
            <td><code class="font-semibold text-slate-900">${esc(r.normalized)}</code></td>
            <td><span class="np-pill np-pill-slate">${esc(r.version)}</span></td>
            <td><span class="np-pill ${pillCls}">${esc(r.type)}</span></td>
            <td class="text-xs text-slate-500">${esc(r.detail)}</td>
          </tr>`;
        })
        .join("") || '<tr><td colspan="6" class="text-center py-6 text-slate-400">No entries analyzed.</td></tr>';

    addHistory("IP / Subnet Analyzer", `${ips.length} entries (${pubCount} public, ${privCount} private, ${invalidCount} invalid)`);
    notifyToast(`Analyzed ${ips.length} address(es)`, "success");
  }

  function exportIPAnalysisCSV() {
    if (!lastBatchResults.length) {
      notifyToast("Run IP / Subnet Analyzer first.", "warning");
      return;
    }
    let csv = "Input;Normalized;Version;Classification;Detail\n";
    lastBatchResults.forEach((r) => {
      csv += `"${r.input}";"${r.normalized}";"${r.version}";"${r.type}";"${r.detail}"\n`;
    });
    dlBlob("\uFEFF" + csv, `netIP-Helper_IP_Classification_${new Date().toISOString().slice(0, 10)}.csv`, "text/csv;charset=utf-8;");
    notifyToast("Exported IP Classification CSV", "success");
  }

  function exportIPAnalysisTXT() {
    const out = document.getElementById("ana-output")?.value;
    if (!out) {
      notifyToast("Run IP / Subnet Analyzer first.", "warning");
      return;
    }
    dlBlob(out, `netIP-Helper_IP_Classification_${new Date().toISOString().slice(0, 10)}.txt`, "text/plain;charset=utf-8;");
    notifyToast("Exported IP Classification TXT", "success");
  }

  // ── 3. CIDR & Subnet Calculator ────────────────────────────────────────────
  function runCIDRCalculator() {
    const inp = document.getElementById("cidr-input")?.value.trim();
    const out = document.getElementById("cidr-result");
    if (!inp || !out) return;

    if (inp.includes(":")) {
      const v6 = IPMath.parseIPv6(inp);
      if (!v6.valid) {
        out.innerHTML = `<div class="np-alert np-alert-error">✕ ${esc(v6.error)}</div>`;
        return;
      }
      out.innerHTML = `
        <div class="np-kv-grid">
          <div class="np-kv-box"><span>Canonical Compressed (RFC 5952)</span><strong><code>${esc(v6.compressed)}</code></strong></div>
          <div class="np-kv-box"><span>Full Expanded Address</span><strong><code>${esc(v6.expanded)}</code></strong></div>
          <div class="np-kv-box"><span>Prefix Length</span><strong>/${v6.prefix}</strong></div>
          <div class="np-kv-box"><span>Address Scope</span><strong><span class="np-pill np-pill-blue">${esc(v6.scope)}</span></strong></div>
        </div>`;
      addHistory("CIDR Calculator (IPv6)", v6.compressed);
      notifyToast(`Calculated IPv6 ${v6.compressed}`, "success");
      return;
    }

    const res = IPMath.calcSubnetV4(inp);
    if (!res.valid) {
      out.innerHTML = `<div class="np-alert np-alert-error">✕ ${esc(res.error)}</div>`;
      return;
    }
    const cls = IPMath.classifyIP(res.networkAddress);
    const pct = Math.round((res.prefix / 32) * 100);
    out.innerHTML = `
      <div class="mb-4">
        <div class="flex justify-between text-xs text-slate-500 mb-1">
          <span>Prefix Mask Density (/${res.prefix})</span>
          <span class="font-semibold text-blue-700">${cls ? esc(cls.type) : "IPv4"}</span>
        </div>
        <div class="np-progress-track"><div class="np-progress-fill" style="width:${pct}%"></div></div>
      </div>
      <div class="np-kv-grid">
        <div class="np-kv-box"><span>Normalized CIDR</span><strong><code>${esc(res.normalizedCidr)}</code></strong></div>
        <div class="np-kv-box"><span>Network Address</span><strong><code>${esc(res.networkAddress)}</code></strong></div>
        <div class="np-kv-box"><span>Broadcast Address</span><strong><code>${esc(res.broadcastAddress)}</code></strong></div>
        <div class="np-kv-box"><span>Subnet Mask</span><strong><code>${esc(res.subnetMask)}</code> (/${res.prefix})</strong></div>
        <div class="np-kv-box"><span>Wildcard Mask</span><strong><code>${esc(res.wildcardMask)}</code></strong></div>
        <div class="np-kv-box"><span>Usable Host Range</span><strong><code>${esc(res.firstHost)} – ${esc(res.lastHost)}</code></strong></div>
        <div class="np-kv-box"><span>Usable Hosts</span><strong>${res.usableHosts.toLocaleString()}</strong></div>
        <div class="np-kv-box"><span>Total Addresses</span><strong>${res.totalAddresses.toLocaleString()}</strong></div>
      </div>`;
    addHistory("CIDR Calculator", `${res.normalizedCidr} (${res.firstHost} – ${res.lastHost})`);
    notifyToast(`Calculated ${res.normalizedCidr}`, "success");
  }

  let lastV6Split = null;

  function runIPv6Splitter() {
    const baseInp = document.getElementById("v6-split-base")?.value.trim();
    const tgt = Number(document.getElementById("v6-split-target")?.value || 64);
    const out = document.getElementById("v6-split-result");
    if (!baseInp || !out) return;

    const res = IPMath.splitIPv6Prefix(baseInp, tgt, 64);
    if (!res.valid) {
      lastV6Split = null;
      out.innerHTML = `<div class="np-alert np-alert-error">✕ ${esc(res.error)}</div>`;
      return;
    }
    lastV6Split = res;

    const rows = res.subnets
      .map(
        (s) => `
        <tr>
          <td class="font-mono text-slate-500">${s.index}</td>
          <td><code>${esc(s.cidr)}</code></td>
          <td class="font-mono text-xs text-slate-700">${esc(s.firstAddr)}</td>
          <td class="font-mono text-xs text-slate-700">${esc(s.lastAddr)}</td>
          <td class="font-mono text-[11px] text-slate-500">${esc(s.expanded)}</td>
        </tr>`
      )
      .join("");

    out.innerHTML = `
      <div class="np-kv-grid mb-4">
        <div class="np-kv-box"><span>Normalized Base Prefix</span><strong><code>${esc(res.baseCidr)}</code></strong></div>
        <div class="np-kv-box"><span>Target Subnet Prefix</span><strong>/${res.targetPrefix}</strong></div>
        <div class="np-kv-box"><span>Total /${res.targetPrefix} Subnets</span><strong>${Number(res.totalSubnets) <= 1e15 ? Number(res.totalSubnets).toLocaleString() : esc(res.totalSubnets)}</strong></div>
        <div class="np-kv-box"><span>Displayed Preview</span><strong>First ${res.displayed} subnets (RFC 5952)</strong></div>
      </div>
      <div class="overflow-x-auto max-h-80 overflow-y-auto rounded-xl border border-slate-200">
        <table class="np-table">
          <thead><tr><th>#</th><th>Subnet CIDR</th><th>First Address</th><th>Last Address</th><th>Expanded</th></tr></thead>
          <tbody>${rows}</tbody>
        </table>
      </div>`;
    addHistory("IPv6 Splitter", `${res.baseCidr} → /${res.targetPrefix} (${res.totalSubnets} subnets)`);
  }

  // ── 4. Port Info & Validator ───────────────────────────────────────────────
  function renderPortsTable(filter = "") {
    const tbody = document.getElementById("port-db-body");
    if (!tbody) return;
    const q = filter.trim().toLowerCase();
    const filtered = WELL_KNOWN_PORTS.filter(
      (p) => !q || String(p.port).includes(q) || p.name.toLowerCase().includes(q) || p.desc.toLowerCase().includes(q) || p.proto.toLowerCase().includes(q)
    );
    tbody.innerHTML =
      filtered
        .map((p) => {
          const risky = RISKY_PORTS[p.port];
          const pill = risky
            ? `<span class="np-pill ${risky.risk === "critical" ? "np-pill-rose" : "np-pill-amber"}">${esc(risky.risk.toUpperCase())}: ${esc(risky.reason)}</span>`
            : '<span class="np-pill np-pill-emerald">Standard</span>';
          return `
          <tr>
            <td class="font-mono font-bold text-slate-800">${p.port}</td>
            <td><span class="np-pill np-pill-blue">${esc(p.proto)}</span></td>
            <td class="font-semibold text-slate-800">${esc(p.name)}</td>
            <td class="text-slate-600">${esc(p.desc)}</td>
            <td>${pill}</td>
          </tr>`;
        })
        .join("") || '<tr><td colspan="5" class="text-center py-6 text-slate-400">No ports match your search.</td></tr>';
  }

  function runPortValidator() {
    const raw = document.getElementById("port-validate-input")?.value.trim();
    const out = document.getElementById("port-validate-result");
    if (!raw || !out) return;
    const tokens = raw.split(/[,;\r\n]+/).map((x) => x.trim()).filter(Boolean);
    const rowsHtml = tokens
      .map((tok) => {
        const v = IPMath.validatePortOrRange(tok);
        if (!v.valid) {
          return `<tr><td><code>${esc(tok)}</code></td><td><span class="np-pill np-pill-rose">Invalid</span></td><td>—</td><td>—</td><td>0</td><td colspan="2" class="text-rose-600">${esc(v.error)}</td></tr>`;
        }
        const riskCls = v.riskLevel === "critical" ? "np-pill-rose" : v.riskLevel === "high" || v.riskLevel === "medium" ? "np-pill-amber" : "np-pill-emerald";
        return `
        <tr>
          <td><code>${esc(v.input)}</code></td>
          <td><span class="np-pill np-pill-emerald">Valid</span></td>
          <td><span class="np-pill np-pill-blue">${esc(v.proto)}</span></td>
          <td class="font-mono font-bold">${v.portStart === v.portEnd ? v.portStart : `${v.portStart}–${v.portEnd}`}</td>
          <td class="font-mono">${v.count.toLocaleString()}</td>
          <td><div class="font-medium text-slate-800">${esc(v.type)}</div><div class="text-[11px] text-slate-400">${esc(v.serviceName)}</div></td>
          <td><span class="np-pill ${riskCls}">${esc(v.riskNote)}</span></td>
        </tr>`;
      })
      .join("");

    out.innerHTML = `
      <div class="overflow-x-auto">
        <table class="np-table">
          <thead><tr><th>Input</th><th>Status</th><th>Protocol</th><th>Port / Range</th><th>Count</th><th>Classification</th><th>Risk Profile</th></tr></thead>
          <tbody>${rowsHtml}</tbody>
        </table>
      </div>`;
    addHistory("Port Validator", `Validated ${tokens.length} port/range token(s)`);
    notifyToast(`Validated ${tokens.length} port expression(s)`, "success");
  }

  // ── 5. Membership & Overlap Check ──────────────────────────────────────────
  function runCompareSubnets() {
    const a = document.getElementById("cmp-a")?.value.trim();
    const b = document.getElementById("cmp-b")?.value.trim();
    const out = document.getElementById("cmp-result");
    if (!a || !b || !out) return;

    const cmp = IPMath.compareSubnetsV4(a, b);
    if (!cmp.valid) {
      out.innerHTML = `<div class="np-alert np-alert-error">✕ ${esc(cmp.error)}</div>`;
      return;
    }
    const mem = IPMath.ipInSubnetV4(a, b);
    out.innerHTML = `
      <div class="np-alert ${cmp.overlap ? "np-alert-warn" : "np-alert-ok"}">
        <div class="space-y-1">
          <div class="flex items-center gap-2">
            <span class="np-pill ${cmp.overlap ? "np-pill-amber" : "np-pill-emerald"}">${esc(cmp.relation)}</span>
            <strong>${cmp.overlap ? "Subnets / IPs OVERLAP" : "Disjoint (No Overlap)"}</strong>
          </div>
          <div>${esc(cmp.detail)}</div>
          <div class="text-xs opacity-85"><strong>Membership (A in B):</strong> ${esc(mem.detail)}</div>
        </div>
      </div>`;
    addHistory("Membership & Compare", `${a} vs ${b} → ${cmp.relation}`);
  }

  function runBatchOverlapCheck() {
    const raw = document.getElementById("overlap-list")?.value.trim();
    const out = document.getElementById("overlap-result");
    if (!raw || !out) return;

    const tokens = raw.split(/[,;\r\n]+/).map((x) => x.trim()).filter(Boolean);
    const parsed = [];
    const errors = [];
    tokens.forEach((t) => {
      const c = IPMath.calcSubnetV4(t);
      if (c.valid) parsed.push(c);
      else errors.push(c.error);
    });

    const overlaps = [];
    for (let i = 0; i < parsed.length; i++) {
      for (let j = i + 1; j < parsed.length; j++) {
        const cmp = IPMath.compareSubnetsV4(parsed[i].input, parsed[j].input);
        if (cmp.valid && cmp.overlap) {
          overlaps.push({ inputA: parsed[i].input, inputB: parsed[j].input, relation: cmp.relation, detail: cmp.detail });
        }
      }
    }

    let html = "";
    if (errors.length) {
      html += `<div class="np-alert np-alert-error mb-3">✕ ${errors.length} invalid entry(s): ${esc(errors.join(" | "))}</div>`;
    }
    if (!overlaps.length) {
      html += `<div class="np-alert np-alert-ok">✓ Checked ${parsed.length} valid IPv4/CIDR entries: <strong>0 overlaps detected</strong> (all subnets are mutually disjoint).</div>`;
    } else {
      html += `<div class="np-alert np-alert-warn mb-3">! Detected <strong>${overlaps.length} overlapping or contained pair(s)</strong> across ${parsed.length} subnets:</div>`;
      html += `<div class="overflow-x-auto"><table class="np-table"><thead><tr><th>#</th><th>Subnet / IP A</th><th>Subnet / IP B</th><th>Relation</th><th>Technical Detail</th></tr></thead><tbody>`;
      html += overlaps
        .map(
          (o, idx) =>
            `<tr><td class="font-mono text-slate-400">${idx + 1}</td><td><code>${esc(o.inputA)}</code></td><td><code>${esc(o.inputB)}</code></td><td><span class="np-pill np-pill-amber">${esc(o.relation)}</span></td><td class="text-xs text-slate-600">${esc(o.detail)}</td></tr>`
        )
        .join("");
      html += `</tbody></table></div>`;
    }
    out.innerHTML = html;
    addHistory("Batch Overlap Check", `${parsed.length} subnets checked, ${overlaps.length} overlap(s)`);
  }

  // ── Init & Event Wiring ────────────────────────────────────────────────────
  document.addEventListener("DOMContentLoaded", () => {
    if (typeof lucide !== "undefined") lucide.createIcons();

    // Auto-clear sample text on click/focus so user can type immediately
    document.querySelectorAll("[data-sample]").forEach((el) => {
      el.addEventListener("focus", () => {
        if (el.value.trim() === (el.dataset.sample || "").trim()) {
          el.value = "";
        }
      });
    });

    document.querySelectorAll(".np-nav-item[data-view]").forEach((btn) => {
      btn.addEventListener("click", () => switchView(btn.dataset.view));
    });
    document.querySelectorAll("[data-jump-view]").forEach((btn) => {
      btn.addEventListener("click", () => switchView(btn.dataset.jumpView));
    });

    const tokenInput = document.getElementById("pub-ipinfo-token");
    if (tokenInput) tokenInput.value = getIpinfoToken();

    // Public IP Analyzer
    document.getElementById("btn-pub-analyze")?.addEventListener("click", runPublicIPAnalyzer);
    document.getElementById("btn-pub-csv")?.addEventListener("click", exportPubIPCSV);
    document.getElementById("btn-pub-copy")?.addEventListener("click", () => copyTextarea("pub-output"));
    document.getElementById("btn-pub-reset")?.addEventListener("click", () => {
      document.getElementById("pub-input").value = "";
      document.getElementById("pub-output").value = "";
      document.getElementById("pub-table-body").innerHTML = '<tr><td colspan="6" class="text-center py-6 text-slate-400">Enter public IP addresses and click Analyze.</td></tr>';
    });
    document.getElementById("pub-file-input")?.addEventListener("change", (e) => {
      const f = e.target.files?.[0];
      if (!f) return;
      const r = new FileReader();
      r.onload = (ev) => {
        document.getElementById("pub-input").value = String(ev.target.result || "");
        runPublicIPAnalyzer();
      };
      r.readAsText(f, "UTF-8");
    });

    // IP / Subnet Analyzer
    document.getElementById("btn-ana-run")?.addEventListener("click", runIPSubnetAnalyzer);
    document.getElementById("btn-ana-copy")?.addEventListener("click", () => copyTextarea("ana-output"));
    document.getElementById("btn-ana-csv")?.addEventListener("click", exportIPAnalysisCSV);
    document.getElementById("btn-ana-txt")?.addEventListener("click", exportIPAnalysisTXT);
    document.getElementById("btn-ana-reset")?.addEventListener("click", () => {
      document.getElementById("ana-input").value = "";
      document.getElementById("ana-output").value = "";
      document.getElementById("ana-table-body").innerHTML = "";
    });
    document.getElementById("ana-file-input")?.addEventListener("change", (e) => {
      const f = e.target.files?.[0];
      if (!f) return;
      const r = new FileReader();
      r.onload = (ev) => {
        const tokens = String(ev.target.result || "")
          .split(/[,;\r\n]+/)
          .map((x) => x.trim().replace(/^"|"$/g, ""))
          .filter((x) => x && !/^(ip|address|source|destination|subnet)$/i.test(x));
        document.getElementById("ana-input").value = tokens.join(", ");
        runIPSubnetAnalyzer();
      };
      r.readAsText(f, "UTF-8");
    });

    // CIDR Calculator
    document.getElementById("btn-cidr-calc")?.addEventListener("click", runCIDRCalculator);
    document.querySelectorAll("[data-cidr-preset]").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.getElementById("cidr-input").value = btn.dataset.cidrPreset;
        runCIDRCalculator();
      });
    });

    // IPv6 Subnet Splitter
    document.getElementById("btn-v6-split")?.addEventListener("click", runIPv6Splitter);
    document.getElementById("v6-split-base")?.addEventListener("keydown", (e) => {
      if (e.key === "Enter") runIPv6Splitter();
    });
    document.getElementById("v6-split-target")?.addEventListener("change", runIPv6Splitter);
    document.querySelectorAll("[data-v6-preset]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const [base, tgt] = btn.dataset.v6Preset.split("|");
        document.getElementById("v6-split-base").value = base;
        document.getElementById("v6-split-target").value = tgt;
        runIPv6Splitter();
      });
    });
    document.getElementById("btn-v6-copy")?.addEventListener("click", () => {
      if (!lastV6Split?.subnets?.length) return notifyToast("Run IPv6 splitter first", "error");
      navigator.clipboard?.writeText(lastV6Split.subnets.map((s) => s.cidr).join("\n"));
      notifyToast(`Copied ${lastV6Split.subnets.length} IPv6 subnets`, "success");
    });
    document.getElementById("btn-v6-csv")?.addEventListener("click", () => {
      if (!lastV6Split?.subnets?.length) return notifyToast("Run IPv6 splitter first", "error");
      const csv = ["Index,Subnet CIDR,First Address,Last Address,Expanded"]
        .concat(lastV6Split.subnets.map((s) => `${s.index},"${s.cidr}","${s.firstAddr}","${s.lastAddr}","${s.expanded}"`))
        .join("\n");
      const blob = new Blob([csv], { type: "text/csv;charset=utf-8;" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `ipv6_split_${lastV6Split.srcPrefix}_to_${lastV6Split.targetPrefix}.csv`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    });

    // Port Info & Validator
    document.getElementById("btn-port-validate")?.addEventListener("click", runPortValidator);
    document.getElementById("port-search")?.addEventListener("input", (e) => renderPortsTable(e.target.value));
    document.getElementById("btn-port-show-all")?.addEventListener("click", () => {
      document.getElementById("port-search").value = "";
      renderPortsTable("");
    });

    // Membership & Overlap
    document.getElementById("btn-cmp-run")?.addEventListener("click", runCompareSubnets);
    document.getElementById("btn-overlap-run")?.addEventListener("click", runBatchOverlapCheck);

    // History Drawer
    const drawer = document.getElementById("np-history-drawer");
    document.getElementById("btn-open-history")?.addEventListener("click", () => drawer?.classList.remove("hidden"));
    document.getElementById("btn-close-history")?.addEventListener("click", () => drawer?.classList.add("hidden"));
    document.getElementById("btn-clear-history")?.addEventListener("click", () => {
      sessionHistory = [];
      renderHistory();
      notifyToast("Session history cleared", "info");
    });

    // Initial render for default/instant views
    renderPortsTable("");
    runCIDRCalculator();
    runIPv6Splitter();
    runPortValidator();
    renderHistory();

    // Keyboard shortcuts (1-5) to switch network engineering modules
    document.addEventListener("keydown", (e) => {
      const tag = (e.target?.tagName || "").toLowerCase();
      if (tag === "input" || tag === "textarea" || tag === "select" || e.metaKey || e.ctrlKey || e.altKey) return;
      const idx = parseInt(e.key, 10);
      if (idx >= 1 && idx <= 5) {
        const btns = document.querySelectorAll(".np-nav-item[data-view]");
        const target = btns[idx - 1];
        if (target?.dataset.view) switchView(target.dataset.view);
      }
    });
  });
})();
