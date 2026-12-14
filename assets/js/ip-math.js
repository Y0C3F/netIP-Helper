/* ============================================================================
   netIP-Helper — IPv4 / IPv6, CIDR, Port & Risk Math Engine
   Pure client-side network math & classification (RFC 1918 / 6598 / 5952).
   ============================================================================ */

const PRIVATE_NETWORKS = [
  { net: "10.0.0.0/8", label: "Private RFC 1918 (10.0.0.0/8)" },
  { net: "172.16.0.0/12", label: "Private RFC 1918 (172.16.0.0/12)" },
  { net: "192.168.0.0/16", label: "Private RFC 1918 (192.168.0.0/16)" },
  { net: "100.64.0.0/10", label: "Shared / CGNAT RFC 6598 (100.64.0.0/10)" },
];

const RISKY_PORTS = {
  21: { risk: "high", reason: "Cleartext FTP control channel" },
  23: { risk: "critical", reason: "Unencrypted Telnet remote shell" },
  69: { risk: "high", reason: "Unauthenticated TFTP file transfer" },
  110: { risk: "medium", reason: "Unencrypted POP3 mail retrieval" },
  135: { risk: "high", reason: "Microsoft RPC endpoint mapper" },
  137: { risk: "medium", reason: "NetBIOS name service" },
  139: { risk: "high", reason: "NetBIOS session service (SMB)" },
  143: { risk: "medium", reason: "Unencrypted IMAP mail access" },
  161: { risk: "high", reason: "SNMP management (check v3 auth)" },
  389: { risk: "medium", reason: "Unencrypted LDAP directory" },
  445: { risk: "critical", reason: "SMB/CIFS file sharing (ransomware target)" },
  514: { risk: "medium", reason: "Unencrypted Syslog / RSH" },
  1433: { risk: "high", reason: "Microsoft SQL Server exposed" },
  1521: { risk: "high", reason: "Oracle Database listener" },
  1723: { risk: "high", reason: "Legacy PPTP VPN (weak crypto)" },
  2049: { risk: "high", reason: "NFS file share exposure" },
  3306: { risk: "high", reason: "MySQL database port" },
  3389: { risk: "critical", reason: "RDP remote desktop (brute-force target)" },
  5432: { risk: "high", reason: "PostgreSQL database port" },
  5900: { risk: "critical", reason: "VNC remote desktop (often weak auth)" },
  5985: { risk: "medium", reason: "WinRM HTTP remote management" },
  6379: { risk: "critical", reason: "Redis in-memory store (unauth risk)" },
  9200: { risk: "high", reason: "Elasticsearch HTTP API" },
  27017: { risk: "critical", reason: "MongoDB database port" },
};

const WELL_KNOWN_PORTS = [
  { port: 20, proto: "TCP", name: "ftp-data", desc: "File Transfer [Default Data]" },
  { port: 21, proto: "TCP/UDP", name: "ftp", desc: "File Transfer Protocol [Control]" },
  { port: 22, proto: "TCP", name: "ssh", desc: "The Secure Shell (SSH) Protocol" },
  { port: 23, proto: "TCP", name: "telnet", desc: "Telnet — unencrypted remote access" },
  { port: 25, proto: "TCP", name: "smtp", desc: "Simple Mail Transfer" },
  { port: 53, proto: "TCP/UDP", name: "domain", desc: "DNS (Domain Name System)" },
  { port: 67, proto: "UDP", name: "bootps", desc: "Bootstrap Protocol Server" },
  { port: 68, proto: "UDP", name: "bootpc", desc: "Bootstrap Protocol Client" },
  { port: 69, proto: "UDP", name: "tftp", desc: "Trivial File Transfer" },
  { port: 80, proto: "TCP", name: "http", desc: "Hypertext Transfer Protocol" },
  { port: 88, proto: "TCP/UDP", name: "kerberos", desc: "Kerberos Authentication" },
  { port: 110, proto: "TCP", name: "pop3", desc: "Post Office Protocol v3" },
  { port: 111, proto: "TCP/UDP", name: "sunrpc", desc: "SUN Remote Procedure Call / Portmapper" },
  { port: 119, proto: "TCP", name: "nntp", desc: "Network News Transfer" },
  { port: 123, proto: "UDP", name: "ntp", desc: "Network Time Protocol" },
  { port: 135, proto: "TCP", name: "msrpc", desc: "Microsoft RPC" },
  { port: 137, proto: "UDP", name: "netbios-ns", desc: "NetBIOS Name Service" },
  { port: 138, proto: "UDP", name: "netbios-dgm", desc: "NetBIOS Datagram" },
  { port: 139, proto: "TCP", name: "netbios-ssn", desc: "NetBIOS Session" },
  { port: 143, proto: "TCP", name: "imap", desc: "Internet Message Access Protocol" },
  { port: 161, proto: "UDP", name: "snmp", desc: "Simple Network Management" },
  { port: 162, proto: "UDP", name: "snmptrap", desc: "SNMP Trap" },
  { port: 389, proto: "TCP/UDP", name: "ldap", desc: "Lightweight Directory Access" },
  { port: 443, proto: "TCP", name: "https", desc: "HTTP over TLS/SSL" },
  { port: 445, proto: "TCP", name: "microsoft-ds", desc: "SMB over TCP (Active Directory)" },
  { port: 465, proto: "TCP", name: "smtps", desc: "SMTP over TLS" },
  { port: 500, proto: "UDP", name: "isakmp", desc: "IPsec IKE Key Exchange" },
  { port: 514, proto: "UDP", name: "syslog", desc: "System Logging" },
  { port: 515, proto: "TCP", name: "printer", desc: "Line Printer (LPD)" },
  { port: 587, proto: "TCP", name: "submission", desc: "Message Submission (SMTP)" },
  { port: 636, proto: "TCP", name: "ldaps", desc: "LDAP over TLS" },
  { port: 993, proto: "TCP", name: "imaps", desc: "IMAP over TLS" },
  { port: 995, proto: "TCP", name: "pop3s", desc: "POP3 over TLS" },
  { port: 1433, proto: "TCP", name: "ms-sql-s", desc: "Microsoft SQL Server" },
  { port: 1434, proto: "UDP", name: "ms-sql-m", desc: "Microsoft SQL Monitor" },
  { port: 1521, proto: "TCP", name: "oracle", desc: "Oracle Database" },
  { port: 1701, proto: "UDP", name: "l2tp", desc: "Layer 2 Tunneling" },
  { port: 1723, proto: "TCP", name: "pptp", desc: "Point-to-Point Tunneling" },
  { port: 2049, proto: "TCP/UDP", name: "nfs", desc: "Network File System" },
  { port: 2082, proto: "TCP", name: "cpanel", desc: "cPanel (non-SSL)" },
  { port: 2083, proto: "TCP", name: "cpanel-ssl", desc: "cPanel (SSL)" },
  { port: 3306, proto: "TCP", name: "mysql", desc: "MySQL Database" },
  { port: 3389, proto: "TCP", name: "rdp", desc: "Remote Desktop Protocol" },
  { port: 4500, proto: "UDP", name: "ipsec-nat-t", desc: "IPsec NAT-Traversal" },
  { port: 5060, proto: "TCP/UDP", name: "sip", desc: "Session Initiation Protocol" },
  { port: 5432, proto: "TCP", name: "postgresql", desc: "PostgreSQL Database" },
  { port: 5900, proto: "TCP", name: "vnc", desc: "Virtual Network Computing" },
  { port: 5985, proto: "TCP", name: "wsman", desc: "Windows Remote Management (HTTP)" },
  { port: 5986, proto: "TCP", name: "wsman-https", desc: "Windows Remote Management (HTTPS)" },
  { port: 6379, proto: "TCP", name: "redis", desc: "Redis Key-Value Store" },
  { port: 6443, proto: "TCP", name: "kubernetes-api", desc: "Kubernetes API Server" },
  { port: 8080, proto: "TCP", name: "http-alt", desc: "HTTP Alternate (Proxy)" },
  { port: 8443, proto: "TCP", name: "https-alt", desc: "HTTPS Alternate" },
  { port: 9200, proto: "TCP", name: "elasticsearch", desc: "Elasticsearch HTTP" },
  { port: 9300, proto: "TCP", name: "elastic-transport", desc: "Elasticsearch Transport" },
  { port: 27017, proto: "TCP", name: "mongodb", desc: "MongoDB Database" },
  { port: 27018, proto: "TCP", name: "mongod", desc: "MongoDB Shard" },
];

const IPMath = {
  isValidIPv4(ip) {
    if (typeof ip !== "string") return false;
    const s = ip.trim();
    const parts = s.split(".");
    if (parts.length !== 4) return false;
    return parts.every((p) => {
      if (!/^\d{1,3}$/.test(p)) return false;
      const n = Number(p);
      return n >= 0 && n <= 255 && String(n) === p;
    });
  },

  ipv4ToNum(ip) {
    const p = ip.trim().split(".").map(Number);
    return (((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3]) >>> 0;
  },

  numToIPv4(num) {
    const n = num >>> 0;
    return [(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff].join(".");
  },

  prefixToMaskNum(prefix) {
    const p = Number(prefix);
    if (p <= 0) return 0;
    if (p >= 32) return 0xffffffff >>> 0;
    return (~0 << (32 - p)) >>> 0;
  },

  ipInRange(ip, cidr) {
    try {
      const [base, prefix] = cidr.split("/");
      const prefixNum = parseInt(prefix, 10);
      const ipNum = this.ipv4ToNum(ip);
      const baseNum = this.ipv4ToNum(base);
      const mask = this.prefixToMaskNum(prefixNum);
      return (ipNum & mask) === (baseNum & mask);
    } catch {
      return false;
    }
  },

  calcSubnetV4(input) {
    const s = String(input || "").trim();
    let ipPart = s;
    let prefix = 32;
    if (s.includes("/")) {
      const parts = s.split("/");
      ipPart = parts[0].trim();
      prefix = Number(parts[1].trim());
    }
    if (!this.isValidIPv4(ipPart) || Number.isNaN(prefix) || prefix < 0 || prefix > 32) {
      return { valid: false, error: `Invalid IPv4 or CIDR notation: "${s}"` };
    }
    const ipNum = this.ipv4ToNum(ipPart);
    const maskNum = this.prefixToMaskNum(prefix);
    const wildcardNum = (~maskNum) >>> 0;
    const netNum = (ipNum & maskNum) >>> 0;
    const bcastNum = (netNum | wildcardNum) >>> 0;
    const totalAddresses = Math.pow(2, 32 - prefix);
    let firstHost = this.numToIPv4(netNum);
    let lastHost = this.numToIPv4(bcastNum);
    let usableHosts = totalAddresses;

    if (prefix <= 30) {
      firstHost = this.numToIPv4((netNum + 1) >>> 0);
      lastHost = this.numToIPv4((bcastNum - 1) >>> 0);
      usableHosts = Math.max(0, totalAddresses - 2);
    } else if (prefix === 31) {
      usableHosts = 2;
    } else {
      usableHosts = 1;
    }

    return {
      valid: true,
      input: s,
      ip: ipPart,
      prefix,
      normalizedCidr: `${this.numToIPv4(netNum)}/${prefix}`,
      networkAddress: this.numToIPv4(netNum),
      broadcastAddress: this.numToIPv4(bcastNum),
      subnetMask: this.numToIPv4(maskNum),
      wildcardMask: this.numToIPv4(wildcardNum),
      firstHost,
      lastHost,
      totalAddresses,
      usableHosts,
      netNum,
      bcastNum,
    };
  },

  ipInSubnetV4(ipOrCidr, subnetCidr) {
    const sub = this.calcSubnetV4(subnetCidr);
    const target = this.calcSubnetV4(ipOrCidr);
    if (!sub.valid || !target.valid) return { valid: false, error: sub.error || target.error };
    const inside = target.netNum >= sub.netNum && target.bcastNum <= sub.bcastNum;
    return {
      valid: true,
      inside,
      targetNormalized: target.normalizedCidr,
      subnetNormalized: sub.normalizedCidr,
      detail: inside
        ? `${target.normalizedCidr} is completely contained within ${sub.normalizedCidr} (${sub.networkAddress} – ${sub.broadcastAddress})`
        : `${target.normalizedCidr} is NOT inside ${sub.normalizedCidr} (${sub.networkAddress} – ${sub.broadcastAddress})`,
    };
  },

  compareSubnetsV4(cidrA, cidrB) {
    const a = this.calcSubnetV4(cidrA);
    const b = this.calcSubnetV4(cidrB);
    if (!a.valid || !b.valid) return { valid: false, error: a.error || b.error };

    if (a.netNum === b.netNum && a.bcastNum === b.bcastNum) {
      return { valid: true, relation: "IDENTICAL", overlap: true, detail: `Both expressions resolve to identical network ${a.normalizedCidr}`, a, b };
    }
    if (a.netNum >= b.netNum && a.bcastNum <= b.bcastNum) {
      return { valid: true, relation: "A_SUBSET_OF_B", overlap: true, detail: `${a.normalizedCidr} is a subset (more specific) inside ${b.normalizedCidr}`, a, b };
    }
    if (b.netNum >= a.netNum && b.bcastNum <= a.bcastNum) {
      return { valid: true, relation: "B_SUBSET_OF_A", overlap: true, detail: `${b.normalizedCidr} is a subset (more specific) inside ${a.normalizedCidr}`, a, b };
    }
    const overlaps = a.netNum <= b.bcastNum && b.netNum <= a.bcastNum;
    return {
      valid: true,
      relation: overlaps ? "PARTIAL_OVERLAP" : "DISJOINT",
      overlap: overlaps,
      detail: overlaps
        ? `Subnets overlap between ${this.numToIPv4(Math.max(a.netNum, b.netNum))} and ${this.numToIPv4(Math.min(a.bcastNum, b.bcastNum))}`
        : `Subnets are completely disjoint (${a.normalizedCidr} vs ${b.normalizedCidr})`,
      a,
      b,
    };
  },

  parseIPv6(input) {
    const raw = String(input || "").trim();
    let addr = raw;
    let prefix = null;
    if (raw.includes("/")) {
      const parts = raw.split("/");
      if (parts.length !== 2) return { valid: false, error: "Invalid IPv6 CIDR syntax" };
      addr = parts[0].trim();
      if (!/^\d{1,3}$/.test(parts[1].trim())) return { valid: false, error: "Invalid IPv6 prefix length" };
      prefix = Number(parts[1].trim());
      if (prefix < 0 || prefix > 128) return { valid: false, error: "IPv6 prefix must be between 0 and 128" };
    }

    if ((addr.match(/::/g) || []).length > 1) {
      return { valid: false, error: 'Multiple "::" compressions are invalid in IPv6' };
    }

    let left = [];
    let right = [];
    if (addr.includes("::")) {
      const [l, r] = addr.split("::");
      left = l ? l.split(":") : [];
      right = r ? r.split(":") : [];
    } else {
      left = addr.split(":");
      if (left.length !== 8) return { valid: false, error: "Uncompressed IPv6 must have 8 hextets" };
    }

    if (left.length + right.length > 8) return { valid: false, error: "Too many hextets in IPv6 address" };
    const missing = 8 - (left.length + right.length);
    const full = [...left, ...Array(missing).fill("0"), ...right];
    if (full.length !== 8) return { valid: false, error: "Invalid IPv6 hextet count" };

    const nums = [];
    for (const h of full) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(h)) return { valid: false, error: `Invalid hextet "${h}"` };
      nums.push(parseInt(h, 16));
    }

    const expanded = nums.map((n) => n.toString(16).padStart(4, "0").toLowerCase()).join(":");
    const shortHextets = nums.map((n) => n.toString(16).toLowerCase());
    let bestStart = -1;
    let bestLen = 0;
    let curStart = -1;
    let curLen = 0;
    for (let i = 0; i < 8; i++) {
      if (nums[i] === 0) {
        if (curStart === -1) {
          curStart = i;
          curLen = 1;
        } else {
          curLen++;
        }
        if (curLen > bestLen && curLen > 1) {
          bestLen = curLen;
          bestStart = curStart;
        }
      } else {
        curStart = -1;
        curLen = 0;
      }
    }

    let compressed = shortHextets.join(":");
    if (bestStart !== -1) {
      const before = shortHextets.slice(0, bestStart).join(":");
      const after = shortHextets.slice(bestStart + bestLen).join(":");
      compressed = `${before}::${after}`;
    }

    let scope = "Global Unicast";
    if (nums.every((n, idx) => (idx < 7 ? n === 0 : n === 1))) scope = "Loopback (::1/128)";
    else if (nums.every((n) => n === 0)) scope = "Unspecified (::/128)";
    else if ((nums[0] & 0xffc0) === 0xfe80) scope = "Link-Local (fe80::/10)";
    else if ((nums[0] & 0xfe00) === 0xfc00) scope = "Unique Local Address (fc00::/7)";
    else if ((nums[0] & 0xff00) === 0xff00) scope = "Multicast (ff00::/8)";

    return {
      valid: true,
      version: "IPv6",
      input: raw,
      compressed: prefix !== null ? `${compressed}/${prefix}` : compressed,
      expanded: prefix !== null ? `${expanded}/${prefix}` : expanded,
      prefix: prefix !== null ? prefix : 128,
      scope,
    };
  },

  classifyIP(ip) {
    const raw = String(ip || "").trim();
    if (!raw) return null;

    if (raw.includes(":")) {
      const v6 = this.parseIPv6(raw);
      if (!v6.valid) {
        return { input: raw, version: "IPv6", normalized: "—", type: "Invalid", detail: v6.error };
      }
      const isPriv = v6.scope.includes("Unique Local") || v6.scope.includes("Link-Local");
      return {
        input: raw,
        version: "IPv6",
        normalized: v6.compressed,
        expanded: v6.expanded,
        type: isPriv ? "Private" : v6.scope.includes("Loopback") ? "Loopback" : "Public",
        detail: `${v6.scope} | Expanded: ${v6.expanded}`,
      };
    }

    const isNetwork = raw.includes("/");
    const ipPart = isNetwork ? raw.split("/")[0].trim() : raw;
    const prefPart = isNetwork ? raw.split("/")[1].trim() : null;

    if (!this.isValidIPv4(ipPart)) {
      return { input: raw, version: "IPv4", normalized: "—", type: "Invalid", detail: "Not a valid IPv4 or IPv6 address" };
    }
    if (isNetwork && (!/^\d{1,2}$/.test(prefPart) || Number(prefPart) < 0 || Number(prefPart) > 32)) {
      return { input: raw, version: "IPv4", normalized: "—", type: "Invalid", detail: `Invalid CIDR prefix "/${prefPart}" (must be 0–32)` };
    }

    const sub = this.calcSubnetV4(raw);
    const normalizedStr = isNetwork ? sub.normalizedCidr : ipPart;
    const parts = ipPart.split(".").map(Number);

    if (parts[0] === 127) return { input: raw, version: "IPv4", normalized: normalizedStr, type: "Loopback", detail: "127.0.0.0/8 — Localhost" };
    if (ipPart === "0.0.0.0") return { input: raw, version: "IPv4", normalized: normalizedStr, type: "Unspecified", detail: "0.0.0.0 — Default route" };
    if (parts[0] === 169 && parts[1] === 254) return { input: raw, version: "IPv4", normalized: normalizedStr, type: "Link-Local", detail: "169.254.0.0/16 — APIPA" };
    if (parts[0] >= 224 && parts[0] <= 239) return { input: raw, version: "IPv4", normalized: normalizedStr, type: "Multicast", detail: "Class D (224.0.0.0 – 239.255.255.255)" };
    if (parts[0] >= 240) return { input: raw, version: "IPv4", normalized: normalizedStr, type: "Reserved", detail: "Class E (240.0.0.0 – 255.255.255.255)" };

    for (const pn of PRIVATE_NETWORKS) {
      if (this.ipInRange(ipPart, pn.net)) {
        return { input: raw, version: "IPv4", normalized: normalizedStr, type: "Private", detail: pn.label };
      }
    }
    return { input: raw, version: "IPv4", normalized: normalizedStr, type: "Public", detail: "Publicly routable IPv4" };
  },

  validatePortOrRange(token) {
    const raw = String(token || "").trim();
    if (!raw) return { valid: false, input: raw, error: "Empty token" };

    let proto = null;
    let portExpr = raw;

    if (raw.includes("/")) {
      const parts = raw.split("/");
      if (parts.length === 2) {
        if (/^(tcp|udp|icmp|sctp)$/i.test(parts[0])) {
          proto = parts[0].toUpperCase();
          portExpr = parts[1].trim();
        } else if (/^(tcp|udp|icmp|sctp)$/i.test(parts[1])) {
          portExpr = parts[0].trim();
          proto = parts[1].toUpperCase();
        }
      }
    }

    if (/^any$/i.test(portExpr)) {
      return {
        valid: true,
        input: raw,
        type: "Any Service",
        portStart: 1,
        portEnd: 65535,
        count: 65535,
        proto: proto || "ANY",
        serviceName: "ANY (All Ports)",
        riskNote: "Permissive service scope",
        riskLevel: "high",
      };
    }

    if (portExpr.includes("-")) {
      const [sStr, eStr] = portExpr.split("-").map((x) => x.trim());
      if (!/^\d+$/.test(sStr) || !/^\d+$/.test(eStr)) {
        return { valid: false, input: raw, error: "Port range bounds must be integers" };
      }
      const s = Number(sStr);
      const e = Number(eStr);
      if (s < 1 || e > 65535 || s > e) {
        return { valid: false, input: raw, error: "Port range must be 1–65535 with start <= end" };
      }
      const count = e - s + 1;
      return {
        valid: true,
        input: raw,
        type: "Port Range",
        portStart: s,
        portEnd: e,
        count,
        proto: proto || "TCP/UDP",
        serviceName: `Range ${s}–${e} (${count} ports)`,
        riskNote: count > 100 ? "Wide port range (>100 ports)" : "Bounded port range",
        riskLevel: count > 100 ? "medium" : "standard",
      };
    }

    if (!/^\d+$/.test(portExpr)) {
      return { valid: false, input: raw, error: `Invalid port number "${portExpr}"` };
    }
    const p = Number(portExpr);
    if (p < 1 || p > 65535) {
      return { valid: false, input: raw, error: `Port ${p} out of valid range (1–65535)` };
    }

    const known = WELL_KNOWN_PORTS.find((w) => w.port === p) || null;
    const risky = RISKY_PORTS[p] || null;

    return {
      valid: true,
      input: raw,
      type: p <= 1023 ? "Well-Known Port (1–1023)" : p <= 49151 ? "Registered Port (1024–49151)" : "Dynamic/Ephemeral (49152–65535)",
      portStart: p,
      portEnd: p,
      count: 1,
      proto: proto || (known ? known.proto : "TCP/UDP"),
      serviceName: known ? `${known.name} — ${known.desc}` : "Unregistered / Custom Port",
      riskNote: risky ? `${risky.risk.toUpperCase()}: ${risky.reason}` : "Standard",
      riskLevel: risky ? risky.risk : "standard",
    };
  },

  compressIPv6FromBigInt(val) {
    const hextets = [];
    let tmp = val;
    for (let i = 0; i < 8; i++) {
      hextets.unshift(Number(tmp & 0xffffn));
      tmp >>= 16n;
    }
    const expanded = hextets.map((n) => n.toString(16).padStart(4, "0").toLowerCase()).join(":");
    const shortHextets = hextets.map((n) => n.toString(16).toLowerCase());
    let bestStart = -1;
    let bestLen = 0;
    let curStart = -1;
    let curLen = 0;
    for (let i = 0; i < 8; i++) {
      if (hextets[i] === 0) {
        if (curStart === -1) { curStart = i; curLen = 1; }
        else { curLen++; }
        if (curLen > bestLen && curLen > 1) { bestLen = curLen; bestStart = curStart; }
      } else {
        curStart = -1;
        curLen = 0;
      }
    }
    let compressed = shortHextets.join(":");
    if (bestStart !== -1) {
      const before = shortHextets.slice(0, bestStart).join(":");
      const after = shortHextets.slice(bestStart + bestLen).join(":");
      compressed = `${before}::${after}`;
    }
    return { compressed, expanded };
  },

  splitIPv6Prefix(cidrInput, targetPrefix = 64, limit = 64) {
    const raw = String(cidrInput || "").trim();
    if (!raw.includes("/")) return { valid: false, error: "Include a base prefix length (e.g. 2001:db8:abcd::/48)" };
    const v6 = this.parseIPv6(raw);
    if (!v6.valid) return { valid: false, error: v6.error };
    const srcPrefix = v6.prefix;
    const tgtPrefix = Number(targetPrefix);
    if (!Number.isInteger(tgtPrefix) || tgtPrefix <= srcPrefix || tgtPrefix > 128) {
      return { valid: false, error: `Target prefix /${tgtPrefix} must be > /${srcPrefix} and <= /128` };
    }

    const hextetStrs = v6.expanded.split("/")[0].split(":");
    let addrVal = 0n;
    for (const h of hextetStrs) {
      addrVal = (addrVal << 16n) | BigInt(parseInt(h, 16));
    }
    const allOnes = (1n << 128n) - 1n;
    const hostBitsSrc = 128 - srcPrefix;
    const baseMask = hostBitsSrc === 128 ? 0n : (allOnes << BigInt(hostBitsSrc)) & allOnes;
    const baseNet = addrVal & baseMask;
    const baseFormatted = this.compressIPv6FromBigInt(baseNet);

    const subnetCount = 1n << BigInt(tgtPrefix - srcPrefix);
    const step = 1n << BigInt(128 - tgtPrefix);
    const countToGen = Number(subnetCount < BigInt(limit) ? subnetCount : BigInt(limit));

    const subnets = [];
    for (let i = 0; i < countToGen; i++) {
      const netVal = baseNet + BigInt(i) * step;
      const lastVal = netVal + step - 1n;
      const netFmt = this.compressIPv6FromBigInt(netVal);
      const lastFmt = this.compressIPv6FromBigInt(lastVal);
      subnets.push({
        index: i + 1,
        cidr: `${netFmt.compressed}/${tgtPrefix}`,
        network: netFmt.compressed,
        firstAddr: netFmt.compressed,
        lastAddr: lastFmt.compressed,
        expanded: `${netFmt.expanded}/${tgtPrefix}`,
      });
    }

    return {
      valid: true,
      baseCidr: `${baseFormatted.compressed}/${srcPrefix}`,
      srcPrefix,
      targetPrefix: tgtPrefix,
      totalSubnets: subnetCount.toString(),
      displayed: subnets.length,
      subnets,
    };
  },
};
