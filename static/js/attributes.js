/* ==========================================================================
   attributes.js — Dataset Attributes Page Interactivity
   ========================================================================== */

"use strict";

// ── Attack Descriptions ──────────────────────────────────────────────────────
const ATTACK_DESCRIPTIONS = {
  nsl: {
    dos: {
      title: '<i class="fa-solid fa-fire"></i> DoS &mdash; Denial of Service',
      body: `Attempts to make a machine or network resource unavailable by overwhelming it with traffic or requests.
             <ul>
               <li><strong>back</strong> – Apache web server DoS via specially crafted URLs</li>
               <li><strong>land</strong> – Sends a packet with identical source and destination IP/port</li>
               <li><strong>neptune</strong> – SYN flood; half-open TCP connections exhaust the server</li>
               <li><strong>pod</strong> – "Ping of Death"; oversized ICMP packets crash systems</li>
               <li><strong>smurf</strong> – Broadcast ICMP amplification targeting a victim IP</li>
               <li><strong>teardrop</strong> – Malformed IP fragments that overlap on reassembly</li>
             </ul>`
    },
    probe: {
      title: '<i class="fa-solid fa-magnifying-glass"></i> Probe &mdash; Surveillance / Scanning',
      body: `Attacks that gather intelligence about the network — discovering open ports, OS fingerprints, and services.
             <ul>
               <li><strong>ipsweep</strong> – ICMP sweep across a range of IP addresses</li>
               <li><strong>nmap</strong> – Port and service scanning using Nmap</li>
               <li><strong>portsweep</strong> – Scanning many hosts for a single open port</li>
               <li><strong>satan</strong> – Automated vulnerability scanner (Security Admin Tool)</li>
             </ul>`
    },
    r2l: {
      title: '<i class="fa-solid fa-lock-open"></i> R2L &mdash; Remote to Local',
      body: `Attacker sends packets over a network to exploit a vulnerability and gain local user access.
             <ul>
               <li><strong>ftp_write</strong> – Unauthorised write access via anonymous FTP</li>
               <li><strong>guess_passwd</strong> – Password guessing on remote accounts</li>
               <li><strong>imap</strong> – Buffer overflow in IMAP service</li>
               <li><strong>multihop</strong> – Multi-stage break-in through intermediate hosts</li>
               <li><strong>phf</strong> – CGI script exploit to read /etc/passwd</li>
               <li><strong>warezmaster / warezclient</strong> – Illegal file sharing via FTP</li>
             </ul>`
    },
    u2r: {
      title: '<i class="fa-solid fa-arrow-up-right-from-square"></i> U2R &mdash; User to Root',
      body: `Attacker starts with normal user account access and exploits vulnerabilities to gain root/superuser access.
             <ul>
               <li><strong>buffer_overflow</strong> – Stack overflow to overwrite the return address</li>
               <li><strong>loadmodule</strong> – Kernel module hijacking for privilege escalation</li>
               <li><strong>perl</strong> – Exploiting setuid Perl scripts</li>
               <li><strong>rootkit</strong> – Hidden backdoor installed after gaining root</li>
             </ul>`
    }
  },

  unsw: {
    analysis: {
      title: '<i class="fa-solid fa-flask"></i> Analysis',
      body: `Scanning and analysing packets, ports, and services to gather intelligence about a target.
             <ul>
               <li>Port scanning, host discovery, service enumeration</li>
               <li>Packet sniffing and traffic analysis</li>
               <li>Banner grabbing to identify software versions</li>
             </ul>`
    },
    backdoor: {
      title: '<i class="fa-solid fa-door-open"></i> Backdoor',
      body: `A covert method of bypassing normal authentication to maintain persistent access.
             <ul>
               <li>Covert communication channels hidden in legitimate traffic</li>
               <li>Persistence mechanisms that survive reboots</li>
               <li>Remote shell access planted after initial compromise</li>
             </ul>`
    },
    dos: {
      title: '<i class="fa-solid fa-fire"></i> DoS &mdash; Denial of Service',
      body: `Attacks that attempt to make services unavailable by exhausting system resources.
             <ul>
               <li>SYN floods, UDP floods, ICMP floods</li>
               <li>Application-layer resource exhaustion (HTTP floods)</li>
               <li>Bandwidth saturation attacks</li>
             </ul>`
    },
    exploit: {
      title: '<i class="fa-solid fa-bomb"></i> Exploit',
      body: `Leverages vulnerabilities in software or protocols to execute arbitrary code or gain elevated privileges.
             <ul>
               <li>Buffer overflow and heap corruption exploits</li>
               <li>SQL injection and command injection</li>
               <li>Use-after-free and format string vulnerabilities</li>
             </ul>`
    },
    fuzzer: {
      title: '<i class="fa-solid fa-dice"></i> Fuzzer',
      body: `Automated injection of random or malformed data to discover bugs, crashes, or security vulnerabilities.
             <ul>
               <li>Random input mutation to trigger unexpected behaviour</li>
               <li>Protocol fuzzing on network services</li>
               <li>File format fuzzing (PDFs, images, archives)</li>
             </ul>`
    },
    generic: {
      title: '<i class="fa-solid fa-gear"></i> Generic',
      body: `Techniques that work against all block ciphers and common protocols regardless of the algorithm.
             <ul>
               <li>Brute-force and birthday attacks on hash functions</li>
               <li>Replay attacks on authentication tokens</li>
               <li>Generic exploit templates targeting common CMS / web vulnerabilities</li>
             </ul>`
    },
    recon: {
      title: '<i class="fa-solid fa-satellite-dish"></i> Reconnaissance',
      body: `Information gathering phase before an attack — identifying targets, services, and exploitable weaknesses.
             <ul>
               <li>Network scanning (Nmap, Masscan)</li>
               <li>OSINT (Open Source Intelligence) gathering</li>
               <li>WHOIS, DNS enumeration, subdomain discovery</li>
             </ul>`
    },
    shellcode: {
      title: '<i class="fa-solid fa-terminal"></i> Shellcode',
      body: `Small code payload injected via vulnerabilities, typically providing a command shell.
             <ul>
               <li>Injected via buffer overflow vulnerabilities</li>
               <li>Often encoded to bypass IDS / antivirus signatures</li>
               <li>May include reverse shell, bind shell, or stager code</li>
             </ul>`
    },
    worm: {
      title: '<i class="fa-solid fa-bug"></i> Worm',
      body: `Self-replicating malware that spreads across networks without user intervention.
             <ul>
               <li>Propagates by scanning for vulnerable hosts</li>
               <li>Consumes bandwidth and system resources</li>
               <li>May drop additional payloads (ransomware, botnet agents)</li>
             </ul>`
    }
  },

  cic: {
    ddos: {
      title: '<i class="fa-solid fa-water"></i> DDoS &mdash; Distributed Denial of Service',
      body: `Multiple compromised systems simultaneously flood a target, far more powerful than a single-source DoS.
             <ul>
               <li>UDP / TCP / ICMP floods from hundreds of sources</li>
               <li>Amplification attacks (DNS, NTP, SSDP reflection)</li>
               <li>Volumetric attacks saturating upstream bandwidth</li>
             </ul>`
    },
    dos: {
      title: '<i class="fa-solid fa-fire"></i> DoS &mdash; Denial of Service (CIC variants)',
      body: `CIC-IDS2017 captures four specific DoS methodologies against a single target.
             <ul>
               <li><strong>GoldenEye</strong> – HTTP-layer DoS using randomised headers</li>
               <li><strong>Hulk</strong> – Unique URL generation to flood web servers bypassing caches</li>
               <li><strong>SlowHTTPTest</strong> – Slow HTTP sends exhausting connection pools</li>
               <li><strong>Slowloris</strong> – Holds many partial HTTP connections open indefinitely</li>
             </ul>`
    },
    portscan: {
      title: '<i class="fa-solid fa-magnifying-glass"></i> PortScan',
      body: `Systematic probing of a server's ports to find open services that can be further exploited.
             <ul>
               <li>TCP SYN (stealth) scanning</li>
               <li>Full TCP connect scans</li>
               <li>UDP port scanning for exposed services</li>
               <li>OS and version detection fingerprinting</li>
             </ul>`
    },
    botnet: {
      title: '<i class="fa-solid fa-robot"></i> Botnet (ARES)',
      body: `A network of infected machines controlled by a command-and-control (C2) server.
             <ul>
               <li>Infected hosts send heartbeat beacons to C2</li>
               <li>Command propagation for coordinated attacks</li>
               <li>Exfiltration of credentials and sensitive data</li>
             </ul>`
    },
    brute: {
      title: '<i class="fa-solid fa-key"></i> BruteForce',
      body: `Systematic trial of all possible passwords or encryption keys until the correct one is found.
             <ul>
               <li><strong>FTP-Patator</strong> – Dictionary attack against FTP login</li>
               <li><strong>SSH-Patator</strong> – Dictionary attack against SSH service</li>
               <li>Credential stuffing using leaked password lists</li>
             </ul>`
    },
    infiltration: {
      title: '<i class="fa-solid fa-user-secret"></i> Infiltration',
      body: `Attacker who has gained a foothold uses it to attack internal systems via lateral movement.
             <ul>
               <li>Lateral movement using stolen credentials</li>
               <li>Exploiting internal trust relationships</li>
               <li>Data exfiltration via covert channels</li>
             </ul>`
    },
    web: {
      title: '<i class="fa-solid fa-globe"></i> Web Attack',
      body: `Attacks targeting web application vulnerabilities to steal data or take control of servers.
             <ul>
               <li><strong>SQL Injection</strong> – Malicious SQL statements injected into input fields</li>
               <li><strong>XSS</strong> – Injecting client-side scripts into web pages</li>
               <li><strong>Brute Force Login</strong> – Automated credential guessing on web forms</li>
             </ul>`
    },
    heartbleed: {
      title: '<i class="fa-solid fa-heart-crack"></i> Heartbleed',
      body: `Critical OpenSSL vulnerability (CVE-2014-0160) allowing attackers to read server memory.
             <ul>
               <li>Leaks private keys, session tokens, and credentials from server RAM</li>
               <li>No authentication required to exploit</li>
               <li>Affected OpenSSL 1.0.1 through 1.0.1f (patched in 1.0.1g, April 2014)</li>
             </ul>`
    }
  }
};

// ── Dataset Tab Switching ─────────────────────────────────────────────────────
function selectDataset(ds) {
  document.querySelectorAll('.attr-tab').forEach(t => t.classList.remove('active'));
  const tabMap = { 'nsl-kdd': 'tab-nsl', 'unsw-nb15': 'tab-unsw', 'cic-ids2017': 'tab-cic' };
  document.getElementById(tabMap[ds]).classList.add('active');

  document.querySelectorAll('.attr-panel').forEach(p => p.classList.add('hidden'));
  document.getElementById('panel-' + ds).classList.remove('hidden');
}

// ── Attack Description Show/Hide ─────────────────────────────────────────────
const DS_MAP = { nsl: 'nsl-kdd', unsw: 'unsw-nb15', cic: 'cic-ids2017' };

function showAttack(prefix, key) {
  const data = ATTACK_DESCRIPTIONS[prefix]?.[key];
  if (!data) return;

  const panel = document.getElementById('panel-' + DS_MAP[prefix]);
  panel.querySelectorAll('.attack-card').forEach(c => c.classList.remove('active'));
  panel.querySelectorAll('.attack-card').forEach(c => {
    if (c.getAttribute('onclick').includes(`'${key}'`)) c.classList.add('active');
  });

  const box = document.getElementById('attack-desc-' + prefix);
  document.getElementById('attack-desc-' + prefix + '-content').innerHTML = `
    <div class="attack-desc-title">${data.title}</div>
    <div class="attack-desc-body">${data.body}</div>
  `;
  box.classList.remove('hidden');
  box.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

function hideAttackDesc(prefix) {
  document.getElementById('attack-desc-' + prefix).classList.add('hidden');
  const panel = document.getElementById('panel-' + DS_MAP[prefix]);
  if (panel) panel.querySelectorAll('.attack-card').forEach(c => c.classList.remove('active'));
}
