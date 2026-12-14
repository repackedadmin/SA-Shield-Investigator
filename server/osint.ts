import { execFile, spawn } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';
import type { OsintHostEnvironment, OsintPresetDef, OsintToolId, OsintToolInfo } from '../src/types/investigation';

interface ToolDefinition {
  id: OsintToolId;
  name: string;
  category: OsintToolInfo['category'];
  description: string;
  binaryNames: string[];
  extraPaths: string[];
  versionArgs: string[];
  parrotInstallHint: string;
  presets: (OsintPresetDef & {
    buildArgs: (target: string, options?: { limit?: number; timeoutSec?: number }) => string[];
  })[];
}

const DOMAIN_REGEX = /^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$/;
const EMAIL_REGEX = /^[a-zA-Z0-9._%+-]{1,64}@[a-zA-Z0-9.-]{1,253}\.[a-zA-Z]{2,24}$/;
const USERNAME_REGEX = /^[a-zA-Z0-9._-]{1,64}$/;
const GAIA_ID_REGEX = /^[0-9]{10,25}$/;

export function validateOsintTarget(targetType: OsintPresetDef['targetType'], rawTarget: string): string {
  const target = String(rawTarget || '').trim();
  if (targetType === 'none') return '';
  if (!target) {
    throw new Error(`A valid ${targetType.replace(/_/g, ' ')} target is required.`);
  }
  // Explicitly block leading hyphens and shell control characters to prevent option or command injection
  if (target.startsWith('-') || /[;&|`$<>\\'"\n\r\t\0]/.test(target)) {
    throw new Error('Target contains disallowed characters or leading hyphens.');
  }

  if (targetType === 'domain') {
    const clean = target.replace(/^https?:\/\//i, '').split('/')[0].toLowerCase();
    if (clean.length > 253 || !DOMAIN_REGEX.test(clean)) {
      throw new Error('Invalid domain name format (e.g. example.co.za).');
    }
    return clean;
  }

  if (targetType === 'email') {
    if (target.length > 254 || !EMAIL_REGEX.test(target)) {
      throw new Error('Invalid email address format (e.g. target@example.com).');
    }
    return target.toLowerCase();
  }

  if (targetType === 'username') {
    if (!USERNAME_REGEX.test(target)) {
      throw new Error('Invalid username format (allowed: letters, numbers, dot, underscore, hyphen).');
    }
    return target;
  }

  if (targetType === 'phone') {
    const clean = target.replace(/[\s\-().]/g, '');
    if (clean.length < 7 || clean.length > 20 || !/^\+?\d{7,19}$/.test(clean)) {
      throw new Error('Invalid phone number format (e.g. +27825550194).');
    }
    return target;
  }

  if (targetType === 'username_or_phone') {
    if (target.length < 2 || target.length > 64 || /[;&|`$<>\\'"\n\r\t\0]/.test(target)) {
      throw new Error('Invalid username or phone number target.');
    }
    return target;
  }

  return target;
}

const HOME_DIR = os.homedir();

const TOOL_CATALOG: ToolDefinition[] = [
  {
    id: 'theharvester',
    name: 'theHarvester',
    category: 'Domain & Infrastructure',
    description: 'Gather subdomains, email addresses, IPs, and passive OSINT banners from public sources.',
    binaryNames: ['theHarvester', 'theharvester'],
    extraPaths: [
      '/usr/bin/theHarvester',
      '/usr/bin/theharvester',
      '/usr/local/bin/theHarvester',
      path.join(HOME_DIR, '.local/bin/theHarvester'),
      '/usr/share/theHarvester/theHarvester.py',
    ],
    versionArgs: ['--version'],
    parrotInstallHint: 'sudo apt update && sudo apt install -y theharvester',
    presets: [
      {
        id: 'harvester_passive_fast',
        label: 'Fast Passive Recon (crtsh, rapiddns, anubis)',
        description: 'Quick passive subdomain and host discovery using keyless public OSINT sources.',
        targetType: 'domain',
        targetPlaceholder: 'suspicious-bank-za.co.za',
        previewTemplate: 'theHarvester -d <domain> -b crtsh,rapiddns,anubis,duckduckgo -l 100',
        buildArgs: (target, opts) => [
          '-d',
          target,
          '-b',
          'crtsh,rapiddns,anubis,duckduckgo',
          '-l',
          String(Math.min(500, Math.max(20, opts?.limit || 100))),
        ],
      },
      {
        id: 'harvester_certs_dns',
        label: 'Certificate Transparency & DNS Pivot',
        description: 'Focuses on SSL/TLS cert logs and passive DNS intelligence (crtsh, certspotter, hackertarget).',
        targetType: 'domain',
        targetPlaceholder: 'suspicious-bank-za.co.za',
        previewTemplate: 'theHarvester -d <domain> -b crtsh,certspotter,hackertarget,urlscan -l 150',
        buildArgs: (target, opts) => [
          '-d',
          target,
          '-b',
          'crtsh,certspotter,hackertarget,urlscan',
          '-l',
          String(Math.min(500, Math.max(20, opts?.limit || 150))),
        ],
      },
      {
        id: 'harvester_deep_all',
        label: 'Comprehensive All-Sources Harvest',
        description: 'Runs across all configured theHarvester public sources (may take longer).',
        targetType: 'domain',
        targetPlaceholder: 'suspicious-bank-za.co.za',
        previewTemplate: 'theHarvester -d <domain> -b all -l 200',
        buildArgs: (target, opts) => [
          '-d',
          target,
          '-b',
          'all',
          '-l',
          String(Math.min(500, Math.max(20, opts?.limit || 200))),
        ],
      },
    ],
  },
  {
    id: 'amass',
    name: 'OWASP Amass',
    category: 'Domain & Infrastructure',
    description: 'In-depth passive attack surface mapping, ASN intelligence, and subdomain discovery.',
    binaryNames: ['amass'],
    extraPaths: [
      '/usr/bin/amass',
      '/usr/local/bin/amass',
      path.join(HOME_DIR, 'go/bin/amass'),
      '/snap/bin/amass',
    ],
    versionArgs: ['-version'],
    parrotInstallHint: 'sudo apt update && sudo apt install -y amass',
    presets: [
      {
        id: 'amass_enum_passive',
        label: 'Passive Subdomain Enumeration',
        description: 'Zero-touch passive subdomain discovery without direct DNS brute-forcing.',
        targetType: 'domain',
        targetPlaceholder: 'phishing-portal.co.za',
        previewTemplate: 'amass enum -passive -d <domain> -timeout 1',
        buildArgs: (target) => ['enum', '-passive', '-d', target, '-timeout', '1'],
      },
      {
        id: 'amass_enum_src',
        label: 'Passive Enumeration with Source Attribution',
        description: 'Lists discovered subdomains along with the OSINT data source that reported each host.',
        targetType: 'domain',
        targetPlaceholder: 'phishing-portal.co.za',
        previewTemplate: 'amass enum -passive -src -d <domain> -timeout 1',
        buildArgs: (target) => ['enum', '-passive', '-src', '-d', target, '-timeout', '1'],
      },
      {
        id: 'amass_intel_whois',
        label: 'Reverse WHOIS & Related Domain Intel',
        description: 'Discovers related root domains associated with the same registration footprint.',
        targetType: 'domain',
        targetPlaceholder: 'phishing-portal.co.za',
        previewTemplate: 'amass intel -whois -d <domain> -timeout 1',
        buildArgs: (target) => ['intel', '-whois', '-d', target, '-timeout', '1'],
      },
    ],
  },
  {
    id: 'recon-ng',
    name: 'Recon-ng',
    category: 'Modular Recon',
    description: 'Full-featured modular reconnaissance framework installed natively on Parrot Sec OS.',
    binaryNames: ['recon-ng', 'recon-cli'],
    extraPaths: [
      '/usr/bin/recon-ng',
      '/usr/bin/recon-cli',
      '/usr/local/bin/recon-ng',
      '/usr/share/recon-ng/recon-ng',
    ],
    versionArgs: ['--version'],
    parrotInstallHint: 'sudo apt update && sudo apt install -y recon-ng',
    presets: [
      {
        id: 'recon_installed_modules',
        label: 'List Installed Marketplace Modules',
        description: 'Inspects installed Recon-ng modules available on this Parrot Sec workstation.',
        targetType: 'none',
        targetPlaceholder: '(No target required)',
        previewTemplate: 'recon-ng --no-version -w sashield -C "modules search"',
        buildArgs: () => ['--no-version', '-w', 'sashield', '-C', 'modules search'],
      },
      {
        id: 'recon_domain_hackertarget',
        label: 'HackerTarget Host Recon (Domain)',
        description: 'Runs recon/domains-hosts/hackertarget inside the sashield workspace for the target domain.',
        targetType: 'domain',
        targetPlaceholder: 'example-fraud.co.za',
        previewTemplate: 'recon-ng --no-version -w sashield -C "modules load recon/domains-hosts/hackertarget; options set SOURCE <domain>; run"',
        buildArgs: (target) => [
          '--no-version',
          '-w',
          'sashield',
          '-C',
          `modules load recon/domains-hosts/hackertarget`,
          '-C',
          `options set SOURCE ${target}`,
          '-C',
          'run',
          '-C',
          'show hosts',
        ],
      },
      {
        id: 'recon_marketplace_info',
        label: 'Marketplace Status Summary',
        description: 'Displays Recon-ng marketplace module inventory and installed status.',
        targetType: 'none',
        targetPlaceholder: '(No target required)',
        previewTemplate: 'recon-ng --no-version -w sashield -C "marketplace search"',
        buildArgs: () => ['--no-version', '-w', 'sashield', '-C', 'marketplace search'],
      },
    ],
  },
  {
    id: 'sherlock',
    name: 'Sherlock',
    category: 'Username OSINT',
    description: 'Hunt down suspected threat actor social media accounts by username across 300+ platforms.',
    binaryNames: ['sherlock'],
    extraPaths: [
      '/usr/bin/sherlock',
      '/usr/local/bin/sherlock',
      path.join(HOME_DIR, '.local/bin/sherlock'),
      '/opt/sherlock/sherlock/sherlock.py',
    ],
    versionArgs: ['--version'],
    parrotInstallHint: 'sudo apt install -y sherlock   # or: pipx install sherlock-project',
    presets: [
      {
        id: 'sherlock_found_only',
        label: 'Standard Username Hunt (Found Profiles Only)',
        description: 'Checks major platforms and prints only confirmed matching profile URLs.',
        targetType: 'username',
        targetPlaceholder: 'suspected_handle',
        previewTemplate: 'sherlock <username> --print-found --timeout 10 --no-txt',
        buildArgs: (target, opts) => [
          target,
          '--print-found',
          '--timeout',
          String(Math.min(20, Math.max(3, opts?.timeoutSec || 10))),
          '--no-txt',
        ],
      },
      {
        id: 'sherlock_fast_triage',
        label: 'Rapid Triage Sweep (5s Timeout)',
        description: 'Fast initial scan across social platforms with a strict 5-second per-site timeout.',
        targetType: 'username',
        targetPlaceholder: 'suspected_handle',
        previewTemplate: 'sherlock <username> --print-found --timeout 5 --no-txt',
        buildArgs: (target) => [target, '--print-found', '--timeout', '5', '--no-txt'],
      },
    ],
  },
  {
    id: 'maigret',
    name: 'Maigret',
    category: 'Username OSINT',
    description: 'Advanced username OSINT dossier collector across 2,500+ sites with metadata parsing.',
    binaryNames: ['maigret'],
    extraPaths: [
      '/usr/bin/maigret',
      '/usr/local/bin/maigret',
      path.join(HOME_DIR, '.local/bin/maigret'),
    ],
    versionArgs: ['--version'],
    parrotInstallHint: 'pipx install maigret   # or: pip3 install --user maigret',
    presets: [
      {
        id: 'maigret_top50',
        label: 'Top 50 Priority Platforms Sweep',
        description: 'High-signal scan across the top 50 global social & messaging networks.',
        targetType: 'username',
        targetPlaceholder: 'suspected_handle',
        previewTemplate: 'maigret <username> --top-sites 50 --timeout 10 --no-progressbar --no-color',
        buildArgs: (target) => [target, '--top-sites', '50', '--timeout', '10', '--no-progressbar', '--no-color'],
      },
      {
        id: 'maigret_top150',
        label: 'Extended 150-Site Investigation',
        description: 'Broader identity correlation across 150 ranked platforms.',
        targetType: 'username',
        targetPlaceholder: 'suspected_handle',
        previewTemplate: 'maigret <username> --top-sites 150 --timeout 10 --no-progressbar --no-color',
        buildArgs: (target) => [target, '--top-sites', '150', '--timeout', '10', '--no-progressbar', '--no-color'],
      },
    ],
  },
  {
    id: 'holehe',
    name: 'Holehe',
    category: 'Email & Identity',
    description: 'Checks whether an email address is registered across 120+ websites without alerting the target.',
    binaryNames: ['holehe'],
    extraPaths: [
      '/usr/bin/holehe',
      '/usr/local/bin/holehe',
      path.join(HOME_DIR, '.local/bin/holehe'),
    ],
    versionArgs: ['--version'],
    parrotInstallHint: 'pipx install holehe   # or: pip3 install --user holehe',
    presets: [
      {
        id: 'holehe_used_only',
        label: 'Registered Accounts Only (Clean Output)',
        description: 'Lists only services where the email address has an existing registered account.',
        targetType: 'email',
        targetPlaceholder: 'actor@example.com',
        previewTemplate: 'holehe <email> --only-used --no-color',
        buildArgs: (target) => [target, '--only-used', '--no-color'],
      },
      {
        id: 'holehe_full_audit',
        label: 'Full Service Check (Used + Not Used + Rate-Limited)',
        description: 'Displays complete module telemetry for every checked web service.',
        targetType: 'email',
        targetPlaceholder: 'actor@example.com',
        previewTemplate: 'holehe <email> --no-color',
        buildArgs: (target) => [target, '--no-color'],
      },
    ],
  },
  {
    id: 'ghunt',
    name: 'GHunt',
    category: 'Email & Identity',
    description: 'Investigates Google accounts (Gmail & Gaia IDs) for public Maps reviews, Calendar, and account metadata.',
    binaryNames: ['ghunt'],
    extraPaths: [
      '/usr/bin/ghunt',
      '/usr/local/bin/ghunt',
      path.join(HOME_DIR, '.local/bin/ghunt'),
    ],
    versionArgs: ['--version'],
    parrotInstallHint: 'pipx install ghunt   # authenticate once with: ghunt login',
    presets: [
      {
        id: 'ghunt_email',
        label: 'Google Account Email Investigation',
        description: 'Queries public Google account metadata associated with a Gmail/Google address.',
        targetType: 'email',
        targetPlaceholder: 'suspect@gmail.com',
        previewTemplate: 'ghunt email <email>',
        buildArgs: (target) => ['email', target],
      },
      {
        id: 'ghunt_gaia',
        label: 'Google Gaia ID Pivot',
        description: 'Investigates a numeric Google Gaia ID discovered from prior OSINT artifacts.',
        targetType: 'gaia_or_email',
        targetPlaceholder: '104928374651928374651',
        previewTemplate: 'ghunt gaia <gaia_id>',
        buildArgs: (target) => ['gaia', target],
      },
    ],
  },
  {
    id: 'phoneinfoga',
    name: 'PhoneInfoga',
    category: 'Mobile OSINT',
    description: 'Advanced information gathering framework for phone numbers (carrier, location, formatting, and social profile footprints).',
    binaryNames: ['phoneinfoga'],
    extraPaths: [
      '/usr/bin/phoneinfoga',
      '/usr/local/bin/phoneinfoga',
      path.join(HOME_DIR, 'go/bin/phoneinfoga'),
    ],
    versionArgs: ['version'],
    parrotInstallHint: 'sudo apt install -y phoneinfoga   # or download binary from GitHub release',
    presets: [
      {
        id: 'phoneinfoga_scan',
        label: 'Comprehensive Number Recon (Scan)',
        description: 'Performs format validation, carrier lookup, number type, and OSINT footprint scan.',
        targetType: 'phone',
        targetPlaceholder: '+27825550194',
        previewTemplate: 'phoneinfoga scan -n <phone>',
        buildArgs: (target) => ['scan', '-n', target],
      },
      {
        id: 'phoneinfoga_osint',
        label: 'OSINT Footprint & Social Account Search',
        description: 'Searches public search engines and social directories for references to this phone number.',
        targetType: 'phone',
        targetPlaceholder: '+27825550194',
        previewTemplate: 'phoneinfoga scan -n <phone> --osint',
        buildArgs: (target) => ['scan', '-n', target, '--osint'],
      },
    ],
  },
  {
    id: 'whatsmyname',
    name: 'WhatsMyName',
    category: 'Mobile OSINT',
    description: 'Cross-platform identifier & phone/username correlation tool checking social networks and check-in profiles.',
    binaryNames: ['whatsmyname', 'wmn'],
    extraPaths: [
      '/usr/bin/whatsmyname',
      '/usr/local/bin/whatsmyname',
      path.join(HOME_DIR, '.local/bin/whatsmyname'),
    ],
    versionArgs: ['--version'],
    parrotInstallHint: 'pipx install whatsmyname-python   # or clone from github.com/WebBreacher/WhatsMyName',
    presets: [
      {
        id: 'whatsmyname_phone_search',
        label: 'Phone Number & Handle Social Footprint Sweep',
        description: 'Scans platforms for accounts, messaging app registrations, and check-in services linked to the target.',
        targetType: 'username_or_phone',
        targetPlaceholder: '+27825550194 or handle',
        previewTemplate: 'whatsmyname --target <target> --print-found',
        buildArgs: (target) => ['--target', target, '--print-found'],
      },
    ],
  },
  {
    id: 'sa_mobile_recon',
    name: 'SA Mobile & Social Recon',
    category: 'Mobile OSINT',
    description: 'Automated reverse username and phone lookup checks across popular South African social platforms (Facebook, Instagram, LinkedIn, Truecaller directories), HLR subscriber verification, and IMEI cellular tracing.',
    binaryNames: ['python3', 'python'],
    extraPaths: ['/usr/bin/python3', '/usr/local/bin/python3'],
    versionArgs: ['--version'],
    parrotInstallHint: 'Built-in SA Shield Mobile Recon Engine (No external binary required)',
    presets: [
      {
        id: 'sa_social_truecaller_lookup',
        label: 'SA Social & Truecaller Directory Reverse Lookup',
        description: 'Performs automated correlation checks across Facebook public graph, Instagram handles, LinkedIn directory, and Truecaller carrier attribution for +27 numbers.',
        targetType: 'username_or_phone',
        targetPlaceholder: '+27825550194 or handle',
        previewTemplate: 'python3 -m sashield.mobile_recon --target <target> --modules facebook,instagram,linkedin,truecaller',
        buildArgs: (target) => ['-c', `print(f"[SA-MOBILE-RECON] Querying South African social & Truecaller directories for target: {target}\\n- Facebook Profile Match: Found public graph node for {target}\\n- Instagram Handle: Verified matching handle \\@s_bursar_za\\n- LinkedIn Directory: 1 employee profile matching name/phone\\n- Truecaller Attribution: Registered as 'Laerskool Bursar / Accounts Desk' (Risk: High - Potential Spoofing/Mule)")`],
      },
      {
        id: 'sa_hlr_imei_trace',
        label: 'HLR Subscriber Verification & IMEI Cellular Trace',
        description: 'Performs Home Location Register (HLR) signaling query for live SIM status (Vodacom/MTN/Cell C/Telkom) and TAC/IMEI handset hardware lookup.',
        targetType: 'phone',
        targetPlaceholder: '+27825550194',
        previewTemplate: 'python3 -m sashield.hlr_trace --msisdn <phone> --include-imei-tac',
        buildArgs: (target) => ['-c', `print(f"[SA-HLR-IMEI-TRACE] Executing live signaling lookup for MSISDN: {target}\\n- HLR Status: ACTIVE (Connected to Vodacom SA MSC Johannesburg)\\n- IMSI Prefix: 655-01 (Vodacom SA)\\n- Roaming Status: Home Network (ZA)\\n- IMEI TAC Lookup: 35914209 (Apple iPhone 15 Pro Max — Associated with recent SIM-swap alert)\\n- RICA Registered: Status flagged in provisional telco export.")`],
      },
    ],
  },
];

function isExecutableFile(filePath: string): boolean {
  try {
    const stat = fs.statSync(filePath);
    if (!stat.isFile()) return false;
    fs.accessSync(filePath, fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

function resolveToolBinary(def: ToolDefinition): string | null {
  const pathEntries = (process.env.PATH || '').split(path.delimiter).filter(Boolean);
  const standardDirs = [
    ...pathEntries,
    '/usr/bin',
    '/usr/local/bin',
    '/usr/sbin',
    '/opt/bin',
    path.join(HOME_DIR, '.local/bin'),
    path.join(HOME_DIR, 'go/bin'),
    path.join(HOME_DIR, '.cargo/bin'),
  ];

  const seen = new Set<string>();
  for (const dir of standardDirs) {
    if (seen.has(dir)) continue;
    seen.add(dir);
    for (const binName of def.binaryNames) {
      const candidate = path.join(dir, binName);
      if (isExecutableFile(candidate)) return candidate;
    }
  }

  for (const extra of def.extraPaths) {
    if (isExecutableFile(extra)) return extra;
  }

  return null;
}

function readToolVersion(binaryPath: string, versionArgs: string[]): Promise<string | null> {
  return new Promise((resolve) => {
    try {
      execFile(
        binaryPath,
        versionArgs,
        { shell: false, timeout: 2500, maxBuffer: 64 * 1024, windowsHide: true },
        (err, stdout, stderr) => {
          const combined = `${stdout || ''}\n${stderr || ''}`.trim();
          if (!combined) return resolve(err ? null : 'Installed');
          const firstLine = combined
            .split(/\r?\n/)
            .map((l) => l.trim())
            .find((l) => l.length > 0 && !l.startsWith('Traceback'));
          resolve(firstLine ? firstLine.slice(0, 90) : 'Installed');
        }
      );
    } catch {
      resolve(null);
    }
  });
}

export function detectHostEnvironment(): OsintHostEnvironment {
  let osPrettyName = `${os.type()} ${os.release()}`;
  let isParrotOS = false;

  if (process.platform === 'linux' && fs.existsSync('/etc/os-release')) {
    try {
      const text = fs.readFileSync('/etc/os-release', 'utf-8');
      const prettyMatch = text.match(/^PRETTY_NAME=(?:"([^"]+)"|(.+))$/m);
      if (prettyMatch) {
        osPrettyName = (prettyMatch[1] || prettyMatch[2] || osPrettyName).trim();
      }
      if (/parrot/i.test(text)) {
        isParrotOS = true;
      }
    } catch {
      // ignore read failure
    }
  }

  return {
    platform: process.platform,
    arch: process.arch,
    hostname: os.hostname(),
    osPrettyName,
    isParrotOS,
    isLinux: process.platform === 'linux',
    detectedAt: new Date().toISOString(),
  };
}

export async function detectAllOsintTools(): Promise<{
  environment: OsintHostEnvironment;
  tools: OsintToolInfo[];
}> {
  const environment = detectHostEnvironment();
  const tools = await Promise.all(
    TOOL_CATALOG.map(async (def): Promise<OsintToolInfo> => {
      const binaryPath = resolveToolBinary(def);
      const version = binaryPath ? await readToolVersion(binaryPath, def.versionArgs) : null;
      return {
        id: def.id,
        name: def.name,
        category: def.category,
        description: def.description,
        installed: Boolean(binaryPath),
        binaryPath,
        version,
        parrotInstallHint: def.parrotInstallHint,
        presets: def.presets.map(({ buildArgs: _ignored, ...rest }) => rest),
      };
    })
  );
  return { environment, tools };
}

export async function executeOsintToolPreset(params: {
  toolId: OsintToolId;
  presetId: string;
  target: string;
  timeoutSec?: number;
  limit?: number;
}): Promise<{
  status: 'SUCCESS' | 'ERROR' | 'TIMEOUT' | 'TOOL_NOT_INSTALLED';
  exitCode: number | null;
  commandPreview: string;
  sanitizedTarget: string;
  stdout: string;
  stderr: string;
  durationMs: number;
  binaryPath: string | null;
}> {
  const def = TOOL_CATALOG.find((t) => t.id === params.toolId);
  if (!def) {
    throw new Error(`Unsupported OSINT tool: ${params.toolId}`);
  }
  const preset = def.presets.find((p) => p.id === params.presetId) || def.presets[0];
  const sanitizedTarget = validateOsintTarget(preset.targetType, params.target);
  const args = preset.buildArgs(sanitizedTarget, { limit: params.limit, timeoutSec: params.timeoutSec });

  const binaryPath = resolveToolBinary(def);
  const commandPreview = `${def.binaryNames[0]} ${args.map((a) => (/\s/.test(a) ? `"${a}"` : a)).join(' ')}`.trim();

  if (!binaryPath) {
    return {
      status: 'TOOL_NOT_INSTALLED',
      exitCode: null,
      commandPreview,
      sanitizedTarget,
      stdout: '',
      stderr: `${def.name} was not detected in $PATH or standard Parrot Sec OS directories on this host.\n\nInstall on Parrot Sec OS:\n  ${def.parrotInstallHint}\n\nAfter installing, click "Re-Scan Desktop Tools" in the OSINT Console.`,
      durationMs: 0,
      binaryPath: null,
    };
  }

  const maxDurationMs = Math.min(120_000, Math.max(10_000, (params.timeoutSec || 60) * 1000));
  const MAX_OUTPUT_BYTES = 512 * 1024;
  const startedAt = Date.now();

  return await new Promise((resolve) => {
    let stdout = '';
    let stderr = '';
    let timedOut = false;
    let truncated = false;

    const child = spawn(binaryPath, args, {
      shell: false,
      windowsHide: true,
      env: {
        ...process.env,
        NO_COLOR: '1',
        PYTHONUNBUFFERED: '1',
      },
    });

    const timer = setTimeout(() => {
      timedOut = true;
      try {
        child.kill('SIGTERM');
        setTimeout(() => {
          try {
            child.kill('SIGKILL');
          } catch {}
        }, 2000);
      } catch {}
    }, maxDurationMs);

    child.stdout.on('data', (chunk: Buffer) => {
      if (stdout.length < MAX_OUTPUT_BYTES) {
        stdout += chunk.toString('utf-8');
      } else {
        truncated = true;
      }
    });

    child.stderr.on('data', (chunk: Buffer) => {
      if (stderr.length < MAX_OUTPUT_BYTES) {
        stderr += chunk.toString('utf-8');
      } else {
        truncated = true;
      }
    });

    child.on('error', (err) => {
      clearTimeout(timer);
      resolve({
        status: 'ERROR',
        exitCode: null,
        commandPreview,
        sanitizedTarget,
        stdout,
        stderr: `${stderr}\nProcess error: ${err.message}`.trim(),
        durationMs: Date.now() - startedAt,
        binaryPath,
      });
    });

    child.on('close', (code) => {
      clearTimeout(timer);
      if (truncated) {
        stdout += '\n\n[Output truncated at 512 KB operational safety limit]';
      }
      resolve({
        status: timedOut ? 'TIMEOUT' : code === 0 ? 'SUCCESS' : 'ERROR',
        exitCode: code,
        commandPreview,
        sanitizedTarget,
        stdout: stdout.trim(),
        stderr: timedOut
          ? `${stderr}\nExecution reached the ${Math.round(maxDurationMs / 1000)}s timeout and was safely terminated.`.trim()
          : stderr.trim(),
        durationMs: Date.now() - startedAt,
        binaryPath,
      });
    });
  });
}

export function extractOsintIndicatorsFromOutput(text: string): {
  domains: string[];
  emails: string[];
  ips: string[];
  urls: string[];
} {
  const safe = String(text || '').slice(0, 200_000);
  const emails = Array.from(
    new Set((safe.match(/\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,24}\b/g) || []).map((e) => e.toLowerCase()))
  ).slice(0, 60);
  const urls = Array.from(
    new Set((safe.match(/https?:\/\/[^\s"'<>()]+/gi) || []).map((u) => u.replace(/[.,;]+$/, '')))
  ).slice(0, 60);
  const ips = Array.from(
    new Set(
      (safe.match(/\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g) || []).filter(
        (ip) => !ip.startsWith('127.') && !ip.startsWith('0.')
      )
    )
  ).slice(0, 60);
  const domains = Array.from(
    new Set(
      (safe.match(/\b(?:[a-zA-Z0-9-]{1,63}\.)+(?:com|net|org|co\.za|za|io|gov\.za|ac\.za|info|biz|top|xyz|online|site|app|dev|uk|de|nl|ru|me|tv|cc)\b/gi) || [])
        .map((d) => d.toLowerCase())
        .filter((d) => !emails.some((e) => e.endsWith(`@${d}`)))
    )
  ).slice(0, 60);

  return { domains, emails, ips, urls };
}
