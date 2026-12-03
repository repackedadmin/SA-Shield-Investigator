# SA Shield Investigator

**Digital fraud investigation mapping, cross-case intelligence correlation, abuse takedown operations, and South African law enforcement evidence referral platform.**

*Stand Together Against Cybercrime — Built for South African cybercrime investigators, victim advocates, and community defenders.*

---

## Overview

**SA Shield Investigator** is a self-contained, forensic-grade digital investigation workstation built to transform raw scam and cybercrime reports into structured, verifiable intelligence dossiers. Designed with South African legal and privacy standards in mind—including the **Protection of Personal Information Act (POPIA)** and the **Cybercrimes Act 19 of 2020**—the platform isolates each case inside its own operational workspace while safely correlating shared threat infrastructure across authorised investigations.

Every uploaded exhibit is sealed with a **SHA-256** cryptographic fingerprint on intake, every investigative action is recorded in a tamper-evident hash-chained audit ledger, and sensitive personal information (ID numbers, phone numbers, emails, IP addresses, and bank accounts) is protected by default with granular masking and live screen-blur controls for safe educational recordings.

---

## Features & Functionality

### 1. Investigation Library & Case Operations
- **Four Operational Views**: Switch between **Card Grid**, **Compact List**, **Detailed Table**, and **Kanban Board** views with multi-dimensional filtering (classification, severity, status, lead investigator, creation date, activity window, archived state, and outstanding takedowns).
- **Entity Activity Sparklines**: Every row and card includes an interactive mini sparkline visualizing the timeline of entity additions for that case, complete with hover day-scrubbing tooltips and 7-day velocity indicators.
- **Multi-Select Bulk Operations**: Persistent bulk action bar supporting **Archive / Restore Selected**, **Assign Selected to Investigator**, **Bulk Tagging** (add/remove labels), **Bulk Metadata Export** (POPIA-safe CSV/JSON), and **Bulk SAPS Referral PDF Evidence Packages**.
- **Real-Time Export Notifications**: Live toast notifications track bulk PDF package generation and confirm when the consolidated dossier has been saved to the user's local directory and forensic export archive, complete with file size, package reference, and one-click SHA-256 copy.
- **Recent Searches & Quick Actions**: Persisted search history dropdown in the library toolbar alongside card quick-action buttons (*Edit Details*, *Open Report*, *PDF Studio*, *Archive/Restore*).

### 2. Global Cross-Case Search & Visual Highlighting
- **Instant Global Header Search**: Indexes case references, titles, summaries, and authorised entities/indicators across all permitted investigations.
- **Destination Visual Highlighting**: Clicking a search result navigates straight into the target workspace, displays a match summary bar with one-click section jump tabs, visually highlights matching text across headers, trees, narratives, IOCs, findings, tasks, and notes, and automatically focuses matched entities in the inspector—while continuing to respect POPIA blur controls.

### 3. Complete Investigation Workspace & Intelligence Engine
- **Modular Case Dossier**: Tailored workspace navigation covering *Overview*, *Incident Details*, *Investigation Tree*, *Visual Intelligence Map*, *Evidence Vault*, *Email Analysis*, *SMS & Messaging Analysis*, *Domain & Infrastructure Intelligence*, *Financial Intelligence*, *Indicators of Compromise*, *Investigation Timeline*, *Investigator Notebook*, *Findings*, *Related Investigations*, *Takedown Centre*, *SAPS Referrals*, *Report Studio*, *Export Centre*, and *Audit History*.
- **Intelligent Investigation Tree**: Persistent hierarchical tree linking incident records, communication channels, infrastructure, financial accounts, evidence, findings, takedowns, and referrals.
- **Universal Entity Inspector**: Inspect any domain, IP, phone number, email, bank account, wallet, or exhibit with original vs. normalised values, confidence/verification status, supporting evidence, connected cases, enrichment history, and watchlist controls.
- **Entity Bookmarks, Quick Tasks & Quick Notes**: Star critical nodes or evidence into a persistent *Bookmarks* tab, track operational sub-tasks (including one-click presets like *Evidence verification*, *Contact ISP*, and *Legal drafting*) with live completion progress, and capture rapid case observations in the persistent right panel.
- **Chronological Investigation Timeline**: Visual multi-lane timeline derived from case logs and investigative milestones.

### 4. Forensic Evidence Vault & Technical Analysers
- **SHA-256 Evidence Vault**: Controlled evidence intake with automatic SHA-256 hashing, custody notes, disclosure approval flags (Law Enforcement / Takedown), and **AI-assisted auto-tagging** suggesting categories (*Financial*, *Cryptocurrency*, *Identity*, *Communications*, etc.).
- **Phishing Email & SMiShing / WhatsApp Analysers**: Parse `.eml` files, raw headers, pasted suspicious emails, and messaging threads safely without executing attachments or active content; extract senders, authentication results (SPF/DKIM/DMARC), URLs, and attachment hashes for investigator-approved entity promotion.
- **Passive Intelligence Enrichment Engine**: Configurable server-side passive lookups (RDAP, DNS, ASN, Certificate Transparency, VirusTotal, URLScan.io, AbuseIPDB, Shodan, Censys, Google Web Risk, and public blockchain explorers) with SSRF/private-network protection and full provenance logging.

### 5. Visual Mapping, Command Centre & Cross-Case Correlation
- **Visual Mapping Engine**: Interactive node-and-edge relationship canvas supporting saved layouts, snapshots, and sanitized SVG/GraphML/interactive HTML exports.
- **Command Centre**: Executive overview with database-derived operational KPIs and a multi-stage Kanban board (*Initial Assessment*, *Evidence Collection*, *Correlation*, *Law Enforcement Referral*, *Closed*).
- **Correlation Centre & Global Entity Network**: Automatically surfaces shared indicators across authorised cases and renders an interactive force-directed **Global Entity Network** to help uncover linked scam networks without overstating unverified attribution.

### 6. Desktop OSINT Console (Parrot Sec OS Ready)
- **Built-In OSINT Orchestrator**: Dedicated **OSINT Console** with curated presets and auto-detection for locally installed desktop security and OSINT tools—including **theHarvester**, **Amass**, **Recon-ng**, **Sherlock**, **Maigret**, **Holehe**, and **GHunt**—allowing investigators to run ethical passive reconnaissance and extract discovered indicators straight into investigations.

### 7. Report Studio, Redaction Profiles & Recording Privacy Mode
- **Report Studio & Export Centre**: Generate structured dossiers (PDF, DOCX, STIX 2.1, GraphML, CSV, and sealed Law Enforcement ZIP packages) that strictly separate victim allegations from verified technical observations and evidentiary gaps.
- **Redaction Profile Manager**: Create and reuse custom redaction rules (e.g., *SAPS / Hawks Referral*, *Full PII Redaction*, *Partial Masking*, *PII Only*).
- **Live Video Recording & POPIA Blur Controls**: One-click global sensitive-data blur, per-item reveal/re-blur toggles, draggable on-screen blur boxes, automatic inactivity re-masking, and persistent **Blur Personal Information** filters across report previews and exported PDFs so investigators can safely record scam-awareness walkthroughs without exposing victim PII.

### 8. Governance, RBAC, Customization & Built-In Storage
- **Role-Based Access Control (RBAC)**: Clearance-scoped case isolation (*Standard* vs. *Restricted* investigations) and explicit sensitive-data reveal controls.
- **Tamper-Evident Audit Ledger**: Hash-chained SHA-256 audit log with one-click cryptographic chain verification.
- **Built-In SQLite Storage & Settings**: Ships ready to run with an embedded local SQLite database (`data/sa_shield_investigator.db`) requiring zero external database setup, plus a **Settings** view for theme customization, investigator profile credentials (name, surname, email, mobile, website), and database backups.

---

## Why It Was Coded

Online fraud, phishing, smishing, WhatsApp impersonation, business email compromise (BEC), and cryptocurrency investment scams inflict devastating financial and emotional harm on South African citizens, pensioners, families, and small businesses every day. Victims frequently struggle to compile technical evidence in a format that banks, domain registrars, hosting providers, and law enforcement units can act upon quickly.

**SA Shield Investigator** was coded to bridge that gap by:
1. **Standardising Victim Support & Evidence Preservation**: Capturing reports once with forensic integrity (SHA-256 hashing, chain-of-custody logs, and clear fact-vs-allegation separation) so evidence holds up during provider escalations and SAPS/Hawks referrals.
2. **Connecting the Dots Across Cases**: Revealing recurring domains, mule bank accounts, phone numbers, and threat infrastructure across disparate victim complaints so one report helps protect thousands of others.
3. **Accelerating Infrastructure Disruption**: Streamlining lawful abuse reports and takedown workflows against malicious domains, hosting providers, and scam communication channels.
4. **Protecting Victim Privacy—Even on Camera**: Embedding POPIA-first masking and live screen-blur tooling directly into the workspace so investigators can produce public cybercrime awareness and educational videos without risking victim exposure.
5. **Running Autonomously on Investigator Workstations**: Providing an offline-capable, built-in SQLite forensic workstation that integrates seamlessly with ethical desktop OSINT toolchains such as Parrot Sec OS at zero cost to victims.

---

## By Whom

**SA Shield Investigator** is developed and maintained by **SA Shield NPO** (*Stand Together Against Cybercrime*) — a South African non-profit cybersecurity and anti-scam initiative powered by dedicated volunteer cyber investigators, open-source intelligence analysts, and community advocates working to keep scam reporting, cybercrime education, and victim assistance accessible across South Africa.

---

## Running Locally

### Prerequisites
- **Node.js** (v20+)
- Optional (for the desktop **OSINT Console**): Local installations of `theHarvester`, `amass`, `recon-ng`, `sherlock`, `maigret`, `holehe`, and/or `ghunt` (auto-detected on Linux / Parrot Sec OS).

### Setup & Commands
```bash
# 1. Install dependencies
npm install

# 2. Configure optional server-side environment variables
cp .env.example .env

# 3. Start the full-stack workstation (port 3000)
npm run dev

# Type-check & production build
npm run lint
npm run build
```

---

## Standalone Desktop Application (Windows & Linux)

**SA Shield Investigator** can be launched and distributed as a single self-contained desktop application for both **Windows** and **Linux** (including Parrot Sec OS, Debian, and Ubuntu) with its own embedded SQLite database (`better-sqlite3`) and zero external Node.js or database server dependencies.

### How the Built-in SQLite Database Works on Desktop
- **Windows**: Automatically initializes and persists `sa_shield_investigator.db`, `evidence/`, `exports/`, and `backups/` in `%APPDATA%\SA Shield Investigator\data\`.
- **Linux**: Automatically initializes and persists in `~/.config/SA Shield Investigator/data/`.
- **Custom Location**: Set `SA_SHIELD_DATA_DIR` before launch to point at an encrypted volume or custom forensic case drive.
- **Safety**: Single-instance locking prevents concurrent database conflicts, the embedded Express API binds strictly to `127.0.0.1` on an ephemeral local port, and closing the app performs a clean SQLite WAL checkpoint before exit.

### Desktop Launch & Build Commands
```bash
# Run locally as a standalone desktop window (builds frontend + desktop backend)
npm run desktop:dev

# Package for Linux (.AppImage single executable + .deb installer for Parrot Sec OS / Debian / Ubuntu)
npm run desktop:dist:linux

# Package for Windows (NSIS .exe installer + single-file Portable .exe)
npm run desktop:dist:win

# Package both Linux and Windows distributables into ./release/
npm run desktop:dist:all
```

> **Storage Note:** In local web mode (`npm run dev`), SA Shield Investigator initializes its built-in SQLite database and forensic artifact directories under `./data/` (configurable via `SA_SHIELD_DATA_DIR`). In standalone desktop mode, optional `.env` provider keys can be placed inside the OS user data folder alongside the SQLite database; API keys are read strictly in the local backend process and are never exposed to the browser renderer.

