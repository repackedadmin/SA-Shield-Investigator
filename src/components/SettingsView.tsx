import {
  CheckCircle2,
  Database,
  FolderOpen,
  Globe,
  HardDrive,
  Mail,
  Monitor,
  Palette,
  Phone,
  RefreshCw,
  RotateCcw,
  Save,
  ShieldCheck,
  User,
} from 'lucide-react';
import React, { useEffect, useState } from 'react';
import { apiFetch } from '../lib/api';
import { THEME_PRESETS, useThemeSettings } from '../lib/themeContext';
import { DesktopRuntimeInfo, ThemePresetId, UserSettingsProfile } from '../types/investigation';

function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function SettingsView() {
  const { profile, database, loading, saving, saveSettings, applyPreview, refreshSettings } =
    useThemeSettings();

  const [form, setForm] = useState<UserSettingsProfile>(profile);
  const [notice, setNotice] = useState<{ kind: 'success' | 'error'; text: string } | null>(null);
  const [backingUp, setBackingUp] = useState(false);
  const [desktopInfo, setDesktopInfo] = useState<DesktopRuntimeInfo | null>(null);

  useEffect(() => {
    setForm(profile);
  }, [profile]);

  useEffect(() => {
    let active = true;
    if (window.saShieldDesktop?.isDesktop) {
      window.saShieldDesktop
        .getRuntimeInfo()
        .then((info) => {
          if (active && info) setDesktopInfo(info);
        })
        .catch(() => {});
    }
    return () => {
      active = false;
    };
  }, []);

  async function handleOpenDesktopFolder(target: 'data' | 'exports' | 'backups') {
    if (!window.saShieldDesktop?.openDataFolder) return;
    const res = await window.saShieldDesktop.openDataFolder(target);
    if (!res.ok) {
      setNotice({ kind: 'error', text: res.error || `Unable to open ${target} folder.` });
    }
  }

  function updateField<K extends keyof UserSettingsProfile>(key: K, value: UserSettingsProfile[K]) {
    const next = { ...form, [key]: value };
    setForm(next);
    if (
      key === 'theme_preset' ||
      key === 'sidebar_bg' ||
      key === 'accent_color' ||
      key === 'surface_mode' ||
      key === 'font_scale'
    ) {
      applyPreview({
        theme_preset: next.theme_preset,
        sidebar_bg: next.sidebar_bg,
        accent_color: next.accent_color,
        surface_mode: next.surface_mode,
        font_scale: next.font_scale,
      });
    }
  }

  function handleSelectPreset(presetId: Exclude<ThemePresetId, 'custom'>) {
    const preset = THEME_PRESETS.find((p) => p.id === presetId);
    if (!preset) return;
    const next: UserSettingsProfile = {
      ...form,
      theme_preset: preset.id,
      sidebar_bg: preset.sidebar_bg,
      accent_color: preset.accent_color,
      surface_mode: preset.surface_mode,
    };
    setForm(next);
    applyPreview({
      theme_preset: preset.id,
      sidebar_bg: preset.sidebar_bg,
      accent_color: preset.accent_color,
      surface_mode: preset.surface_mode,
    });
  }

  async function handleSave(e: React.FormEvent) {
    e.preventDefault();
    setNotice(null);
    try {
      await saveSettings({
        first_name: form.first_name,
        surname: form.surname,
        email: form.email,
        mobile: form.mobile,
        website: form.website,
        organisation: form.organisation,
        role_title: form.role_title,
        theme_preset: form.theme_preset,
        sidebar_bg: form.sidebar_bg,
        accent_color: form.accent_color,
        surface_mode: form.surface_mode,
        font_scale: form.font_scale,
      });
      setNotice({
        kind: 'success',
        text: 'Investigator profile and workspace theme saved to the built-in SQLite database.',
      });
    } catch (err: any) {
      setNotice({ kind: 'error', text: err?.message || 'Failed to save settings.' });
    }
  }

  async function handleResetTheme() {
    setNotice(null);
    const def = THEME_PRESETS[0];
    const patch: Partial<UserSettingsProfile> = {
      theme_preset: def.id,
      sidebar_bg: def.sidebar_bg,
      accent_color: def.accent_color,
      surface_mode: def.surface_mode,
      font_scale: 'normal',
    };
    setForm((prev) => ({ ...prev, ...patch }));
    applyPreview(patch);
    try {
      await saveSettings(patch);
      setNotice({ kind: 'success', text: 'Theme restored to Midnight Navy default.' });
    } catch (err: any) {
      setNotice({ kind: 'error', text: err?.message || 'Unable to reset theme.' });
    }
  }

  async function handleCreateBackup() {
    setBackingUp(true);
    setNotice(null);
    try {
      const res = await apiFetch<{ backup_file?: string; message?: string }>('/api/admin/backup', {
        method: 'POST',
      });
      setNotice({
        kind: 'success',
        text: res.backup_file
          ? `SQLite backup snapshot created: ${res.backup_file}`
          : res.message || 'SQLite backup snapshot completed.',
      });
      await refreshSettings();
    } catch (err: any) {
      setNotice({ kind: 'error', text: err?.message || 'Failed to create SQLite backup.' });
    } finally {
      setBackingUp(false);
    }
  }

  return (
    <div className="p-6 max-w-5xl mx-auto space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-200 pb-4">
        <div>
          <h1 className="text-lg font-semibold text-slate-900 tracking-tight">
            Workspace Settings, Profile &amp; Built-in Database
          </h1>
          <p className="text-xs text-slate-500 mt-1">
            Customise the SA Shield Investigator theme, maintain your investigator credentials for reports and referrals, and inspect the embedded SQLite storage engine.
          </p>
        </div>
        <button
          type="button"
          onClick={() => refreshSettings()}
          disabled={loading}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium border border-slate-300 bg-white hover:bg-slate-50 text-slate-700 rounded-md cursor-pointer"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          Refresh Status
        </button>
      </div>

      {notice && (
        <div
          className={`px-4 py-2.5 rounded-md border text-xs flex items-center justify-between gap-3 ${
            notice.kind === 'success'
              ? 'bg-emerald-50 border-emerald-200 text-emerald-900'
              : 'bg-red-50 border-red-200 text-red-900'
          }`}
        >
          <span className="flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 shrink-0" />
            {notice.text}
          </span>
          <button
            type="button"
            onClick={() => setNotice(null)}
            className="underline text-[11px] cursor-pointer"
          >
            Dismiss
          </button>
        </div>
      )}

      <form onSubmit={handleSave} className="space-y-6">
        {/* SECTION 1: INVESTIGATOR PROFILE */}
        <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200 bg-slate-50 flex items-center justify-between">
            <div className="flex items-center gap-2">
              <User className="w-4 h-4 text-cyan-700" />
              <h2 className="text-sm font-semibold text-slate-900">Investigator Profile Details</h2>
            </div>
            <span className="text-[11px] text-slate-500 font-mono">
              Stored locally in SQLite
            </span>
          </div>

          <div className="p-5 grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
            <div>
              <label className="block font-semibold text-slate-700 mb-1">Name</label>
              <input
                type="text"
                value={form.first_name}
                onChange={(e) => updateField('first_name', e.target.value)}
                placeholder="First name"
                className="w-full px-3 py-2 border border-slate-300 rounded-md bg-white text-slate-900"
              />
            </div>

            <div>
              <label className="block font-semibold text-slate-700 mb-1">Surname</label>
              <input
                type="text"
                value={form.surname}
                onChange={(e) => updateField('surname', e.target.value)}
                placeholder="Surname"
                className="w-full px-3 py-2 border border-slate-300 rounded-md bg-white text-slate-900"
              />
            </div>

            <div>
              <label className="block font-semibold text-slate-700 mb-1 flex items-center gap-1.5">
                <Mail className="w-3.5 h-3.5 text-slate-400" />
                Email Address
              </label>
              <input
                type="email"
                value={form.email}
                onChange={(e) => updateField('email', e.target.value)}
                placeholder="investigator@organisation.co.za"
                className="w-full px-3 py-2 border border-slate-300 rounded-md bg-white text-slate-900"
              />
            </div>

            <div>
              <label className="block font-semibold text-slate-700 mb-1 flex items-center gap-1.5">
                <Phone className="w-3.5 h-3.5 text-slate-400" />
                Mobile Number
              </label>
              <input
                type="tel"
                value={form.mobile}
                onChange={(e) => updateField('mobile', e.target.value)}
                placeholder="+27 82 000 0000"
                className="w-full px-3 py-2 border border-slate-300 rounded-md bg-white text-slate-900"
              />
            </div>

            <div>
              <label className="block font-semibold text-slate-700 mb-1 flex items-center gap-1.5">
                <Globe className="w-3.5 h-3.5 text-slate-400" />
                Website
              </label>
              <input
                type="url"
                value={form.website}
                onChange={(e) => updateField('website', e.target.value)}
                placeholder="https://sashield.co.za"
                className="w-full px-3 py-2 border border-slate-300 rounded-md bg-white text-slate-900"
              />
            </div>

            <div>
              <label className="block font-semibold text-slate-700 mb-1">Organisation / Unit</label>
              <input
                type="text"
                value={form.organisation}
                onChange={(e) => updateField('organisation', e.target.value)}
                placeholder="e.g. Digital Forensics & Cyber Investigations"
                className="w-full px-3 py-2 border border-slate-300 rounded-md bg-white text-slate-900"
              />
            </div>

            <div className="md:col-span-2">
              <label className="block font-semibold text-slate-700 mb-1">Role / Designation</label>
              <input
                type="text"
                value={form.role_title}
                onChange={(e) => updateField('role_title', e.target.value)}
                placeholder="e.g. Lead Cybercrime & OSINT Investigator"
                className="w-full px-3 py-2 border border-slate-300 rounded-md bg-white text-slate-900"
              />
            </div>
          </div>
        </section>

        {/* SECTION 2: THEME CUSTOMIZATION */}
        <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200 bg-slate-50 flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Palette className="w-4 h-4 text-cyan-700" />
              <h2 className="text-sm font-semibold text-slate-900">Theme &amp; Workspace Customisation</h2>
            </div>
            <button
              type="button"
              onClick={handleResetTheme}
              className="inline-flex items-center gap-1 text-[11px] font-medium text-slate-600 hover:text-slate-900 cursor-pointer"
            >
              <RotateCcw className="w-3 h-3" />
              Reset to Midnight Navy Default
            </button>
          </div>

          <div className="p-5 space-y-5 text-xs">
            <div>
              <div className="font-semibold text-slate-700 mb-2">Theme Presets</div>
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
                {THEME_PRESETS.map((preset) => {
                  const selected = form.theme_preset === preset.id;
                  return (
                    <button
                      key={preset.id}
                      type="button"
                      onClick={() => handleSelectPreset(preset.id)}
                      className={`text-left p-3 rounded-lg border transition-colors cursor-pointer space-y-2 ${
                        selected
                          ? 'border-cyan-600 bg-cyan-50/40 ring-1 ring-cyan-600'
                          : 'border-slate-200 bg-white hover:border-slate-300'
                      }`}
                    >
                      <div className="flex items-center gap-1.5">
                        <span
                          className="w-5 h-5 rounded border border-slate-300 shrink-0"
                          style={{ backgroundColor: preset.sidebar_bg }}
                        />
                        <span
                          className="w-5 h-5 rounded border border-slate-300 shrink-0"
                          style={{ backgroundColor: preset.accent_color }}
                        />
                        <span
                          className={`ml-auto text-[10px] font-mono uppercase px-1.5 py-0.5 rounded border ${
                            preset.surface_mode === 'dark'
                              ? 'bg-slate-900 text-slate-100 border-slate-700'
                              : 'bg-slate-100 text-slate-700 border-slate-200'
                          }`}
                        >
                          {preset.surface_mode}
                        </span>
                      </div>
                      <div className="font-semibold text-slate-900">{preset.name}</div>
                      <p className="text-[11px] text-slate-500 leading-snug">{preset.description}</p>
                    </button>
                  );
                })}
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 pt-4 border-t border-slate-200">
              <div>
                <label className="block font-semibold text-slate-700 mb-1.5">Sidebar Colour</label>
                <div className="flex items-center gap-2">
                  <input
                    type="color"
                    value={form.sidebar_bg}
                    onChange={(e) => {
                      updateField('theme_preset', 'custom');
                      updateField('sidebar_bg', e.target.value);
                    }}
                    className="w-9 h-9 rounded border border-slate-300 cursor-pointer p-0.5 bg-white"
                  />
                  <input
                    type="text"
                    value={form.sidebar_bg}
                    onChange={(e) => {
                      updateField('theme_preset', 'custom');
                      updateField('sidebar_bg', e.target.value);
                    }}
                    className="flex-1 px-2.5 py-1.5 font-mono text-xs border border-slate-300 rounded bg-white text-slate-900"
                  />
                </div>
              </div>

              <div>
                <label className="block font-semibold text-slate-700 mb-1.5">Accent Colour</label>
                <div className="flex items-center gap-2">
                  <input
                    type="color"
                    value={form.accent_color}
                    onChange={(e) => {
                      updateField('theme_preset', 'custom');
                      updateField('accent_color', e.target.value);
                    }}
                    className="w-9 h-9 rounded border border-slate-300 cursor-pointer p-0.5 bg-white"
                  />
                  <input
                    type="text"
                    value={form.accent_color}
                    onChange={(e) => {
                      updateField('theme_preset', 'custom');
                      updateField('accent_color', e.target.value);
                    }}
                    className="flex-1 px-2.5 py-1.5 font-mono text-xs border border-slate-300 rounded bg-white text-slate-900"
                  />
                </div>
              </div>

              <div>
                <label className="block font-semibold text-slate-700 mb-1.5">Surface Mode</label>
                <div className="grid grid-cols-2 gap-1.5">
                  {(['light', 'dark'] as const).map((mode) => (
                    <button
                      key={mode}
                      type="button"
                      onClick={() => updateField('surface_mode', mode)}
                      className={`py-2 px-3 rounded border font-medium capitalize cursor-pointer ${
                        form.surface_mode === mode
                          ? 'bg-[#0B192C] text-white border-[#0B192C]'
                          : 'bg-white text-slate-700 border-slate-300 hover:bg-slate-50'
                      }`}
                    >
                      {mode}
                    </button>
                  ))}
                </div>
              </div>

              <div>
                <label className="block font-semibold text-slate-700 mb-1.5">Typography Density</label>
                <select
                  value={form.font_scale}
                  onChange={(e) =>
                    updateField('font_scale', e.target.value as UserSettingsProfile['font_scale'])
                  }
                  className="w-full px-2.5 py-2 border border-slate-300 rounded bg-white text-slate-900"
                >
                  <option value="compact">Compact (High Density)</option>
                  <option value="normal">Standard (Default)</option>
                  <option value="comfortable">Comfortable (Larger Type)</option>
                </select>
              </div>
            </div>

            <div className="flex justify-end pt-3 border-t border-slate-200">
              <button
                type="submit"
                disabled={saving}
                className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-[#0B192C] hover:bg-[#13294B] rounded-md cursor-pointer disabled:opacity-50"
              >
                <Save className="w-3.5 h-3.5 text-cyan-400" />
                {saving ? 'Saving Profile & Theme...' : 'Save Profile & Theme Settings'}
              </button>
            </div>
          </div>
        </section>
      </form>

      {/* SECTION 3: BUILT-IN SQLITE DATABASE */}
      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 bg-slate-50 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Database className="w-4 h-4 text-cyan-700" />
            <h2 className="text-sm font-semibold text-slate-900">Built-in SQLite Database Engine</h2>
          </div>
          <div className="flex items-center gap-2">
            <span className="inline-flex items-center gap-1 text-[11px] font-mono text-emerald-800 bg-emerald-50 border border-emerald-200 px-2 py-0.5 rounded">
              <ShieldCheck className="w-3.5 h-3.5" />
              {database?.mode === 'DESKTOP_BUILT_IN_SQLITE'
                ? 'Desktop Built-in SQLite Active'
                : database?.mode === 'EXTERNAL_ATTACHED_SQLITE'
                  ? 'External SQLite Attached'
                  : 'Built-in Embedded SQLite Active'}
            </span>
            <button
              type="button"
              onClick={handleCreateBackup}
              disabled={backingUp}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-white border border-slate-300 hover:bg-slate-50 text-slate-800 rounded-md cursor-pointer disabled:opacity-50"
            >
              <HardDrive className="w-3.5 h-3.5 text-cyan-700" />
              {backingUp ? 'Creating Snapshot...' : 'Create Backup Snapshot'}
            </button>
          </div>
        </div>

        <div className="p-5 space-y-4 text-xs">
          <p className="text-slate-600 leading-relaxed">
            SA Shield Investigator automatically provisions and maintains an embedded local SQLite database whenever no external database path is attached via <code className="font-mono text-[11px] bg-slate-100 px-1 py-0.5 rounded">SA_SHIELD_DATA_DIR</code>. All investigations, SHA-256 evidence metadata, OSINT console runs, bookmarks, notes, settings, and hash-chained audit logs persist locally without requiring external database servers.
          </p>

          {database && (
            <>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                <div className="p-3 rounded border border-slate-200 bg-slate-50">
                  <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                    Storage Engine
                  </div>
                  <div className="font-mono font-semibold text-slate-900 mt-1">{database.engine}</div>
                  <div className="text-[11px] text-slate-500 mt-0.5">
                    Journal: {database.journalMode.toUpperCase()} · FK:{' '}
                    {database.foreignKeysEnabled ? 'ON' : 'OFF'}
                  </div>
                </div>

                <div className="p-3 rounded border border-slate-200 bg-slate-50">
                  <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                    Database File &amp; Schema
                  </div>
                  <div className="font-mono font-semibold text-slate-900 mt-1 tabular-nums">
                    {formatBytes(database.fileSizeBytes)} · Schema v{database.schemaVersion}
                  </div>
                  <div className="font-mono text-[10px] text-slate-500 mt-0.5 truncate" title={database.dbPath}>
                    {database.dbPath}
                  </div>
                </div>

                <div className="p-3 rounded border border-slate-200 bg-slate-50">
                  <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                    Attachment Status
                  </div>
                  <div className="font-semibold text-emerald-800 mt-1">
                    {database.mode === 'DESKTOP_BUILT_IN_SQLITE'
                      ? 'Standalone Desktop App DB'
                      : database.mode === 'EXTERNAL_ATTACHED_SQLITE'
                        ? 'Attached Custom Path'
                        : 'Self-Contained Default DB'}
                  </div>
                  <div className="text-[11px] text-slate-500 mt-0.5">
                    Zero external server dependency
                  </div>
                </div>
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-6 gap-2.5 pt-2">
                {[
                  ['Investigations', database.counts.investigations],
                  ['Entities / IOCs', database.counts.entities],
                  ['Evidence Items', database.counts.evidence],
                  ['Findings', database.counts.findings],
                  ['Audit Entries', database.counts.auditLogs],
                  ['OSINT Runs', database.counts.osintRuns],
                ].map(([label, val]) => (
                  <div key={String(label)} className="border border-slate-200 rounded p-2.5 text-center">
                    <div className="font-mono text-base font-bold text-slate-900 tabular-nums">
                      {val}
                    </div>
                    <div className="text-[10px] text-slate-500 uppercase tracking-wider mt-0.5">
                      {label}
                    </div>
                  </div>
                ))}
              </div>
            </>
          )}

          {/* SECTION 4: BIOMETRIC DATABASE SECURITY (WINDOWS HELLO / LINUX PAM) */}
          <div className="pt-6 border-t border-slate-200 space-y-4">
            <div className="flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-emerald-700" />
              <h3 className="text-xs font-semibold text-slate-900">
                Biometric Database Security &amp; Screen Lock (Windows Hello / Linux PAM)
              </h3>
            </div>
            <div className="p-4 rounded-lg bg-slate-50 border border-slate-200 space-y-4 text-xs">
              <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
                <div>
                  <div className="font-semibold text-slate-900">Enable OS Biometric Lock</div>
                  <div className="text-slate-600 mt-0.5">
                    Require Windows Hello (Windows 10/11) or Linux PAM fingerprint/facial recognition to unlock local SQLite database access.
                  </div>
                </div>
                <label className="relative inline-flex items-center cursor-pointer shrink-0">
                  <input
                    type="checkbox"
                    checked={Boolean(form.biometric_lock_enabled)}
                    onChange={(e) => updateField('biometric_lock_enabled', e.target.checked ? 1 : 0)}
                    className="sr-only peer"
                  />
                  <div className="w-11 h-6 bg-slate-200 peer-focus:outline-none rounded-full peer peer-checked:after:translate-x-full peer-checked:after:border-white after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:border-slate-300 after:border after:rounded-full after:h-5 after:w-5 after:transition-all peer-checked:bg-emerald-600"></div>
                </label>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <label className="block font-semibold text-slate-700 mb-1">Supported Biometric Provider</label>
                  <select
                    value={form.biometric_method || 'windows_hello'}
                    onChange={(e) => updateField('biometric_method', e.target.value)}
                    className="w-full px-3 py-2 border border-slate-300 rounded-md bg-white text-slate-900"
                  >
                    <option value="windows_hello">Windows Hello (PIN / Fingerprint / Facial Recognition)</option>
                    <option value="linux_pam">Linux PAM (Polkit / FIDO2 / Fingerprint Daemon)</option>
                    <option value="webauthn">Cross-Platform WebAuthn / FIDO2 Security Key</option>
                    <option value="none">Disabled</option>
                  </select>
                </div>

                <div className="flex items-end">
                  <button
                    type="button"
                    onClick={async () => {
                      try {
                        const res = await apiFetch<{ ok: boolean; method: string }>('/api/biometric/authenticate', {
                          method: 'POST',
                          body: JSON.stringify({ method: form.biometric_method }),
                        });
                        if (res.ok) {
                          setNotice({ kind: 'success', text: `Biometric verification successful via ${form.biometric_method}!` });
                        }
                      } catch (err: any) {
                        setNotice({ kind: 'error', text: err.message || 'Biometric authentication failed.' });
                      }
                    }}
                    className="w-full px-4 py-2 text-xs font-semibold bg-emerald-600 hover:bg-emerald-700 text-white rounded-md transition-colors cursor-pointer"
                  >
                    Test Biometric Sensor Prompt
                  </button>
                </div>
              </div>
            </div>
          </div>

          {/* Standalone Desktop Runtime & Cross-Platform Windows / Linux Packaging */}
          <div className="pt-4 border-t border-slate-200 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Monitor className="w-4 h-4 text-cyan-700" />
                <h3 className="text-xs font-semibold text-slate-900">
                  Standalone Desktop Application (Windows &amp; Linux)
                </h3>
              </div>
              <span className="text-[11px] font-mono text-slate-600">
                {desktopInfo
                  ? `Running Desktop v${desktopInfo.appVersion} (${desktopInfo.platform}/${desktopInfo.arch})`
                  : 'Mode: Local Server / Browser Session'}
              </span>
            </div>

            {desktopInfo ? (
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => handleOpenDesktopFolder('data')}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-white border border-slate-300 hover:bg-slate-50 text-slate-800 rounded-md cursor-pointer"
                >
                  <FolderOpen className="w-3.5 h-3.5 text-cyan-700" />
                  Open SQLite Data Folder
                </button>
                <button
                  type="button"
                  onClick={() => handleOpenDesktopFolder('exports')}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-white border border-slate-300 hover:bg-slate-50 text-slate-800 rounded-md cursor-pointer"
                >
                  <FolderOpen className="w-3.5 h-3.5 text-emerald-700" />
                  Open SAPS PDF Exports Folder
                </button>
                <button
                  type="button"
                  onClick={() => handleOpenDesktopFolder('backups')}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-white border border-slate-300 hover:bg-slate-50 text-slate-800 rounded-md cursor-pointer"
                >
                  <FolderOpen className="w-3.5 h-3.5 text-slate-600" />
                  Open Backups Folder
                </button>
              </div>
            ) : null}

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-[11px]">
              <div className="p-3 rounded border border-slate-200 bg-slate-50 space-y-1">
                <div className="font-semibold text-slate-900">Windows Desktop Package (.exe Installer &amp; Portable)</div>
                <div className="text-slate-600">
                  Built-in SQLite path: <code className="font-mono text-[10px]">%APPDATA%\SA Shield Investigator\data\sa_shield_investigator.db</code>
                </div>
                <div className="text-slate-500">
                  Build command: <code className="font-mono text-[10px] text-slate-800">npm run desktop:dist:win</code>
                </div>
              </div>
              <div className="p-3 rounded border border-slate-200 bg-slate-50 space-y-1">
                <div className="font-semibold text-slate-900">Linux Desktop Package (AppImage &amp; Debian / Parrot .deb)</div>
                <div className="text-slate-600">
                  Built-in SQLite path: <code className="font-mono text-[10px]">~/.config/SA Shield Investigator/data/sa_shield_investigator.db</code>
                </div>
                <div className="text-slate-500">
                  Build command: <code className="font-mono text-[10px] text-slate-800">npm run desktop:dist:linux</code>
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>
    </div>
  );
}
