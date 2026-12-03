import {
  AlertTriangle,
  BookOpen,
  CheckCircle2,
  FolderOpen,
  Globe,
  GraduationCap,
  Heart,
  Lock,
  Mail,
  Phone,
  Scale,
  ShieldCheck,
  Terminal,
  Users,
} from 'lucide-react';
import React from 'react';
import { useThemeSettings } from '../lib/themeContext';
import { SAFlagStripe, SAShieldBanner, SA_SHIELD_EMBLEM_SRC } from './SAShieldLogo';

interface Props {
  onNavigate: (view: 'library' | 'osint' | 'settings' | 'audit') => void;
}

export function AboutUsView({ onNavigate }: Props) {
  const { profile } = useThemeSettings();
  const investigatorName = [profile.first_name, profile.surname].filter(Boolean).join(' ').trim();

  return (
    <div className="p-6 max-w-6xl mx-auto space-y-6">
      {/* Official SA Shield Community Banner */}
      <SAShieldBanner aspectClass="aspect-[16/5]" />

      {/* Institutional Mission Header Card */}
      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <SAFlagStripe className="h-1 w-full rounded-none" />
        <div className="p-6 md:p-7 flex flex-col md:flex-row items-center md:items-start gap-6">
          <div className="w-36 h-36 md:w-40 md:h-40 shrink-0 rounded-xl bg-white border border-slate-200 p-2.5 flex items-center justify-center shadow-xs">
            <img
              src={SA_SHIELD_EMBLEM_SRC}
              alt="SA Shield NPO Official Emblem"
              className="w-full h-full object-contain"
            />
          </div>

          <div className="flex-1 space-y-3 text-center md:text-left">
            <div className="flex flex-wrap items-center justify-center md:justify-start gap-2">
              <span className="px-2.5 py-0.5 text-[11px] font-mono font-semibold uppercase tracking-wider bg-emerald-50 text-emerald-900 border border-emerald-200 rounded">
                South African Non-Profit Organisation (NPO)
              </span>
              <span className="px-2.5 py-0.5 text-[11px] font-mono uppercase tracking-wider bg-slate-100 text-slate-700 border border-slate-200 rounded">
                Stand Together Against Cybercrime
              </span>
            </div>

            <h1 className="text-2xl font-bold text-slate-900 tracking-tight">
              About SA Shield NPO
            </h1>

            <p className="text-sm text-slate-600 leading-relaxed max-w-3xl">
              <strong className="text-slate-900">SA Shield NPO</strong> is a dedicated South African
              non-profit cybersecurity and anti-scam initiative built to protect citizens, families,
              vulnerable communities, and small businesses from online fraud, phishing, smishing,
              WhatsApp impersonation, business email compromise, and cryptocurrency scams.
            </p>

            <p className="text-xs text-slate-600 leading-relaxed max-w-3xl">
              Through structured digital investigations, ethical open-source intelligence (OSINT),
              coordinated infrastructure takedowns, and courtroom-ready referrals to the South
              African Police Service (SAPS) and financial institutions, SA Shield NPO turns
              individual scam reports into collective protection for thousands of South Africans.
            </p>

            <div className="flex flex-wrap items-center justify-center md:justify-start gap-2.5 pt-2">
              <button
                type="button"
                onClick={() => onNavigate('library')}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-white bg-[#0B192C] hover:bg-[#13294B] rounded-md cursor-pointer"
              >
                <FolderOpen className="w-3.5 h-3.5 text-cyan-400" />
                Open Investigation Library
              </button>
              <button
                type="button"
                onClick={() => onNavigate('osint')}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-800 bg-white border border-slate-300 hover:bg-slate-50 rounded-md cursor-pointer"
              >
                <Terminal className="w-3.5 h-3.5 text-cyan-700" />
                Launch OSINT Console
              </button>
              <button
                type="button"
                onClick={() => onNavigate('audit')}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-800 bg-white border border-slate-300 hover:bg-slate-50 rounded-md cursor-pointer"
              >
                <ShieldCheck className="w-3.5 h-3.5 text-emerald-700" />
                POPIA &amp; Audit Governance
              </button>
            </div>
          </div>
        </div>
      </section>

      {/* Three Core Community Pillars (aligned with SA Shield Community Banner) */}
      <section className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-2.5">
          <div className="w-10 h-10 rounded-full bg-red-600 text-white flex items-center justify-center">
            <AlertTriangle className="w-5 h-5" />
          </div>
          <h2 className="text-sm font-semibold text-slate-900">Report Scams</h2>
          <p className="text-xs font-medium text-red-700">Share and warn others.</p>
          <p className="text-xs text-slate-600 leading-relaxed">
            Every reported phishing domain, fraudulent bank account, spoofed SMS, or WhatsApp scam
            number is forensically documented, SHA-256 sealed, and escalated to registrars, hosting
            providers, and abuse desks to disrupt threat actors rapidly.
          </p>
        </div>

        <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-2.5">
          <div className="w-10 h-10 rounded-full bg-blue-600 text-white flex items-center justify-center">
            <Users className="w-5 h-5" />
          </div>
          <h2 className="text-sm font-semibold text-slate-900">Community Protection</h2>
          <p className="text-xs font-medium text-blue-700">One report helps thousands.</p>
          <p className="text-xs text-slate-600 leading-relaxed">
            Cross-case correlation links recurring scam infrastructure, mule accounts, and
            impersonation campaigns across provinces—helping warn South African communities early
            and supporting coordinated SAPS &amp; Hawks cybercrime referrals.
          </p>
        </div>

        <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-2.5">
          <div className="w-10 h-10 rounded-full bg-emerald-600 text-white flex items-center justify-center">
            <GraduationCap className="w-5 h-5" />
          </div>
          <h2 className="text-sm font-semibold text-slate-900">Learn &amp; Stay Safe</h2>
          <p className="text-xs font-medium text-emerald-700">Get practical tips.</p>
          <p className="text-xs text-slate-600 leading-relaxed">
            SA Shield NPO publishes practical, jargon-free scam awareness guidance, video
            walkthroughs (with built-in privacy blur protection for victim safety), and actionable
            security steps for individuals, pensioners, and South African SMEs.
          </p>
        </div>
      </section>

      {/* Governance, Ethics & Community Support */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <section className="lg:col-span-7 bg-white border border-slate-200 rounded-lg p-5 space-y-3">
          <div className="flex items-center gap-2 border-b border-slate-200 pb-2.5">
            <Scale className="w-4 h-4 text-cyan-700" />
            <h2 className="text-sm font-semibold text-slate-900">
              Ethical Investigations &amp; POPIA Governance
            </h2>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
            {[
              {
                icon: Lock,
                title: 'POPIA Privacy by Design',
                text: 'Victim names, IDs, phone numbers, emails, and banking details are masked by default with one-click selective blur controls for educational recordings.',
              },
              {
                icon: ShieldCheck,
                title: 'Tamper-Evident Chain of Custody',
                text: 'Uploaded digital evidence is hashed immediately with SHA-256 and tracked inside a hash-chained audit ledger suitable for SAPS & legal review.',
              },
              {
                icon: BookOpen,
                title: 'Fact-Separated Reporting',
                text: 'Structured reports strictly distinguish victim allegations from verified technical observations and evidentiary gaps.',
              },
              {
                icon: CheckCircle2,
                title: 'Lawful & Defensive Operations',
                text: 'SA Shield NPO operates exclusively through ethical passive intelligence, lawful provider takedowns, and formal law enforcement cooperation.',
              },
            ].map((item) => {
              const Icon = item.icon;
              return (
                <div key={item.title} className="p-3 rounded-md bg-slate-50 border border-slate-200 space-y-1">
                  <div className="font-semibold text-slate-900 flex items-center gap-1.5">
                    <Icon className="w-3.5 h-3.5 text-cyan-700 shrink-0" />
                    {item.title}
                  </div>
                  <p className="text-[11px] text-slate-600 leading-relaxed">{item.text}</p>
                </div>
              );
            })}
          </div>
        </section>

        <section className="lg:col-span-5 bg-[#0B192C] text-slate-100 border border-slate-800 rounded-lg p-5 flex flex-col justify-between gap-4">
          <div className="space-y-3">
            <div className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-rose-500/15 border border-rose-400/30 text-rose-300 text-[11px] font-semibold">
              <Heart className="w-3.5 h-3.5 fill-rose-400 text-rose-400" />
              Community-Backed Non-Profit
            </div>
            <h2 className="text-base font-semibold text-white">
              Supporting SA Shield NPO
            </h2>
            <p className="text-xs text-slate-300 leading-relaxed">
              SA Shield NPO relies on community advocacy, volunteer cyber investigators, and public
              support—including BackaBuddy community campaigns—to keep scam reporting, public
              cybercrime awareness, and victim guidance accessible across South Africa at no cost to
              victims.
            </p>
            <SAFlagStripe className="h-1 w-32" />
          </div>

          <div className="border-t border-slate-800 pt-3.5 space-y-2 text-xs">
            <div className="text-[10px] font-mono uppercase tracking-wider text-cyan-400">
              Configured Workstation Lead
            </div>
            {investigatorName || profile.email || profile.mobile || profile.website ? (
              <div className="space-y-1 text-slate-200 text-[11px]">
                {investigatorName && (
                  <div className="font-semibold text-white">
                    {investigatorName}
                    {profile.role_title ? ` · ${profile.role_title}` : ''}
                  </div>
                )}
                {profile.organisation && <div className="text-slate-300">{profile.organisation}</div>}
                <div className="flex flex-wrap gap-3 text-slate-300 pt-0.5">
                  {profile.email && (
                    <span className="inline-flex items-center gap-1">
                      <Mail className="w-3 h-3 text-cyan-400" />
                      {profile.email}
                    </span>
                  )}
                  {profile.mobile && (
                    <span className="inline-flex items-center gap-1">
                      <Phone className="w-3 h-3 text-cyan-400" />
                      {profile.mobile}
                    </span>
                  )}
                  {profile.website && (
                    <span className="inline-flex items-center gap-1">
                      <Globe className="w-3 h-3 text-cyan-400" />
                      {profile.website}
                    </span>
                  )}
                </div>
              </div>
            ) : (
              <div className="text-[11px] text-slate-400">
                Add your SA Shield NPO investigator name, email, mobile, and website in{' '}
                <button
                  type="button"
                  onClick={() => onNavigate('settings')}
                  className="text-cyan-400 hover:text-cyan-300 underline cursor-pointer"
                >
                  Settings
                </button>{' '}
                to display your official credentials here and on exported dossiers.
              </div>
            )}
          </div>
        </section>
      </div>
    </div>
  );
}
