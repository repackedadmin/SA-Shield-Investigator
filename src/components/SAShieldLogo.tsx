import {
  Briefcase,
  Coins,
  CreditCard,
  Fish,
  MessageCircle,
  MessageSquareWarning,
  Shield,
  ShoppingBag,
  UserX,
} from 'lucide-react';
import React from 'react';
import saShieldBannerImg from '../assets/images/sa_shield_banner_1795274932454.jpg';
import saShieldEmblemImg from '../assets/images/sa_shield_emblem_1795274932203.jpg';
import { InvestigationClassification, SeverityLevel } from '../types/investigation';

export const SA_SHIELD_EMBLEM_SRC = saShieldEmblemImg;
export const SA_SHIELD_BANNER_SRC = saShieldBannerImg;

export function SAFlagStripe({ className = 'h-0.5 w-full' }: { className?: string }) {
  return (
    <div className={`flex overflow-hidden rounded-full ${className}`} aria-hidden="true">
      <span className="flex-1 bg-emerald-600" />
      <span className="flex-1 bg-amber-400" />
      <span className="flex-1 bg-red-600" />
      <span className="flex-1 bg-blue-700" />
    </div>
  );
}

export function SAShieldLogo({
  className = 'w-9 h-9',
  framed = true,
}: {
  className?: string;
  framed?: boolean;
}) {
  return (
    <div
      className={`inline-flex items-center justify-center shrink-0 overflow-hidden ${
        framed ? 'bg-white rounded-md p-0.5 border border-slate-200/80 shadow-xs' : ''
      } ${className}`}
    >
      <img
        src={saShieldEmblemImg}
        alt="SA Shield — Stand Together Against Cybercrime"
        className="w-full h-full object-contain"
        draggable={false}
      />
    </div>
  );
}

export function SAShieldBanner({
  className = '',
  aspectClass = 'aspect-[16/5]',
}: {
  className?: string;
  aspectClass?: string;
}) {
  return (
    <div
      className={`w-full overflow-hidden rounded-lg border border-slate-200 bg-white shadow-xs ${aspectClass} ${className}`}
    >
      <img
        src={saShieldBannerImg}
        alt="SA Shield — Stand Together Against Cybercrime Community Banner"
        className="w-full h-full object-cover object-center"
        draggable={false}
      />
    </div>
  );
}

export function ClassificationIcon({
  classification,
  className = 'w-4 h-4',
}: {
  classification: InvestigationClassification;
  className?: string;
}) {
  switch (classification) {
    case 'PHISHING':
      return <Fish className={className} />;
    case 'SMISHING':
      return <MessageSquareWarning className={className} />;
    case 'WHATSAPP_SCAM':
      return <MessageCircle className={className} />;
    case 'INVESTMENT_FRAUD':
      return <CreditCard className={className} />;
    case 'BEC_FRAUD':
      return <Briefcase className={className} />;
    case 'CRYPTO_SCAM':
      return <Coins className={className} />;
    case 'IMPERSONATION':
      return <UserX className={className} />;
    case 'MARKETPLACE_SCAM':
      return <ShoppingBag className={className} />;
    default:
      return <Shield className={className} />;
  }
}

export function severityTextClass(severity: SeverityLevel | string): string {
  switch (severity) {
    case 'CRITICAL':
      return 'text-red-700 font-semibold';
    case 'HIGH':
      return 'text-amber-700 font-semibold';
    case 'MEDIUM':
      return 'text-cyan-800 font-medium';
    default:
      return 'text-slate-600 font-medium';
  }
}

export function severityDarkTextClass(severity: SeverityLevel | string): string {
  switch (severity) {
    case 'CRITICAL':
      return 'text-red-400 font-semibold';
    case 'HIGH':
      return 'text-amber-400 font-semibold';
    case 'MEDIUM':
      return 'text-cyan-300 font-medium';
    default:
      return 'text-slate-300 font-medium';
  }
}

export function formatCaseStatus(status: string): string {
  switch (status) {
    case 'OPEN':
      return 'Open';
    case 'ACTIVE_ANALYSIS':
      return 'Under investigation';
    case 'REFERRED':
      return 'Referred to authorities';
    case 'CLOSED':
      return 'Closed';
    default:
      return status.replace(/_/g, ' ');
  }
}

export function statusTextClass(status: string): string {
  switch (status) {
    case 'ACTIVE_ANALYSIS':
      return 'text-cyan-800 font-medium';
    case 'REFERRED':
      return 'text-amber-700 font-medium';
    case 'CLOSED':
      return 'text-emerald-700 font-medium';
    default:
      return 'text-slate-700 font-medium';
  }
}
