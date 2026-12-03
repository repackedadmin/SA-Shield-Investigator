import { Eye, EyeOff } from 'lucide-react';
import React from 'react';
import { BlurCategory, getBlurRadiusClass, usePrivacyBlur } from '../lib/privacyContext';
import { EntityTypeCode } from '../types/investigation';
import { HighlightText } from './HighlightText';

const ENTITY_TO_BLUR_CATEGORY: Partial<Record<string, BlurCategory>> = {
  ip_address: 'ip',
  telephone_number: 'phone',
  whatsapp_account: 'phone',
  telegram_account: 'phone',
  sms_message: 'phone',
  email_address: 'email',
  bank_account: 'financial',
  crypto_wallet: 'financial',
  financial_transaction: 'financial',
  victim: 'personal',
  threat_actor: 'personal',
  domain: 'domains',
  subdomain: 'domains',
  url: 'domains',
};

const SENSITIVE_ENTITY_TYPES = new Set<string>([
  'ip_address',
  'telephone_number',
  'email_address',
  'whatsapp_account',
  'telegram_account',
  'bank_account',
  'crypto_wallet',
  'victim',
]);

// Regex detecting IPv4, IPv6, Email addresses, and SA / international mobile & telephone numbers
const SENSITIVE_TOKEN_REGEX =
  /([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}|(?:\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b)|(?:\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b)|(?:\+\d{1,3}[\s.-]?(?:\(?\d{1,4}\)?[\s.-]?){2,4}\d{2,4})|(?:\b0[1-9]\d[\s.-]?\d{3}[\s.-]?\d{4}\b))/g;

export function inferBlurCategory(value: string, entityType?: EntityTypeCode | string): BlurCategory | undefined {
  if (entityType && ENTITY_TO_BLUR_CATEGORY[entityType]) {
    return ENTITY_TO_BLUR_CATEGORY[entityType];
  }
  if (!value) return undefined;
  if (/^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/.test(value.trim())) return 'email';
  if (/\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b/.test(value)) return 'ip';
  if (/\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b/.test(value)) return 'ip';
  if (/(?:\+\d{1,3}[\s.-]?(?:\(?\d{1,4}\)?[\s.-]?){2,4}\d{2,4})|(?:\b0[1-9]\d[\s.-]?\d{3}[\s.-]?\d{4}\b)/.test(value)) {
    return 'phone';
  }
  if (/^https?:\/\//i.test(value.trim())) return 'domains';
  return undefined;
}

export function isSensitiveEntityOrValue(value: string, entityType?: EntityTypeCode | string): boolean {
  if (entityType && SENSITIVE_ENTITY_TYPES.has(entityType)) return true;
  if (!value) return false;
  SENSITIVE_TOKEN_REGEX.lastIndex = 0;
  return SENSITIVE_TOKEN_REGEX.test(value);
}

interface SensitiveValueProps {
  value: string;
  itemKey: string;
  entityType?: EntityTypeCode | string;
  category?: BlurCategory;
  forceSensitive?: boolean;
  className?: string;
  compact?: boolean;
  highlightTerm?: string | null;
}

/**
 * Renders a sensitive indicator or contact value (IP address, mobile/telephone number,
 * email address, WhatsApp, bank account, crypto wallet, victim contact, domain/URL) with
 * category-aware blur/reveal support + one-click blurring in Video Recording Mode.
 */
export function SensitiveValue({
  value,
  itemKey,
  entityType,
  category,
  forceSensitive = false,
  className = '',
  compact = false,
  highlightTerm,
}: SensitiveValueProps) {
  const { isItemBlurred, toggleItemBlur, blurIntensity, recordingMode, clickToBlurMode } = usePrivacyBlur();

  const resolvedCategory = category || inferBlurCategory(value, entityType);
  const sensitive =
    forceSensitive ||
    isSensitiveEntityOrValue(value, entityType) ||
    resolvedCategory === 'domains' ||
    recordingMode ||
    clickToBlurMode;

  if (!sensitive || !value) {
    return (
      <span className={className}>
        <HighlightText text={value} highlight={highlightTerm} />
      </span>
    );
  }

  const blurred = isItemBlurred(itemKey, resolvedCategory);
  const blurCls = getBlurRadiusClass(blurIntensity);
  const interactiveClick = blurred || clickToBlurMode || recordingMode;

  return (
    <span className={`inline-flex items-center gap-1.5 max-w-full ${className}`}>
      <span
        onClick={(e) => {
          if (interactiveClick) {
            e.stopPropagation();
            toggleItemBlur(itemKey, resolvedCategory);
          }
        }}
        onCopy={(e) => {
          if (blurred) {
            e.preventDefault();
          }
        }}
        title={
          blurred
            ? 'Blurred (copy restricted) — click to reveal visually'
            : clickToBlurMode || recordingMode
            ? 'Click to blur this value while recording'
            : undefined
        }
        className={`transition-all duration-150 ${
          blurred
            ? `${blurCls} select-none cursor-pointer bg-slate-200/70 rounded px-1`
            : clickToBlurMode
            ? 'cursor-pointer rounded px-0.5 hover:outline hover:outline-1 hover:outline-dashed hover:outline-cyan-500 hover:bg-cyan-50/50'
            : ''
        }`}
      >
        {blurred ? value : <HighlightText text={value} highlight={highlightTerm} />}
      </span>
      {!recordingMode && (forceSensitive || isSensitiveEntityOrValue(value, entityType)) && (
        <button
          type="button"
          onClick={(e) => {
            e.stopPropagation();
            toggleItemBlur(itemKey, resolvedCategory);
          }}
          title={blurred ? 'Reveal sensitive value' : 'Blur sensitive value'}
          aria-label={blurred ? 'Reveal sensitive value' : 'Blur sensitive value'}
          className={`inline-flex items-center gap-0.5 shrink-0 rounded border transition-colors cursor-pointer ${
            compact ? 'px-1 py-0.5 text-[10px]' : 'px-1.5 py-0.5 text-[10px]'
          } ${
            blurred
              ? 'border-cyan-300 bg-cyan-50 text-cyan-900 hover:bg-cyan-100'
              : 'border-slate-200 bg-white text-slate-500 hover:text-slate-800 hover:border-slate-300'
          }`}
        >
          {blurred ? <Eye className="w-3 h-3" /> : <EyeOff className="w-3 h-3" />}
          {!compact && <span>{blurred ? 'Reveal' : 'Blur'}</span>}
        </button>
      )}
    </span>
  );
}

/**
 * Scans free-text descriptions/notes and blurs only embedded IP addresses,
 * email addresses, and mobile/telephone numbers while leaving surrounding text legible.
 */
export function SensitiveText({
  text,
  keyPrefix,
  className = '',
}: {
  text: string;
  keyPrefix: string;
  className?: string;
}) {
  const { isItemBlurred, toggleItemBlur, blurIntensity } = usePrivacyBlur();
  const blurCls = getBlurRadiusClass(blurIntensity);

  if (!text) return null;

  SENSITIVE_TOKEN_REGEX.lastIndex = 0;
  const parts: React.ReactNode[] = [];
  let lastIndex = 0;
  let match: RegExpExecArray | null;
  let idx = 0;

  while ((match = SENSITIVE_TOKEN_REGEX.exec(text)) !== null) {
    if (match.index > lastIndex) {
      parts.push(text.slice(lastIndex, match.index));
    }
    const token = match[0];
    const tokenCategory = inferBlurCategory(token);
    const tokenKey = `${keyPrefix}-tok-${idx++}`;
    const blurred = isItemBlurred(tokenKey, tokenCategory);
    parts.push(
      <span
        key={tokenKey}
        onClick={(e) => {
          e.stopPropagation();
          toggleItemBlur(tokenKey, tokenCategory);
        }}
        onCopy={(e) => {
          if (blurred) e.preventDefault();
        }}
        title={blurred ? 'Click to reveal sensitive token' : 'Click to blur sensitive token'}
        className={`inline transition-all duration-150 cursor-pointer rounded px-0.5 ${
          blurred ? `${blurCls} select-none bg-slate-200/80` : 'hover:bg-cyan-50'
        }`}
      >
        {token}
      </span>
    );
    lastIndex = match.index + token.length;
  }

  if (lastIndex < text.length) {
    parts.push(text.slice(lastIndex));
  }

  return <span className={className}>{parts}</span>;
}

interface BlurrableFieldProps {
  itemKey: string;
  category?: BlurCategory;
  children: React.ReactNode;
  className?: string;
  inline?: boolean;
  /** Allow click-to-blur even outside clickToBlurMode (e.g. inside the Live Interactive Report) */
  alwaysInteractive?: boolean;
}

/**
 * Wraps any report or workspace block (case title, victim statement, financial loss,
 * officer name, finding, narrative paragraph) so presenters can selectively click to
 * blur or unblur that exact information while recording a video.
 */
export function BlurrableField({
  itemKey,
  category,
  children,
  className = '',
  inline = false,
  alwaysInteractive = false,
}: BlurrableFieldProps) {
  const { isItemBlurred, toggleItemBlur, blurIntensity, clickToBlurMode, recordingMode } = usePrivacyBlur();
  const blurred = isItemBlurred(itemKey, category);
  const blurCls = getBlurRadiusClass(blurIntensity);
  const canClick = alwaysInteractive || clickToBlurMode || recordingMode || blurred;

  const Tag = inline ? 'span' : 'div';

  return (
    <Tag
      onClick={(e) => {
        if (!canClick) return;
        e.stopPropagation();
        toggleItemBlur(itemKey, category);
      }}
      onCopy={(e) => {
        if (blurred) e.preventDefault();
      }}
      title={
        blurred
          ? 'Blurred for video recording — click to unblur'
          : canClick
          ? 'Click to blur this info while recording'
          : undefined
      }
      className={`transition-all duration-150 ${
        blurred
          ? `${blurCls} select-none cursor-pointer rounded bg-slate-200/50`
          : canClick
          ? 'cursor-pointer rounded hover:outline hover:outline-1 hover:outline-dashed hover:outline-cyan-500/80 hover:bg-cyan-50/40'
          : ''
      } ${className}`}
    >
      {children}
    </Tag>
  );
}
