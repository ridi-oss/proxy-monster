'use client';

// The personal-access-token half of the generate-token dialog. It lives outside the dialog so it can
// render without a portal.
import { useTranslations } from 'next-intl';
import { Info, TriangleAlert } from 'lucide-react';
import type { CreateTokenInput, TokenSettings } from '@/lib/api/types';
import { DEFAULT_PMON_SCOPES, extraScopes } from '@/components/device/device-scopes';
import { Label } from '@/components/ui/label';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';

export type TokenKind = 'USER' | 'PAT';

const DAY = 86400;

const PAT_TTLS = [
  { seconds: DAY, key: 'd1' },
  { seconds: 7 * DAY, key: 'd7' },
  { seconds: 30 * DAY, key: 'd30' },
];

/** The presets within the server's cap, ascending, then the cap itself when it is not one of them. */
export function patTtlOptions(maxTtlSeconds: number): Array<{ seconds: number; key: string; count?: number }> {
  const allowed = PAT_TTLS.filter((o) => o.seconds <= maxTtlSeconds);
  return allowed.at(-1)?.seconds === maxTtlSeconds ? allowed : [...allowed, capOption(maxTtlSeconds)];
}

/** Labelled in the largest unit that states the cap exactly, so it never reads shorter than what is sent. */
function capOption(seconds: number): { seconds: number; key: string; count: number } {
  if (seconds % DAY === 0) return { seconds, key: 'capDays', count: seconds / DAY };
  if (seconds % 3600 === 0) return { seconds, key: 'capHours', count: seconds / 3600 };
  return { seconds, key: 'capMinutes', count: seconds / 60 };
}

/** The form state a PAT request is built from. A `null` field means the user has not touched it. */
export function patSelection(
  pat: TokenSettings['pat'],
  chosenScopes: string[] | null,
  chosenTtl: number | null,
): { scopes: string[]; ttlSeconds: number } {
  const options = patTtlOptions(pat.maxTtlSeconds);
  return {
    scopes: pat.scopes.filter((scope) => (chosenScopes ?? DEFAULT_PMON_SCOPES).includes(scope)),
    ttlSeconds: options.find((o) => o.seconds === chosenTtl)?.seconds ?? options[options.length - 1].seconds,
  };
}

export function patInput(name: string, selection: { scopes: string[]; ttlSeconds: number }): CreateTokenInput {
  return { kind: 'PAT', name: name.trim() || null, ...selection };
}

/** Renders nothing when the server allows no PAT scope. */
export function TokenKindChoice({
  pat,
  kind,
  onChange,
}: {
  pat: TokenSettings['pat'] | undefined;
  kind: TokenKind;
  onChange: (kind: TokenKind) => void;
}) {
  const t = useTranslations('Workflows');
  if (!pat?.scopes.length) return null;
  const options: Array<{ value: TokenKind; title: string; hint: string }> = [
    { value: 'USER', title: t('tokenDialog.kind.shortLived'), hint: t('tokenDialog.kind.shortLivedHint') },
    { value: 'PAT', title: t('tokenDialog.kind.pat'), hint: t('tokenDialog.kind.patHint') },
  ];
  return (
    <fieldset className="space-y-1.5">
      <legend className="mb-1.5 text-sm font-medium">{t('tokenDialog.kind.label')}</legend>
      <div className="grid gap-2 sm:grid-cols-2">
        {options.map((option) => (
          <label
            key={option.value}
            className="has-checked:border-primary flex cursor-pointer items-start gap-2 rounded-lg border p-2.5"
          >
            <input
              type="radio"
              name="token-kind"
              value={option.value}
              checked={kind === option.value}
              onChange={() => onChange(option.value)}
              className="accent-primary mt-0.5"
            />
            <span className="space-y-0.5">
              <span className="block text-sm font-medium">{option.title}</span>
              <span className="text-muted-foreground block text-xs">{option.hint}</span>
            </span>
          </label>
        ))}
      </div>
    </fieldset>
  );
}

export function PatFields({
  pat,
  scopes,
  ttlSeconds,
  onScopesChange,
  onTtlChange,
}: {
  pat: TokenSettings['pat'];
  scopes: string[];
  ttlSeconds: number;
  onScopesChange: (scopes: string[]) => void;
  onTtlChange: (seconds: number) => void;
}) {
  const t = useTranslations('Workflows');
  const ttls = patTtlOptions(pat.maxTtlSeconds).map((o) => ({
    value: String(o.seconds),
    label: t(`ttls.${o.key}`, o.count === undefined ? undefined : { count: o.count }),
  }));
  return (
    <>
      <fieldset className="space-y-2">
        <legend className="mb-2 text-sm font-medium">{t('tokenDialog.pat.scopesLabel')}</legend>
        {pat.scopes.map((scope) => {
          const key = `tokenDialog.pat.scopes.${scope.replaceAll(':', '_')}`;
          return (
            <label key={scope} className="flex cursor-pointer items-center gap-2 text-sm">
              <input
                type="checkbox"
                value={scope}
                checked={scopes.includes(scope)}
                onChange={(e) =>
                  onScopesChange(e.target.checked ? [...scopes, scope] : scopes.filter((s) => s !== scope))
                }
                className="accent-primary"
              />
              {t.has(key) && <span>{t(key)}</span>}
              {(!DEFAULT_PMON_SCOPES.includes(scope) || !t.has(key)) && (
                <code className="text-muted-foreground font-mono text-xs">{scope}</code>
              )}
            </label>
          );
        })}
        {scopes.length === 0 && <p className="text-muted-foreground text-xs">{t('tokenDialog.pat.scopesRequired')}</p>}
      </fieldset>
      {extraScopes(scopes).length > 0 && (
        <div className="flex items-start gap-2.5 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-600 dark:text-amber-400">
          <TriangleAlert className="mt-0.5 size-4 shrink-0" />
          <p>{t('tokenDialog.pat.elevatedNote')}</p>
        </div>
      )}
      <div className="space-y-1.5">
        <Label>{t('tokenDialog.expiresIn')}</Label>
        <Select value={String(ttlSeconds)} onValueChange={(v: string | null) => v && onTtlChange(Number(v))}>
          <SelectTrigger className="w-full">
            <SelectValue>{(v: string | null) => ttls.find((opt) => opt.value === v)?.label}</SelectValue>
          </SelectTrigger>
          <SelectContent>
            {ttls.map((opt) => (
              <SelectItem key={opt.value} value={opt.value}>
                {opt.label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>
      {pat.tailnetOwner && (
        <div className="text-muted-foreground bg-muted/50 flex items-start gap-2.5 rounded-lg border px-3 py-2 text-xs">
          <Info className="mt-0.5 size-4 shrink-0" />
          <p>{t('tokenDialog.pat.tailnetNote')}</p>
        </div>
      )}
    </>
  );
}
