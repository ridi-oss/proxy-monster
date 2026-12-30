import { renderToStaticMarkup } from 'react-dom/server';
import { NextIntlClientProvider } from 'next-intl';
import { afterEach, expect, it, vi } from 'vitest';
import en from '../../../messages/en/workflows.json';
import ko from '../../../messages/ko/workflows.json';
import { createToken } from '@/lib/api/client';
import type { TokenSettings } from '@/lib/api/types';
import { PatFields, TokenKindChoice, patInput, patSelection, patTtlOptions } from './pat';

const DAY = 86400;
const settings: TokenSettings['pat'] = {
  scopes: ['mcp:query', 'mcp:read'],
  maxTtlSeconds: 30 * DAY,
  tailnetOwner: false,
};

afterEach(() => vi.unstubAllGlobals());

function render(node: React.ReactNode, locale = 'en'): string {
  return renderToStaticMarkup(
    <NextIntlClientProvider locale={locale} messages={{ Workflows: locale === 'en' ? en : ko }}>
      {node}
    </NextIntlClientProvider>,
  );
}

function fields(pat: TokenSettings['pat'], locale = 'en'): string {
  const { scopes, ttlSeconds } = patSelection(pat, null, null);
  return render(
    <PatFields pat={pat} scopes={scopes} ttlSeconds={ttlSeconds} onScopesChange={() => {}} onTtlChange={() => {}} />,
    locale,
  );
}

const choice = (pat: TokenSettings['pat'] | undefined) =>
  render(<TokenKindChoice pat={pat} kind="USER" onChange={() => {}} />);

const checkbox = (html: string, scope: string) => html.match(new RegExp(`<input[^>]*value="${scope}"[^>]*>`))?.[0];

it('hides the PAT option when the server allows no scope', () => {
  expect(choice({ ...settings, scopes: [] })).toBe('');
  expect(choice(undefined)).toBe('');
  expect(choice(settings)).toContain(en.tokenDialog.kind.pat);
});

it('offers only the scopes the server allows', () => {
  const html = fields({ ...settings, scopes: ['mcp:read', 'mcp:tokens', 'mcp:future'] });
  expect(html.match(/type="checkbox"/g)).toHaveLength(3);
  expect(checkbox(html, 'mcp:query')).toBeUndefined();
  expect(html).toContain(en.tokenDialog.pat.scopes.mcp_read);
  expect(html).toContain(en.tokenDialog.pat.scopes.mcp_tokens);
  expect(html).toContain('>mcp:tokens</code>');
  expect(html).toContain('>mcp:future</code>');
  expect(fields(settings, 'ko')).toContain(ko.tokenDialog.pat.scopes.mcp_query);
});

it('checks only read and query by default, and requires one scope', () => {
  const html = fields({ ...settings, scopes: ['mcp:policies:write', 'mcp:query', 'mcp:read'] });
  expect(checkbox(html, 'mcp:read')).toContain('checked=""');
  expect(checkbox(html, 'mcp:query')).toContain('checked=""');
  expect(checkbox(html, 'mcp:policies:write')).not.toContain('checked=""');
  expect(html).not.toContain(en.tokenDialog.pat.scopesRequired);

  const elevatedOnly = fields({ ...settings, scopes: ['mcp:tokens'] });
  expect(elevatedOnly).not.toContain('checked=""');
  expect(elevatedOnly).toContain(en.tokenDialog.pat.scopesRequired);
});

it('notes elevated scopes and the tailnet restriction only when they apply', () => {
  const elevated = (scopes: string[]) =>
    render(
      <PatFields
        pat={{ ...settings, scopes }}
        scopes={scopes}
        ttlSeconds={DAY}
        onScopesChange={() => {}}
        onTtlChange={() => {}}
      />,
    );
  expect(elevated(['mcp:read', 'mcp:query'])).not.toContain(en.tokenDialog.pat.elevatedNote);
  expect(elevated(['mcp:read', 'mcp:tokens'])).toContain(en.tokenDialog.pat.elevatedNote);
  expect(fields(settings)).not.toContain(en.tokenDialog.pat.tailnetNote);
  expect(fields({ ...settings, tailnetOwner: true }, 'ko')).toContain(ko.tokenDialog.pat.tailnetNote);
});

it('caps the lifetime options and defaults to the largest allowed', () => {
  const seconds = (max: number) => patTtlOptions(max).map((o) => o.seconds);
  expect(seconds(30 * DAY)).toEqual([DAY, 7 * DAY, 30 * DAY]);
  expect(seconds(14 * DAY)).toEqual([DAY, 7 * DAY, 14 * DAY]);
  expect(seconds(90 * DAY)).toEqual([DAY, 7 * DAY, 30 * DAY, 90 * DAY]);
  expect(seconds(DAY)).toEqual([DAY]);
  expect(seconds(12 * 3600)).toEqual([12 * 3600]);

  expect(patSelection({ ...settings, maxTtlSeconds: 14 * DAY }, null, null).ttlSeconds).toBe(14 * DAY);
  expect(patSelection({ ...settings, maxTtlSeconds: 7 * DAY }, null, 30 * DAY).ttlSeconds).toBe(7 * DAY);
  expect(fields({ ...settings, maxTtlSeconds: 7 * DAY })).toContain(en.ttls.d7);
  expect(fields({ ...settings, maxTtlSeconds: 12 * 3600 })).toContain('12 hours (max)');
  expect(fields({ ...settings, maxTtlSeconds: 1800 }, 'ko')).toContain('30분 (최대)');
  expect(fields({ ...settings, maxTtlSeconds: 5400 })).toContain('90 minutes (max)');
  expect(fields({ ...settings, maxTtlSeconds: 90 * DAY })).toContain('90 days (max)');
  expect(fields({ ...settings, maxTtlSeconds: 90 * DAY }, 'ko')).toContain('90일 (최대)');
});

it('submits kind, scopes and ttl', async () => {
  const fetchMock = vi.fn().mockResolvedValue(new Response(JSON.stringify({ token: 'pmp_x' }), { status: 201 }));
  vi.stubGlobal('fetch', fetchMock);

  // A scope the server no longer allows never reaches the request.
  await createToken(patInput('  agent  ', patSelection(settings, ['mcp:read', 'mcp:tokens'], 7 * DAY)));

  const [url, init] = fetchMock.mock.calls[0];
  expect(url).toMatch(/\/api\/tokens$/);
  expect(init.method).toBe('POST');
  expect(JSON.parse(init.body)).toEqual({ kind: 'PAT', name: 'agent', scopes: ['mcp:read'], ttlSeconds: 7 * DAY });
});
