import { renderToStaticMarkup } from 'react-dom/server';
import { NextIntlClientProvider } from 'next-intl';
import { expect, it, vi } from 'vitest';
import access from '../../../../messages/en/access.json';
import workflows from '../../../../messages/en/workflows.json';
import WireTokenAccessPage from './page';

vi.mock('@/lib/hooks', () => ({
  swrKeys: {},
  useTokens: () => ({
    data: [
      {
        id: 1,
        kind: 'PAT',
        principal: 'dev@example.com',
        name: 'coding agent',
        createdAt: '2026-01-01T00:00:00Z',
        expiresAt: '2099-01-01T00:00:00Z',
        scopes: ['mcp:query', 'mcp:read'],
      },
    ],
  }),
}));
vi.mock('@/components/tokens/generate-token-dialog', () => ({ GenerateTokenDialog: () => null }));
vi.mock('@/components/access/direct-connect', () => ({ DirectConnect: () => null }));

it('lists a PAT with its kind, scopes, expiry and a revoke button', () => {
  const html = renderToStaticMarkup(
    <NextIntlClientProvider locale="en" messages={{ Access: access, Workflows: workflows }}>
      <WireTokenAccessPage />
    </NextIntlClientProvider>,
  );
  expect(html).toContain('coding agent');
  expect(html).toContain(`>${access.kind.pat}<`);
  expect(html).toContain('mcp:query, mcp:read');
  expect(html).toContain('expires ');
  expect(html).toContain(`aria-label="${access.revoke.action}"`);
});
