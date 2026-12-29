import { expect, it } from 'vitest';
import { nextVersion, notes } from './release.mjs';

it('calcula a versão pelos commits', () => {
  expect(nextVersion('0.2.3', ['docs: texto', 'fix(ui): botão', 'feat(engine): python'])).toBe(
    '0.3.0',
  );
  expect(nextVersion('0.2.3', ['fix: a', 'chore: b'])).toBe('0.2.4');
  expect(nextVersion('0.2.3', ['feat!: muda tudo'])).toBe('0.3.0');
  expect(nextVersion('1.2.3', ['fix(api)!: muda tudo'])).toBe('2.0.0');
  expect(nextVersion('0.2.3', ['docs: texto', 'test: mais', 'sem padrão'])).toBe('');
});

it('separa novidades e correções nas notas', () => {
  const text = notes(['feat(ui): página nova', 'fix: conserta', 'docs: nada'], false);
  expect(text).toContain('## Novidades\n\n- página nova');
  expect(text).toContain('## Correções\n\n- conserta');
  expect(text).not.toContain('nada');
});
