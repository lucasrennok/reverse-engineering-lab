import { describe, expect, it } from 'vitest';
import { toError } from './api';
import { bytes, duration, plural } from './format';
import { highlight, language } from './highlight';
import { parents, rows } from './tree';

describe('árvore de arquivos', () => {
  const files = ['a/b/c/Main.java', 'a/b/c/d/Other.java', 'res/x.xml', 'leia.txt'];
  it('une pastas com um único filho e mostra só o que está aberto', () => {
    expect(rows(files, new Set()).map((row) => row.name)).toEqual(['a/b/c', 'res', 'leia.txt']);
    const open = rows(files, new Set(['a/b/c']));
    expect(open.map((row) => row.name)).toEqual(['a/b/c', 'd', 'Main.java', 'res', 'leia.txt']);
  });
  it('abrir pelos pais leva até o arquivo', () => {
    const open = rows(files, new Set(parents('a/b/c/d/Other.java')));
    expect(open.some((row) => row.key === 'a/b/c/d/Other.java')).toBe(true);
  });
});

describe('cores do código', () => {
  it('não perde nenhum caractere da linha', () => {
    const lines = [
      '  if (x == 0x1F) { return "a \\" // b"; } // fim',
      '    <activity android:name=".Main" />',
      '    const-string v0, "oi" # nota',
      ' * continuação de comentário',
    ];
    for (const line of lines) {
      for (const kind of ['code', 'xml', 'smali', 'pyasm'] as const) {
        expect(
          highlight(line, kind)
            .map((token) => token.text)
            .join(''),
        ).toBe(line);
      }
    }
  });
  it('não confunde comentário com texto entre aspas', () => {
    const kinds = highlight('a("http://x"); // b', 'code').map((token) => token.kind);
    expect(kinds).toContain('text');
    expect(kinds.filter((kind) => kind === 'note')).toHaveLength(1);
  });
  it('escolhe a linguagem pelo nome', () => {
    expect([language('A.java'), language('b.xml'), language('c.smali')]).toEqual([
      'code',
      'xml',
      'smali',
    ]);
  });
});

describe('textos da interface', () => {
  it('formata tamanhos, tempos e plurais', () => {
    expect(bytes(500)).toBe('500 B');
    expect(bytes(1536)).toBe('1,5 KB');
    expect(duration(65_000)).toBe('1 min 5 s');
    expect(plural(1, 'função', 'funções')).toBe('1 função');
    expect(plural(1200, 'função', 'funções')).toBe('1.200 funções');
  });
  it('todo problema vira um erro com o mesmo formato', () => {
    expect(toError('x').message).toBe('x');
    expect(toError(new Error('y')).message).toBe('y');
    expect(toError({ message: 'z', hint: 'faça isso' })).toMatchObject({
      message: 'z',
      hint: 'faça isso',
    });
  });
});
