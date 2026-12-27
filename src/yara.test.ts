import { expect, it } from 'vitest';
import { split } from './graph';
import type { Line } from './types';
import { build, insert, ruleName, TEMPLATES } from './yara';

const line = (at: string, flow: Line['flow'] = '', jumps: string[] = [], op = 'mov'): Line => ({
  at,
  offset: 0,
  bytes: '90',
  op,
  args: '',
  flow,
  jumps,
  target: null,
  changed: false,
  comment: null,
  note: at,
});

it('separa os blocos de um laço com condição', () => {
  const { blocks, edges } = split([
    line('1'),
    line('2', 'branch', ['5']),
    line('3'),
    line('4', 'jump', ['1']),
    line('5', 'ret'),
    line('6', '', [], 'int3'),
  ]);
  expect(blocks.map((block) => block.lines.map((item) => item.at))).toEqual([
    ['1', '2'],
    ['3', '4'],
    ['5'],
  ]);
  expect(edges).toEqual([
    { from: '1', to: '5', kind: 'sim', back: false },
    { from: '1', to: '3', kind: 'nao', back: false },
    { from: '3', to: '1', kind: 'sempre', back: true },
  ]);
});

it('switch vira um caminho por caso, e a tabela de dados não vira bloco', () => {
  const { blocks, edges } = split([
    line('1', 'branch', ['3', '4']),
    line('2', 'jump', ['4']),
    line('3', 'ret'),
    line('4', 'ret'),
    line('5', '', [], 'tabela'),
  ]);
  expect(blocks).toHaveLength(4);
  expect(edges.filter((edge) => edge.kind === 'caso')).toHaveLength(2);
});

it('função vazia não quebra o gráfico', () => {
  expect(split([])).toEqual({ blocks: [], edges: [] });
});

it('nomes de regra são sempre válidos', () => {
  expect(ruleName('Meu Programa-1.2.exe')).toBe('meu_programa_1_2');
  expect(ruleName('ação.dll')).toBe('acao');
  expect(ruleName('7zip.exe')).toBe('amostra_7zip');
  expect(ruleName('日本.exe')).toBe('amostra');
});

it('monta a regra com o cabeçalho do formato e numera os trechos', () => {
  const rule = build({ name: 'a.exe', kind: 'pe', sha256: 'h' }, [
    { kind: 'texto', text: '"um" ascii' },
    { kind: 'texto', text: '"dois" ascii' },
    { kind: 'codigo', text: '{ 90 }' },
  ]);
  expect(rule).toContain('$texto2 = "dois" ascii');
  expect(rule).toContain('uint16(0) == 0x5A4D');
  expect(rule).toContain('2 of them');
  const more = insert(rule, { kind: 'texto', text: '"tres" ascii' });
  expect(more).toContain('$texto3 = "tres" ascii');
  expect(more.indexOf('$texto3')).toBeLessThan(more.indexOf('condition:'));
});

it('coloca a seção strings em regra que ainda não tem', () => {
  const template = TEMPLATES.find((item) => item.name === 'APIs combinadas')!;
  const rule = insert(template.text, { kind: 'texto', text: '"x"' });
  expect(rule.match(/strings:/g)).toHaveLength(1);
  expect(rule.indexOf('strings:')).toBeLessThan(rule.indexOf('condition:'));
});
