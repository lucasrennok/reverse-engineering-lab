import dagre from '@dagrejs/dagre';
import type { Line } from './types';

export type EdgeKind = 'sim' | 'nao' | 'sempre' | 'caso';
export type Block = { id: string; first: number; lines: Line[] };
export type Edge = { from: string; to: string; kind: EdgeKind; back: boolean };

/** Instruções que encerram o caminho mesmo sem serem um retorno. */
const STOPS = new Set(['ud2', 'hlt', 'int3', 'brk', 'udf']);

/** Separa a função em blocos: trechos que sempre rodam do começo ao fim, sem desvio no meio. */
export function split(lines: Line[]): { blocks: Block[]; edges: Edge[] } {
  const starts = new Set<string>(lines.length ? [lines[0].at] : []);
  const ends = (line: Line) => ['jump', 'branch', 'ret'].includes(line.flow) || STOPS.has(line.op);
  lines.forEach((line, index) => {
    for (const jump of line.jumps) starts.add(jump);
    if (ends(line) && lines[index + 1]) starts.add(lines[index + 1].at);
  });
  const blocks: Block[] = [];
  lines.forEach((line, index) => {
    if (starts.has(line.at)) blocks.push({ id: line.at, first: index, lines: [] });
    blocks[blocks.length - 1].lines.push(line);
  });

  const order = new Map(blocks.map((block, index) => [block.id, index]));
  const edges: Edge[] = [];
  blocks.forEach((block, index) => {
    const last = block.lines[block.lines.length - 1];
    const next = blocks[index + 1]?.id;
    const add = (to: string | undefined, kind: EdgeKind) => {
      if (to === undefined || edges.some((edge) => edge.from === block.id && edge.to === to))
        return;
      edges.push({ from: block.id, to, kind, back: order.get(to)! <= index });
    };
    const many = last.jumps.length > 1;
    for (const jump of last.jumps)
      add(jump, last.flow === 'jump' ? 'sempre' : many ? 'caso' : 'sim');
    if (last.flow === 'branch') add(next, many ? 'sempre' : 'nao');
    else if (!ends(last)) add(next, 'sempre');
  });

  // Tabelas de dados e enchimento ficam no meio do código, mas ninguém chega a eles.
  const reached = new Set(edges.map((edge) => edge.to));
  const filler = (block: Block) =>
    block.id !== blocks[0].id &&
    !reached.has(block.id) &&
    block.lines.every((line) => ['tabela', 'nop', 'int3'].includes(line.op));
  const dropped = new Set(blocks.filter(filler).map((block) => block.id));
  return {
    blocks: blocks.filter((block) => !dropped.has(block.id)),
    edges: edges.filter((edge) => !dropped.has(edge.from) && !dropped.has(edge.to)),
  };
}

export type Placed = Block & { x: number; y: number; width: number; height: number };
export type Drawn = Edge & { path: string };
export type Layout = { blocks: Placed[]; edges: Drawn[]; width: number; height: number };

export function layout(
  { blocks, edges }: { blocks: Block[]; edges: Edge[] },
  size: (block: Block) => { width: number; height: number },
): Layout {
  const graph = new dagre.graphlib.Graph();
  graph.setGraph({ rankdir: 'TB', nodesep: 36, ranksep: 44, marginx: 30, marginy: 30 });
  graph.setDefaultEdgeLabel(() => ({}));
  for (const block of blocks) graph.setNode(block.id, size(block));
  for (const edge of edges) graph.setEdge(edge.from, edge.to);
  dagre.layout(graph);
  const label = graph.graph();
  return {
    blocks: blocks.map((block) => {
      const { x, y, width, height } = graph.node(block.id);
      return { ...block, x: x - width / 2, y: y - height / 2, width, height };
    }),
    edges: edges.map((edge) => {
      const points: { x: number; y: number }[] = graph.edge(edge.from, edge.to).points ?? [];
      return { ...edge, path: curve(points) };
    }),
    width: label.width ?? 0,
    height: label.height ?? 0,
  };
}

/** Linha suave que passa perto dos pontos do traçado. */
function curve(points: { x: number; y: number }[]): string {
  if (points.length < 2) return '';
  const at = ({ x, y }: { x: number; y: number }) => `${x.toFixed(1)} ${y.toFixed(1)}`;
  let path = `M ${at(points[0])}`;
  for (let index = 1; index < points.length - 1; index += 1) {
    const [here, next] = [points[index], points[index + 1]];
    const middle =
      index === points.length - 2 ? next : { x: (here.x + next.x) / 2, y: (here.y + next.y) / 2 };
    path += ` Q ${at(here)} ${at(middle)}`;
  }
  return points.length === 2 ? `${path} L ${at(points[1])}` : path;
}
