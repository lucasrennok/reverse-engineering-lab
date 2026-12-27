import { Maximize, Minus, Plus, Workflow } from 'lucide-react';
import { useEffect, useLayoutEffect, useMemo, useRef, useState, type PointerEvent } from 'react';
import { layout, split, type Block, type EdgeKind } from '../graph';
import { plural } from '../format';
import { useApp } from '../store';
import type { Line, Target } from '../types';
import { Empty } from './common';

const MAX_BLOCKS = 700;
const MAX_LINES = 22;
const KINDS: [EdgeKind, string][] = [
  ['sim', 'condição verdadeira'],
  ['nao', 'condição falsa'],
  ['sempre', 'sempre segue'],
];

type View = { x: number; y: number; scale: number };

function label(line: Line): string {
  const { target } = line;
  if (!target?.label || line.at.startsWith(':')) return '';
  const text = target.label.length > 38 ? `${target.label.slice(0, 37)}…` : target.label;
  return target.kind === 'string' ? `"${text}"` : text;
}
/** No bytecode, "Landroid/app/Activity;->finish()V" vira "Activity->finish()V": cabe na caixa e continua claro. */
function shorten(args: string): string {
  const text = args.replace(/L[\w/$-]*?([\w$-]+);/g, '$1');
  return text.length > 60 ? `${text.slice(0, 59)}…` : text;
}

/** A função como fluxograma: cada caixa roda inteira, e as setas mostram para onde ela pode ir. */
export function Graph({
  lines,
  selected,
  onSelect,
  follow,
}: {
  lines: Line[];
  selected: number;
  onSelect: (index: number) => void;
  follow: (target: Target) => void;
}) {
  const { settings } = useApp();
  const box = useRef<HTMLDivElement>(null);
  const [view, setView] = useState<View>({ x: 0, y: 0, scale: 1 });
  const [area, setArea] = useState({ width: 900, height: 600 });
  const [open, setOpen] = useState<ReadonlySet<string>>(new Set());
  const drag = useRef<{ x: number; y: number } | null>(null);
  const clicked = useRef(-1);

  const row = Math.round(settings.codeSize * 1.5);
  const parts = useMemo(() => split(lines), [lines]);
  const tooBig = parts.blocks.length > MAX_BLOCKS;
  const shown = (block: Block) =>
    open.has(block.id) || block.lines.length <= MAX_LINES + 1
      ? block.lines
      : block.lines.slice(0, MAX_LINES);
  const drawing = useMemo(() => {
    if (tooBig) return null;
    // Largura de uma letra: a fonte é de largura fixa.
    const letter = settings.codeSize * 0.61;
    return layout(parts, (block) => {
      const list = shown(block);
      const longest = Math.max(
        ...list.map((line) => {
          const tag = label(line);
          return (
            9 +
            Math.max(8, line.op.length + 1) +
            shorten(line.args).length +
            (tag ? tag.length + 2 : 0)
          );
        }),
      );
      const extra = list.length < block.lines.length ? 1 : 0;
      return { width: (longest + 1) * letter + 26, height: (list.length + extra) * row + 14 };
    });
    // `shown` só depende de `open`.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [parts, open, row, settings.codeSize, tooBig]);

  useLayoutEffect(() => {
    const element = box.current;
    if (!element) return;
    const measure = () =>
      setArea({ width: element.clientWidth || 900, height: element.clientHeight || 600 });
    measure();
    if (typeof ResizeObserver === 'undefined') return;
    const observer = new ResizeObserver(measure);
    observer.observe(element);
    return () => observer.disconnect();
  }, []);

  const first = drawing?.blocks[0];
  const startView = (): View => {
    if (!first) return view;
    // Bloco mais largo que a tela começa pela esquerda, onde estão as instruções.
    const left = Math.max(20, (area.width - first.width) / 2);
    return { x: left - first.x, y: 24 - first.y, scale: 1 };
  };
  // Começa no início da função, em tamanho legível, e não com tudo espremido na tela.
  useLayoutEffect(() => {
    setView(startView());
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [lines[0]?.at, area.width]);

  // Vai até a instrução escolhida em outro lugar; clicar no próprio gráfico não mexe na tela.
  useEffect(() => {
    if (selected < 0 || selected === clicked.current || !drawing) return;
    clicked.current = -1;
    const block = drawing.blocks.find(
      (item) => selected >= item.first && selected < item.first + item.lines.length,
    );
    if (!block) return;
    if (selected - block.first >= shown(block).length) setOpen((set) => new Set(set).add(block.id));
    setView(({ scale }) => ({
      scale,
      x: area.width / 2 - (block.x + block.width / 2) * scale,
      y: area.height / 3 - (block.y + (selected - block.first) * row) * scale,
    }));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selected, drawing]);

  function zoom(factor: number, x = area.width / 2, y = area.height / 2) {
    setView((now) => {
      const scale = Math.min(2, Math.max(0.08, now.scale * factor));
      const ratio = scale / now.scale;
      return { scale, x: x - (x - now.x) * ratio, y: y - (y - now.y) * ratio };
    });
  }
  // O React registra a roda como passiva; aqui é preciso impedir a rolagem da página.
  useEffect(() => {
    const element = box.current;
    if (!element) return;
    const wheel = (event: WheelEvent) => {
      event.preventDefault();
      if (event.ctrlKey || event.metaKey) {
        const frame = element.getBoundingClientRect();
        zoom(
          event.deltaY < 0 ? 1.12 : 1 / 1.12,
          event.clientX - frame.left,
          event.clientY - frame.top,
        );
      } else {
        const [x, y] = event.shiftKey ? [event.deltaY, 0] : [event.deltaX, event.deltaY];
        setView((now) => ({ ...now, x: now.x - x, y: now.y - y }));
      }
    };
    element.addEventListener('wheel', wheel, { passive: false });
    return () => element.removeEventListener('wheel', wheel);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [area, tooBig]);

  function fit() {
    if (!drawing) return;
    const scale = Math.min(1, area.width / drawing.width, area.height / drawing.height);
    setView({
      scale,
      x: (area.width - drawing.width * scale) / 2,
      y: (area.height - drawing.height * scale) / 2,
    });
  }
  function move(event: PointerEvent) {
    if (!drag.current) return;
    const { x, y } = drag.current;
    drag.current = { x: event.clientX, y: event.clientY };
    setView((now) => ({ ...now, x: now.x + event.clientX - x, y: now.y + event.clientY - y }));
  }

  if (!drawing) {
    return (
      <Empty icon={Workflow} title="Função grande demais para o gráfico">
        <p>
          Ela tem {plural(parts.blocks.length, 'bloco', 'blocos')} e o desenho deixaria de ajudar.
          Use a lista de instruções ou o pseudocódigo.
        </p>
      </Empty>
    );
  }

  // Só desenha o que aparece: funções grandes têm centenas de blocos.
  const visible = drawing.blocks.filter(
    (block) =>
      (block.x + block.width) * view.scale + view.x > -200 &&
      block.x * view.scale + view.x < area.width + 200 &&
      (block.y + block.height) * view.scale + view.y > -200 &&
      block.y * view.scale + view.y < area.height + 200,
  );
  return (
    <div
      ref={box}
      className="graph mono"
      role="group"
      aria-label="Gráfico da função"
      onPointerDown={(event) => {
        if ((event.target as HTMLElement).closest('.block, .graph-tools')) return;
        drag.current = { x: event.clientX, y: event.clientY };
        event.currentTarget.setPointerCapture?.(event.pointerId);
      }}
      onPointerMove={move}
      onPointerUp={() => (drag.current = null)}
      onPointerCancel={() => (drag.current = null)}
    >
      <div
        className="graph-canvas"
        style={{ transform: `translate(${view.x}px, ${view.y}px) scale(${view.scale})` }}
      >
        <svg width={drawing.width} height={drawing.height}>
          <defs>
            {['sim', 'nao', 'sempre', 'caso'].map((kind) => (
              <marker
                key={kind}
                id={`tip-${kind}`}
                className={`edge-${kind}`}
                viewBox="0 0 8 8"
                refX="7"
                refY="4"
                markerWidth="7"
                markerHeight="7"
                orient="auto-start-reverse"
              >
                <path d="M 0 0 L 8 4 L 0 8 z" fill="currentColor" />
              </marker>
            ))}
          </defs>
          {drawing.edges.map((edge) => (
            <path
              key={`${edge.from}-${edge.to}`}
              className={`edge edge-${edge.kind} ${edge.back ? 'back' : ''}`}
              d={edge.path}
              markerEnd={`url(#tip-${edge.kind})`}
            />
          ))}
        </svg>
        {visible.map((block) => {
          const list = shown(block);
          return (
            <div
              key={block.id}
              className="block"
              style={{ left: block.x, top: block.y, width: block.width, height: block.height }}
            >
              {list.map((line, index) => {
                const at = block.first + index;
                const tag = label(line);
                return (
                  <div
                    key={line.at}
                    className={`node-line ${at === selected ? 'selected' : ''} ${line.changed ? 'changed' : ''}`}
                    style={{ height: row }}
                    title={line.comment ?? undefined}
                    onClick={() => {
                      clicked.current = at;
                      onSelect(at);
                    }}
                    onDoubleClick={() => line.target && follow(line.target)}
                  >
                    <span className="at">{line.at.replace(/^(0x|:)/, '').slice(-6)}</span>
                    <span className={`op ${line.flow}`}>{line.op}</span> {shorten(line.args)}
                    {tag && (
                      <button
                        className={`to-${line.target!.kind}`}
                        tabIndex={-1}
                        onClick={(event) => {
                          event.stopPropagation();
                          follow(line.target!);
                        }}
                      >
                        {tag}
                      </button>
                    )}
                    {line.comment && <i className="has-note" />}
                  </div>
                );
              })}
              {list.length < block.lines.length && (
                <button
                  className="link"
                  onClick={() => setOpen((set) => new Set(set).add(block.id))}
                >
                  Mostrar mais {block.lines.length - list.length}
                </button>
              )}
            </div>
          );
        })}
      </div>
      <div className="graph-legend small">
        {KINDS.filter(([kind]) => drawing.edges.some((edge) => edge.kind === kind)).map(
          ([kind, name]) => (
            <span key={kind} className={`edge-${kind}`}>
              {name}
            </span>
          ),
        )}
        {drawing.edges.some((edge) => edge.back) && (
          <span className="muted">tracejada: volta (laço)</span>
        )}
      </div>
      <div className="graph-tools">
        <button className="icon" title="Diminuir (Ctrl + roda)" onClick={() => zoom(1 / 1.25)}>
          <Minus size={15} />
        </button>
        <button title="Voltar ao tamanho normal, no começo" onClick={() => setView(startView())}>
          {Math.round(view.scale * 100)}%
        </button>
        <button className="icon" title="Aumentar (Ctrl + roda)" onClick={() => zoom(1.25)}>
          <Plus size={15} />
        </button>
        <button className="icon" title="Ver tudo" onClick={fit}>
          <Maximize size={15} />
        </button>
      </div>
    </div>
  );
}
