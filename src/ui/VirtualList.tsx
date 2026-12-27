import {
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
  type KeyboardEvent,
  type ReactNode,
} from 'react';

type Props<T> = {
  items: T[];
  rowHeight: number;
  /** Linha destacada; a lista rola até ela quando muda. */
  selected?: number;
  onSelect?: (index: number) => void;
  onOpen?: (index: number) => void;
  render: (item: T, index: number) => ReactNode;
  className?: string;
  label: string;
};

/** Desenha só as linhas visíveis. É o que permite listas de dezenas de milhares de itens. */
export function VirtualList<T>({
  items,
  rowHeight,
  selected = -1,
  onSelect,
  onOpen,
  render,
  className = '',
  label,
}: Props<T>) {
  const box = useRef<HTMLDivElement>(null);
  const [top, setTop] = useState(0);
  const [height, setHeight] = useState(600);

  useLayoutEffect(() => {
    const element = box.current;
    if (!element) return;
    const measure = () => setHeight(element.clientHeight || 600);
    measure();
    if (typeof ResizeObserver === 'undefined') return;
    const observer = new ResizeObserver(measure);
    observer.observe(element);
    return () => observer.disconnect();
  }, []);

  useEffect(() => {
    const element = box.current;
    if (!element || selected < 0) return;
    const at = selected * rowHeight;
    const visible = element.clientHeight || 600;
    if (at < element.scrollTop || at + rowHeight > element.scrollTop + visible) {
      element.scrollTop = Math.max(0, at - visible / 3);
    }
  }, [selected, rowHeight, items]);

  const first = Math.max(0, Math.floor(top / rowHeight) - 8);
  const last = Math.min(items.length, Math.ceil((top + height) / rowHeight) + 8);

  function keys(event: KeyboardEvent) {
    if (!onSelect || !items.length) return;
    const page = Math.max(1, Math.floor(height / rowHeight) - 1);
    const moves: Record<string, number> = {
      ArrowDown: selected + 1,
      ArrowUp: selected - 1,
      PageDown: selected + page,
      PageUp: selected - page,
      Home: 0,
      End: items.length - 1,
    };
    if (event.key === 'Enter' && selected >= 0 && event.target === event.currentTarget) {
      onOpen?.(selected);
    } else if (event.key in moves) {
      event.preventDefault();
      onSelect(Math.min(items.length - 1, Math.max(0, moves[event.key])));
    }
  }

  return (
    <div
      ref={box}
      className={`vlist ${className}`}
      role="listbox"
      aria-label={label}
      tabIndex={0}
      onScroll={(event) => setTop(event.currentTarget.scrollTop)}
      onKeyDown={keys}
    >
      <div style={{ height: items.length * rowHeight, position: 'relative' }}>
        <div style={{ transform: `translateY(${first * rowHeight}px)` }}>
          {items.slice(first, last).map((item, offset) => {
            const index = first + offset;
            return (
              <div
                key={index}
                role="option"
                aria-selected={index === selected}
                className={`vrow ${index === selected ? 'selected' : ''}`}
                style={{ height: rowHeight }}
                onClick={() => onSelect?.(index)}
                onDoubleClick={() => onOpen?.(index)}
              >
                {render(item, index)}
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
