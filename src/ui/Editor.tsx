import { useImperativeHandle, useLayoutEffect, useRef, useState, type Ref } from 'react';

const LINE = 20;
const PADDING = 10;

export type EditorHandle = { goToLine: (line: number) => void; type: (text: string) => void };

/** Editor simples com números de linha. Tab escreve espaços e Ctrl+S salva. */
export function Editor({
  value,
  onChange,
  onSave,
  label,
  badLine = 0,
  startLine = 0,
  handle,
}: {
  value: string;
  onChange: (text: string) => void;
  onSave: () => void;
  label: string;
  badLine?: number;
  startLine?: number;
  handle?: Ref<EditorHandle>;
}) {
  const box = useRef<HTMLTextAreaElement>(null);
  const [scroll, setScroll] = useState(0);
  const [height, setHeight] = useState(800);
  const count = value.split('\n').length;

  function goToLine(line: number) {
    const element = box.current;
    if (!element || !line) return;
    const lines = value.split('\n');
    const from = lines.slice(0, line - 1).join('\n').length + (line > 1 ? 1 : 0);
    element.focus();
    element.setSelectionRange(from, from + (lines[line - 1]?.length ?? 0));
    element.scrollTop = Math.max(0, (line - 5) * LINE);
  }
  function type(text: string) {
    const element = box.current;
    const from = element?.selectionStart ?? value.length;
    const to = element?.selectionEnd ?? value.length;
    onChange(value.slice(0, from) + text + value.slice(to));
    window.requestAnimationFrame(() => {
      element?.focus();
      element?.setSelectionRange(from + text.length, from + text.length);
    });
  }
  useImperativeHandle(handle, () => ({ goToLine, type }));
  useLayoutEffect(() => {
    setHeight(box.current?.clientHeight || 800);
    goToLine(startLine);
    // Só ao abrir: depois disso a posição é da pessoa.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Só os números visíveis: um Smali pode ter dezenas de milhares de linhas.
  const first = Math.max(0, Math.floor((scroll - PADDING) / LINE));
  const visible = Math.min(count - first, Math.ceil(height / LINE) + 2);
  return (
    <div className="editor mono">
      <div className="gutter" aria-hidden="true">
        <div style={{ transform: `translateY(${PADDING + first * LINE - scroll}px)` }}>
          {Array.from({ length: Math.max(0, visible) }, (_, index) => first + index + 1).map(
            (line) => (
              <div key={line} className={line === badLine ? 'bad' : ''}>
                {line}
              </div>
            ),
          )}
        </div>
      </div>
      <textarea
        ref={box}
        value={value}
        wrap="off"
        spellCheck={false}
        aria-label={label}
        onScroll={(event) => {
          setScroll(event.currentTarget.scrollTop);
          setHeight(event.currentTarget.clientHeight || 800);
        }}
        onChange={(event) => onChange(event.target.value)}
        onKeyDown={(event) => {
          if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 's') {
            event.preventDefault();
            onSave();
          } else if (event.key === 'Tab' && !event.shiftKey) {
            event.preventDefault();
            type('    ');
          }
        }}
      />
    </div>
  );
}
