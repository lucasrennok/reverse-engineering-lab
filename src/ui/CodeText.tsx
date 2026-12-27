import { ArrowDown, ArrowUp, Copy, X } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import { highlight, language } from '../highlight';
import { useApp } from '../store';
import { VirtualList } from './VirtualList';

type Props = {
  code: string;
  path: string;
  line?: number | null;
  find?: string;
  /** Nome no código → ação ao clicar. */
  links?: ReadonlyMap<string, () => void>;
};

/** Visualizador de código com cores, busca no arquivo e nomes clicáveis. */
export function CodeText({ code, path, line, find = '', links }: Props) {
  const { settings, notify } = useApp();
  const [query, setQuery] = useState(find);
  const [current, setCurrent] = useState(line ? line - 1 : -1);
  const lines = useMemo(() => code.split('\n'), [code]);
  const kind = language(path);
  const needle = query.trim().toLowerCase();
  const hits = useMemo(
    () =>
      needle
        ? lines.flatMap((text, index) => (text.toLowerCase().includes(needle) ? [index] : []))
        : [],
    [lines, needle],
  );

  useEffect(() => setQuery(find), [find, code]);
  useEffect(() => {
    if (find && hits.length && !line) setCurrent(hits[0]);
    else setCurrent(line ? line - 1 : -1);
    // Só reposiciona quando o destino muda, não a cada letra digitada na busca.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [code, line, find]);

  function step(direction: 1 | -1) {
    if (!hits.length) return;
    const next =
      direction === 1
        ? (hits.find((index) => index > current) ?? hits[0])
        : ([...hits].reverse().find((index) => index < current) ?? hits[hits.length - 1]);
    setCurrent(next);
  }

  return (
    <div className="code-view">
      <div className="toolbar">
        <div className="field">
          <input
            value={query}
            placeholder="Buscar neste código"
            aria-label="Buscar neste código"
            onChange={(event) => setQuery(event.target.value)}
            onKeyDown={(event) => event.key === 'Enter' && step(event.shiftKey ? -1 : 1)}
          />
          {query && (
            <button className="icon" title="Limpar busca" onClick={() => setQuery('')}>
              <X size={14} />
            </button>
          )}
        </div>
        {needle && (
          <>
            <span className="muted">
              {hits.length
                ? `${Math.max(0, hits.indexOf(current)) + 1} de ${hits.length}`
                : 'Nada encontrado'}
            </span>
            <button className="icon" title="Anterior (Shift+Enter)" onClick={() => step(-1)}>
              <ArrowUp size={15} />
            </button>
            <button className="icon" title="Próximo (Enter)" onClick={() => step(1)}>
              <ArrowDown size={15} />
            </button>
          </>
        )}
        <span className="spacer" />
        <button
          className="icon"
          title="Copiar tudo"
          onClick={() =>
            void navigator.clipboard.writeText(code).then(() => notify('Código copiado'))
          }
        >
          <Copy size={15} />
        </button>
      </div>
      <VirtualList
        items={lines}
        rowHeight={Math.round(settings.codeSize * 1.55)}
        selected={current}
        onSelect={setCurrent}
        className="mono"
        label="Código"
        render={(text, index) => (
          <div className="src">
            <span className="line-number">{index + 1}</span>
            <code>
              {highlight(text, kind).map((token, at) => {
                const link = token.kind === 'word' ? links?.get(token.text) : undefined;
                return link ? (
                  <button key={at} className="tk-link" onClick={link}>
                    {token.text}
                  </button>
                ) : (
                  <span key={at} className={token.kind && `tk-${token.kind}`}>
                    {token.text}
                  </span>
                );
              })}
            </code>
          </div>
        )}
      />
    </div>
  );
}
