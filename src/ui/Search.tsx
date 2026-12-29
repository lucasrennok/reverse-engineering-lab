import { Search as Icon } from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';
import { call } from '../api';
import { useApp } from '../store';
import type { Page, SearchHit } from '../types';
import { Spinner } from './common';

export const PAGES: { page: Page; name: string; words: string }[] = [
  { page: 'inicio', name: 'Início', words: 'abrir recentes histórico' },
  { page: 'resumo', name: 'Resumo', words: 'hash proteções sinais alertas seções' },
  { page: 'codigo', name: 'Código', words: 'funções desmontagem pseudocódigo java descompilar' },
  { page: 'textos', name: 'Textos', words: 'strings url rede ip' },
  { page: 'importacoes', name: 'Importações', words: 'api dll exportações' },
  { page: 'bytes', name: 'Bytes', words: 'hexadecimal hex alterar patch' },
  { page: 'pacote', name: 'Pacote', words: 'apk manifesto permissões arquivos zip' },
  { page: 'relatorio', name: 'Relatório', words: 'anotações exportar' },
  { page: 'comparar', name: 'Comparar', words: 'versões diferença diff' },
  { page: 'alteracoes', name: 'Alterações', words: 'desfazer patch mudanças modificar' },
  { page: 'regras', name: 'Regras', words: 'yara identificar assinatura modelo' },
  { page: 'pasta', name: 'Analisar pasta', words: 'varredura lote yara vários arquivos' },
  { page: 'tarefas', name: 'Tarefas', words: 'ghidra jadx andamento cancelar' },
  { page: 'erros', name: 'Erros', words: 'logs avisos falhas' },
  { page: 'configuracoes', name: 'Configurações', words: 'tema ferramentas java caminho limite' },
];

const plain = (text: string) => text.normalize('NFD').replace(/\p{M}/gu, '').toLowerCase();

/** Busca única: páginas, funções, textos, importações, código recuperado e endereços. */
export function Search({ onClose }: { onClose: () => void }) {
  const { sample, go, goAddress, fail } = useApp();
  const [query, setQuery] = useState('');
  const [hits, setHits] = useState<SearchHit[]>([]);
  const [loading, setLoading] = useState(false);
  const [selected, setSelected] = useState(0);
  const list = useRef<HTMLDivElement>(null);
  const hasSample = !!sample;

  useEffect(() => {
    const text = query.trim();
    if (!hasSample || !text) {
      setHits([]);
      setLoading(false);
      return;
    }
    let active = true;
    setLoading(true);
    const timer = window.setTimeout(() => {
      call<SearchHit[]>('search', { query: text })
        .then((found) => active && setHits(found))
        .catch((problem: unknown) => active && fail(problem))
        .finally(() => active && setLoading(false));
    }, 180);
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [query, hasSample, fail]);

  const all = useMemo(() => {
    const needle = plain(query.trim());
    const allowed = PAGES.filter(
      ({ page }) =>
        sample || ['inicio', 'pasta', 'regras', 'tarefas', 'erros', 'configuracoes'].includes(page),
    );
    const pages = allowed
      .filter(({ name, words }) => plain(`${name} ${words}`).includes(needle))
      .map<SearchHit>(({ page, name }) => ({
        group: 'Páginas',
        title: name,
        detail: '',
        go: { page },
      }));
    return needle ? [...hits, ...pages] : pages;
  }, [hits, query, sample]);

  useEffect(() => setSelected(0), [query]);
  useEffect(() => {
    list.current?.querySelector('[aria-selected="true"]')?.scrollIntoView({ block: 'nearest' });
  }, [selected]);

  function open(hit: SearchHit | undefined) {
    if (!hit) return;
    onClose();
    if ('address' in hit.go) void goAddress(hit.go.address);
    else go(hit.go);
  }

  return (
    <div className="overlay" onMouseDown={onClose}>
      <div
        className="search"
        role="dialog"
        aria-label="Buscar"
        onMouseDown={(event) => event.stopPropagation()}
      >
        <div className="search-input">
          <Icon size={18} />
          <input
            autoFocus
            value={query}
            aria-label="Buscar"
            placeholder={
              sample
                ? 'Função, texto, importação, código ou endereço (0x...)'
                : 'Ir para uma página'
            }
            onChange={(event) => setQuery(event.target.value)}
            onKeyDown={(event) => {
              if (event.key === 'Escape') onClose();
              if (event.key === 'Enter') open(all[selected]);
              if (event.key === 'ArrowDown') setSelected((at) => Math.min(all.length - 1, at + 1));
              if (event.key === 'ArrowUp') setSelected((at) => Math.max(0, at - 1));
              if (
                event.key.startsWith('Arrow') &&
                event.key !== 'ArrowLeft' &&
                event.key !== 'ArrowRight'
              )
                event.preventDefault();
            }}
          />
          {loading && <Spinner />}
        </div>
        <div className="search-hits" role="listbox" aria-label="Resultados" ref={list}>
          {all.map((hit, index) => (
            <div key={index}>
              {hit.group !== all[index - 1]?.group && <h4>{hit.group}</h4>}
              <button
                role="option"
                aria-selected={index === selected}
                className={index === selected ? 'selected' : ''}
                onMouseMove={() => setSelected(index)}
                onClick={() => open(hit)}
              >
                <span className={hit.group === 'Páginas' ? '' : 'mono'}>{hit.title}</span>
                <small>{hit.detail}</small>
              </button>
            </div>
          ))}
          {!all.length && !loading && <p className="muted">Nada encontrado para “{query}”.</p>}
        </div>
      </div>
    </div>
  );
}
