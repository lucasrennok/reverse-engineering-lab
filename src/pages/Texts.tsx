import { Binary, ScrollText, TextQuote } from 'lucide-react';
import { useEffect, useState } from 'react';
import { count } from '../format';
import { useApp, useLoad } from '../store';
import type { TextDetail, TextItem } from '../types';
import { CopyButton, Empty, Spinner, Users } from '../ui/common';
import { VirtualList } from '../ui/VirtualList';

const CATEGORIES: [string, string][] = [
  ['', 'Todos'],
  ['url', 'URLs'],
  ['dominio', 'Domínios'],
  ['ip', 'IPs'],
  ['email', 'E-mails'],
  ['segredo', 'Chaves e segredos'],
  ['comando', 'Comandos'],
  ['registro', 'Registro'],
  ['caminho', 'Caminhos'],
  ['arquivo', 'Arquivos'],
  ['mensagem', 'Mensagens'],
  ['outro', 'Outros'],
];
const LABEL = new Map(CATEGORIES);

type Result = { total: number; counts: Record<string, number>; items: TextItem[] };

export function Texts() {
  const { place, go, setFocus, addSnippet } = useApp();
  const [query, setQuery] = useState(place.query ?? '');
  const [used, setUsed] = useState(false);
  const [category, setCategory] = useState(place.category ?? '');
  const { data, loading } = useLoad<Result>('strings', { query, category, used }, query ? 150 : 0);
  const index = place.index;
  const { data: detail } = useLoad<TextDetail>(index === undefined ? null : 'string', { index });
  const items = data?.items ?? [];
  const all = Object.values(data?.counts ?? {}).reduce((sum, value) => sum + value, 0);

  useEffect(() => {
    if (place.category !== undefined) setCategory(place.category);
  }, [place.category]);
  useEffect(() => {
    if (place.query !== undefined) setQuery(place.query);
  }, [place.query]);
  useEffect(() => {
    setFocus(detail?.offset ?? null);
    return () => setFocus(null);
  }, [detail, setFocus]);

  return (
    <div className="stack">
      <div className="toolbar">
        <input
          type="search"
          className="grow"
          value={query}
          placeholder="Filtrar textos"
          aria-label="Filtrar textos"
          onChange={(event) => setQuery(event.target.value)}
        />
        <label className="check">
          <input
            type="checkbox"
            checked={used}
            onChange={(event) => setUsed(event.target.checked)}
          />
          Só os usados pelo código
        </label>
      </div>
      <div className="toolbar wrap">
        {CATEGORIES.filter(([id]) => !id || data?.counts[id] || id === category).map(
          ([id, name]) => (
            <button
              key={id}
              className={`chip ${category === id ? 'active' : ''}`}
              aria-pressed={category === id}
              onClick={() => setCategory(id)}
            >
              {name} <small>{count(id ? (data?.counts[id] ?? 0) : all)}</small>
            </button>
          ),
        )}
        {loading && <Spinner />}
      </div>
      <div className="columns">
        <section className="center">
          {items.length ? (
            <VirtualList
              items={items}
              rowHeight={26}
              selected={items.findIndex((item) => item.index === index)}
              label="Textos"
              onSelect={(at) => go({ page: 'textos', index: items[at].index })}
              render={(item) => (
                <div className="text-row">
                  <span className="mono value">{item.value}</span>
                  <span className="muted uses">{item.uses ? `${count(item.uses)}×` : ''}</span>
                  <span className="muted">{LABEL.get(item.category)}</span>
                </div>
              )}
            />
          ) : (
            !loading && <Empty icon={TextQuote} title="Nenhum texto com esse filtro" />
          )}
          {data && data.total > items.length && (
            <p className="muted small pad">
              Mostrando {count(items.length)} de {count(data.total)}. Filtre para achar o resto.
            </p>
          )}
        </section>
        <aside className="side right wide">
          {detail ? (
            <>
              <h3>
                Texto <CopyButton text={detail.value} />
              </h3>
              <p className="mono breakable value-box">{detail.value}</p>
              <h3>Usado em</h3>
              <Users
                users={detail.users}
                empty={
                  detail.address || detail.offset === null
                    ? 'Nenhuma referência direta. O código pode chegar a ele por uma tabela ou por cálculo.'
                    : 'Fica fora das áreas carregadas na memória.'
                }
              />
              <h3>Detalhes</h3>
              <dl className="mini">
                <dt>Tipo</dt>
                <dd>{LABEL.get(detail.category)}</dd>
                <dt>Origem</dt>
                <dd>{detail.source}</dd>
                {detail.address && (
                  <>
                    <dt>Endereço</dt>
                    <dd className="mono">{detail.address}</dd>
                  </>
                )}
              </dl>
              <button onClick={() => void addSnippet({ kind: 'texto', index: detail.index })}>
                <ScrollText size={14} /> Usar em regra
              </button>
              {detail.offset !== null && (
                <button onClick={() => go({ page: 'bytes', offset: detail.offset! })}>
                  <Binary size={14} /> Ver em bytes
                </button>
              )}
            </>
          ) : (
            <Empty icon={TextQuote} title="Escolha um texto">
              <p>
                Aqui aparecem as funções que o usam. É o caminho mais curto até o código
                interessante.
              </p>
            </Empty>
          )}
        </aside>
      </div>
    </div>
  );
}
