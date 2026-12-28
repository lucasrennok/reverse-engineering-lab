import { Binary, PencilLine, ScrollText, TextQuote } from 'lucide-react';
import { useEffect, useState } from 'react';
import { count } from '../format';
import { call } from '../api';
import { useApp, useKept, useLoad } from '../store';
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
  const { sample, place, go, setFocus, addSnippet } = useApp();
  // Um atalho que já traz filtro começa limpo; senão valem os últimos usados.
  const linked = place.query !== undefined || place.category !== undefined;
  const [query, setQuery] = useKept('textos.filtro', '', linked ? (place.query ?? '') : undefined);
  const [used, setUsed] = useKept('textos.usados', false, linked ? false : undefined);
  const [category, setCategory] = useKept(
    'textos.tipo',
    '',
    linked ? (place.category ?? '') : undefined,
  );
  const { data, loading } = useLoad<Result>('strings', { query, category, used }, query ? 150 : 0);
  const index = place.index;
  const { data: detail } = useLoad<TextDetail>(index === undefined ? null : 'string', { index });
  const items = data?.items ?? [];
  const all = Object.values(data?.counts ?? {}).reduce((sum, value) => sum + value, 0);

  useEffect(() => {
    if (place.category !== undefined) setCategory(place.category);
  }, [place.category, setCategory]);
  useEffect(() => {
    if (place.query !== undefined) setQuery(place.query);
  }, [place.query, setQuery]);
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
              {detail.now !== null && (
                <p className="mono breakable value-box changed-text">
                  <small>Trocado por</small>
                  {detail.now || '(vazio)'}
                </p>
              )}
              {detail.offset !== null && !sample?.counts.entries && (
                <Replace key={detail.index} text={detail} />
              )}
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
              <div className="next">
                <button onClick={() => void addSnippet({ kind: 'texto', index: detail.index })}>
                  <ScrollText size={14} /> Usar em regra
                </button>
                {detail.offset !== null && (
                  <button onClick={() => go({ page: 'bytes', offset: detail.offset! })}>
                    <Binary size={14} /> Ver em bytes
                  </button>
                )}
              </div>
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

/** Troca o texto dentro do executável, no mesmo espaço. */
function Replace({ text }: { text: TextDetail }) {
  const { refresh, fail, notify } = useApp();
  const [editing, setEditing] = useState(false);
  const [value, setValue] = useState(text.now ?? text.value);
  const wide = text.source === 'UTF-16';
  const size = (part: string) => (wide ? part.length : new TextEncoder().encode(part).length);
  const room = size(text.value);
  const left = room - size(value);

  async function save() {
    try {
      await call('replaceText', { index: text.index, text: value });
      setEditing(false);
      await refresh();
      notify('Texto trocado. Use Salvar cópia alterada para gerar o arquivo.');
    } catch (problem) {
      fail(problem);
    }
  }
  if (!editing) {
    return (
      <button onClick={() => setEditing(true)}>
        <PencilLine size={14} /> Trocar texto
      </button>
    );
  }
  return (
    <form
      className="replace"
      onSubmit={(event) => {
        event.preventDefault();
        if (left >= 0) void save();
      }}
    >
      <textarea
        autoFocus
        className="mono"
        value={value}
        aria-label="Novo texto"
        onChange={(event) => setValue(event.target.value)}
      />
      <p className={`small ${left < 0 ? 'bad' : 'muted'}`}>
        {left < 0 ? `Passou ${-left} do espaço disponível` : `Cabem mais ${left}`}. Não dá para
        aumentar, porque o próximo texto vem logo depois.
      </p>
      <div className="next">
        <button className="primary" type="submit" disabled={left < 0}>
          Trocar
        </button>
        <button type="button" onClick={() => setEditing(false)}>
          Cancelar
        </button>
      </div>
    </form>
  );
}
