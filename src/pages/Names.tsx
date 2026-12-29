import { Check, Tags, X } from 'lucide-react';
import { useState } from 'react';
import { call } from '../api';
import { count, plural } from '../format';
import { useApp, useKept, useLoad } from '../store';
import type { Suggestion } from '../types';
import { Empty, Spinner } from '../ui/common';
import { VirtualList } from '../ui/VirtualList';

const LEVELS: [Suggestion['level'], string, string][] = [
  ['forte', 'Fortes', 'O próprio programa cita o nome em uma mensagem'],
  ['media', 'Médias', 'A API e o texto usados combinam'],
  ['fraca', 'Fracas', 'Só uma pista; confira o código antes de aceitar'],
];

/** Nomes sugeridos para funções sem nome. Nada muda até a pessoa aceitar. */
export function Names() {
  const { go, changed, fail, ask, notify } = useApp();
  const { data, loading } = useLoad<{ items: Suggestion[]; refused: number }>('suggestions');
  const [level, setLevel] = useKept<Suggestion['level'] | ''>('nomes.nivel', '');
  const [query, setQuery] = useKept('nomes.filtro', '');
  const [busy, setBusy] = useState(false);
  const all = data?.items ?? [];
  const needle = query.trim().toLowerCase();
  const items = all.filter(
    (item) =>
      (!level || item.level === level) &&
      `${item.suggestion} ${item.reason} ${item.name} ${item.group}`.toLowerCase().includes(needle),
  );

  async function send(command: string, args: object, message = '') {
    setBusy(true);
    try {
      await call(command, args);
      changed();
      if (message) notify(message);
    } catch (problem) {
      fail(problem);
    } finally {
      setBusy(false);
    }
  }
  const accept = (list: Suggestion[], message = '') =>
    send(
      'acceptNames',
      list.map((item) => [item.id, item.suggestion]),
      message,
    );
  async function acceptAll() {
    const yes = await ask({
      title: `Aceitar ${plural(items.length, 'nome', 'nomes')}?`,
      text: 'Entram todos os que estão na lista agora. Para voltar atrás em um deles, apague o nome da função na página Código.',
      action: 'Aceitar todos',
    });
    if (yes)
      await accept(items, `${plural(items.length, 'função renomeada', 'funções renomeadas')}`);
  }

  if (!data) return <div className="empty">{loading && <Spinner />}</div>;
  const restore = data.refused > 0 && (
    <button className="link" onClick={() => void send('refuseName', { on: false })}>
      Trazer de volta {plural(data.refused, 'recusada', 'recusadas')}
    </button>
  );
  if (!all.length) {
    return (
      <Empty icon={Tags} title="Nenhuma sugestão">
        <p>
          As funções deste arquivo já têm nome, ou as que não têm não usam textos nem APIs que digam
          o que elas fazem.
        </p>
        {restore}
      </Empty>
    );
  }
  return (
    <div className="stack">
      <div className="toolbar wrap">
        <input
          type="search"
          value={query}
          placeholder="Filtrar sugestões"
          aria-label="Filtrar sugestões"
          onChange={(event) => setQuery(event.target.value)}
        />
        {LEVELS.map(([id, name, help]) => {
          const total = all.filter((item) => item.level === id).length;
          return (
            total > 0 && (
              <button
                key={id}
                className={`chip ${level === id ? 'active' : ''}`}
                aria-pressed={level === id}
                title={help}
                onClick={() => setLevel(level === id ? '' : id)}
              >
                {name} <small>{count(total)}</small>
              </button>
            )
          );
        })}
        <span className="spacer" />
        {restore}
        <button disabled={busy || !items.length} onClick={() => void acceptAll()}>
          <Check size={14} /> Aceitar {plural(items.length, 'nome', 'nomes')}
        </button>
      </div>
      {items.length ? (
        <VirtualList
          items={items}
          rowHeight={46}
          label="Sugestões de nome"
          onSelect={(at) => go({ page: 'codigo', id: items[at].id })}
          render={(item) => (
            <div className="name-row">
              <div className="value">
                <span className="mono">{item.suggestion}</span>
                <small className="muted">
                  {item.name}
                  {item.id.length < 14 && !item.name.startsWith('sub_') && ` em ${item.group}`}
                </small>
              </div>
              <span className="muted value" title={item.reason}>
                {item.reason}
              </span>
              <button
                disabled={busy}
                aria-label={`Aceitar ${item.suggestion}`}
                onClick={(event) => {
                  event.stopPropagation();
                  void accept([item]);
                }}
              >
                <Check size={14} /> Aceitar
              </button>
              <button
                className="icon"
                disabled={busy}
                title="Recusar"
                aria-label={`Recusar ${item.suggestion}`}
                onClick={(event) => {
                  event.stopPropagation();
                  void send('refuseName', { id: item.id, on: true });
                }}
              >
                <X size={15} />
              </button>
            </div>
          )}
        />
      ) : (
        <Empty icon={Tags} title="Nenhuma sugestão com esse filtro" />
      )}
    </div>
  );
}
