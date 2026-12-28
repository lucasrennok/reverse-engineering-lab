import { Plug } from 'lucide-react';
import { useMemo, useState } from 'react';
import { count } from '../format';
import { useApp, useKept, useLoad } from '../store';
import type { ExportItem, ImportItem, User } from '../types';
import { Empty, Users } from '../ui/common';
import { VirtualList } from '../ui/VirtualList';

export function Imports() {
  const { sample, place, go, goAddress } = useApp();
  const [query, setQuery] = useKept('importacoes.filtro', '');
  const [exporting, setExporting] = useState(!sample?.counts.imports);
  const { data } = useLoad<{ imports: ImportItem[]; exports: ExportItem[] }>('imports');
  const { data: users } = useLoad<User[]>(place.id && !exporting ? 'users' : null, {
    id: place.id,
  });
  const needle = query.trim().toLowerCase();
  const items = useMemo(
    () =>
      (data?.imports ?? [])
        .filter((item) => `${item.library} ${item.name}`.toLowerCase().includes(needle))
        .sort((a, b) => a.library.localeCompare(b.library) || a.name.localeCompare(b.name)),
    [data, needle],
  );
  const exports = useMemo(
    () => (data?.exports ?? []).filter((item) => item.name.toLowerCase().includes(needle)),
    [data, needle],
  );
  const chosen = data?.imports.find((item) => item.id === place.id);

  return (
    <div className="stack">
      <div className="toolbar tabs">
        <button className={exporting ? '' : 'active'} onClick={() => setExporting(false)}>
          {sample?.sections.length ? 'Usa de fora' : 'API do Android e bibliotecas'}{' '}
          <small>{count(sample?.counts.imports ?? 0)}</small>
        </button>
        {!!sample?.counts.exports && (
          <button className={exporting ? 'active' : ''} onClick={() => setExporting(true)}>
            Oferece para fora <small>{count(sample.counts.exports)}</small>
          </button>
        )}
        <span className="spacer" />
        <input
          type="search"
          value={query}
          placeholder="Filtrar por nome ou biblioteca"
          aria-label="Filtrar importações"
          onChange={(event) => setQuery(event.target.value)}
        />
      </div>
      <div className="columns">
        <section className="center">
          {exporting ? (
            <VirtualList
              items={exports}
              rowHeight={26}
              label="Exportações"
              onSelect={(at) => void goAddress(exports[at].id)}
              render={(item) => (
                <div className="import-row">
                  <span className="mono value">{item.name}</span>
                  <span className="mono muted">{item.id}</span>
                </div>
              )}
            />
          ) : (
            <VirtualList
              items={items}
              rowHeight={26}
              selected={items.findIndex((item) => item.id === place.id)}
              label="Importações"
              onSelect={(at) => go({ page: 'importacoes', id: items[at].id })}
              render={(item) => (
                <div className="import-row">
                  <span className="mono value">{item.name}</span>
                  <span className="muted uses">{item.uses ? `${count(item.uses)}×` : ''}</span>
                  <span className="muted value">{item.library}</span>
                </div>
              )}
            />
          )}
        </section>
        {!exporting && (
          <aside className="side right wide">
            {chosen ? (
              <>
                <h3>Importação</h3>
                <p className="mono breakable value-box">{chosen.name}</p>
                <p className="muted breakable">{chosen.library}</p>
                <h3>Usada em</h3>
                <Users
                  users={users ?? []}
                  empty="Nenhuma chamada direta encontrada. Pode ser usada pelo carregador ou por ponteiro."
                />
              </>
            ) : (
              <Empty icon={Plug} title="Escolha uma importação">
                <p>Veja quais funções do programa a chamam.</p>
              </Empty>
            )}
          </aside>
        )}
      </div>
    </div>
  );
}
