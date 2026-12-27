import { FileSearch, Lock, LockOpen } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import { bytes, count } from '../format';
import { useApp, useLoad } from '../store';
import type { Component, PackageInfo } from '../types';
import { CodeText } from '../ui/CodeText';
import { Spinner } from '../ui/common';
import { VirtualList } from '../ui/VirtualList';

type Tab = 'visao' | 'manifesto' | 'arquivos';

export function PackagePage() {
  const { place, openSample, go } = useApp();
  const { data } = useLoad<PackageInfo | null>('package');
  const [tab, setTab] = useState<Tab>('visao');
  const [query, setQuery] = useState('');
  const needle = query.trim().toLowerCase();
  const entries = useMemo(
    () =>
      (data?.entries ?? [])
        .filter((item) => item.name.toLowerCase().includes(needle))
        .sort((a, b) => a.name.localeCompare(b.name)),
    [data, needle],
  );
  const native = data?.entries.filter((item) => item.name.endsWith('.so')) ?? [];

  useEffect(() => {
    if (place.entry) {
      setTab('arquivos');
      setQuery(place.entry);
    }
  }, [place.entry]);

  if (!data)
    return (
      <div className="empty">
        <Spinner />
      </div>
    );
  const current: Tab = data.manifest ? tab : 'arquivos';
  const open = (name: string) =>
    void openSample('openEntry', { name }, name.split('/').pop() ?? name);
  const kinds = [...new Set(data.components.map((item) => item.kind))];

  return (
    <div className="stack">
      <div className="toolbar tabs">
        {data.manifest && (
          <>
            <button className={current === 'visao' ? 'active' : ''} onClick={() => setTab('visao')}>
              Permissões e componentes
            </button>
            <button
              className={current === 'manifesto' ? 'active' : ''}
              onClick={() => setTab('manifesto')}
            >
              Manifesto
            </button>
          </>
        )}
        <button
          className={current === 'arquivos' ? 'active' : ''}
          onClick={() => setTab('arquivos')}
        >
          Arquivos <small>{count(data.entries.length)}</small>
        </button>
        <span className="spacer" />
        {current === 'arquivos' && (
          <input
            type="search"
            value={query}
            placeholder="Filtrar arquivos"
            aria-label="Filtrar arquivos"
            onChange={(event) => setQuery(event.target.value)}
          />
        )}
      </div>

      {current === 'manifesto' && <CodeText code={data.manifest} path="AndroidManifest.xml" />}

      {current === 'visao' && (
        <div className="scroll">
          <div className="summary">
            <section>
              <h2>Permissões</h2>
              {data.permissions.length === 0 && <p>O app não pede nenhuma permissão.</p>}
              <ul className="plain">
                {data.permissions.map((item) => (
                  <li key={item.name}>
                    <span className={`mono ${item.sensitive ? 'warn' : ''}`}>
                      {item.name.replace(/^android\.permission\./, '')}
                    </span>
                    {item.explain && <small className="muted">{item.explain}</small>}
                  </li>
                ))}
              </ul>
              {native.length > 0 && (
                <>
                  <h2>Bibliotecas nativas</h2>
                  <p className="muted small">
                    Abra uma para analisar como binário ELF, com funções e textos.
                  </p>
                  <ul className="plain">
                    {native.map((item) => (
                      <li key={item.name}>
                        <button className="link mono" onClick={() => open(item.name)}>
                          {item.name}
                        </button>
                        <small className="muted">{bytes(item.size)}</small>
                      </li>
                    ))}
                  </ul>
                </>
              )}
            </section>
            <section>
              <h2>Componentes</h2>
              <p className="muted small">
                Cadeado aberto: outros apps podem chamar. Clique no nome para ver o código.
              </p>
              {kinds.map((kind) => (
                <div key={kind}>
                  <h3>{kind}</h3>
                  <ul className="plain">
                    {data.components
                      .filter((item) => item.kind === kind)
                      .map((item, index) => (
                        <ComponentRow key={index} item={item} />
                      ))}
                  </ul>
                </div>
              ))}
            </section>
          </div>
        </div>
      )}

      {current === 'arquivos' && (
        <VirtualList
          items={entries}
          rowHeight={28}
          selected={entries.findIndex((item) => item.name === place.entry)}
          label="Arquivos do pacote"
          onSelect={(at) => go({ page: 'pacote', entry: entries[at].name })}
          onOpen={(at) => open(entries[at].name)}
          render={(item) => (
            <div className="import-row">
              <span className="mono value">{item.name}</span>
              <span className="muted">{bytes(item.size)}</span>
              <button
                className="link"
                onClick={(event) => {
                  event.stopPropagation();
                  open(item.name);
                }}
              >
                <FileSearch size={14} /> Analisar
              </button>
            </div>
          )}
        />
      )}
    </div>
  );
}

const STARTS = ['onCreate', 'onReceive', 'onStartCommand', 'onHandleIntent', 'onBind', 'query'];

function ComponentRow({ item }: { item: Component }) {
  const { go } = useApp();
  const { data } = useLoad<{ items: { id: string; name: string; group: string }[] }>('functions', {
    query: item.name.toLowerCase(),
  });
  const methods = data?.items.filter((entry) => entry.group === item.name) ?? [];
  // Cada tipo de componente começa a rodar por um destes métodos.
  const first =
    STARTS.flatMap((name) => methods.filter((entry) => entry.name === name))[0] ?? methods[0];
  const open = item.exported && !item.permission;
  return (
    <li>
      <span className="component">
        {open ? (
          <LockOpen size={14} className="warn" aria-label="Aberto a outros apps" />
        ) : (
          <Lock size={14} aria-label="Fechado" />
        )}
        {first ? (
          <button
            className="link mono breakable"
            onClick={() => go({ page: 'codigo', id: first.id })}
          >
            {item.name}
          </button>
        ) : (
          <span className="mono breakable">{item.name}</span>
        )}
      </span>
      {item.permission && <small className="muted">Exige {item.permission}</small>}
      {item.links.length > 0 && <small className="muted">Abre links {item.links.join(', ')}</small>}
      {item.actions.length > 0 && (
        <small className="muted breakable">
          {item.actions
            .map((action) => action.replace(/^android\.intent\.action\./, ''))
            .join(', ')}
        </small>
      )}
    </li>
  );
}
