import { CircleCheck, FolderOpen, Trash2, X } from 'lucide-react';
import { useEffect, useState } from 'react';
import { call } from '../api';
import { when } from '../format';
import { useApp } from '../store';
import type { Event, Page } from '../types';
import { CopyButton, Empty } from '../ui/common';

export function Errors() {
  const { events, reloadEvents, readEvents, fail, go } = useApp();
  const [query, setQuery] = useState('');
  const [warnings, setWarnings] = useState(true);
  useEffect(() => void reloadEvents(), [reloadEvents]);
  useEffect(() => readEvents(), [events, readEvents]);

  const needle = query.trim().toLowerCase();
  const shown = events.filter(
    (event) =>
      (warnings || event.level === 'erro') &&
      `${event.area} ${event.message} ${event.detail} ${event.sample}`
        .toLowerCase()
        .includes(needle),
  );
  const clear = async (event?: number) => {
    await call('clearEvents', { event }).catch(fail);
    await reloadEvents();
  };

  return (
    <div className="stack">
      <div className="toolbar">
        <input
          type="search"
          className="grow"
          value={query}
          placeholder="Filtrar erros"
          aria-label="Filtrar erros"
          onChange={(event) => setQuery(event.target.value)}
        />
        <label className="check">
          <input
            type="checkbox"
            checked={warnings}
            onChange={(event) => setWarnings(event.target.checked)}
          />
          Mostrar avisos
        </label>
        <button
          title="Ao passar de 2 MB, o arquivo é guardado na pasta de dados com a data no nome"
          onClick={() => void call('reveal', { kind: 'logs' }).catch(fail)}
        >
          <FolderOpen size={14} /> Abrir logs.txt
        </button>
        <button disabled={!events.length} onClick={() => void clear()}>
          <Trash2 size={14} /> Limpar tudo
        </button>
      </div>
      {shown.length ? (
        <div className="scroll narrow">
          {shown.map((event) => (
            <Row
              key={event.id}
              event={event}
              remove={() => void clear(event.id)}
              open={(page) => go({ page })}
            />
          ))}
        </div>
      ) : (
        <Empty
          icon={CircleCheck}
          title={events.length ? 'Nada com esse filtro' : 'Nenhum erro registrado'}
        >
          {!events.length && (
            <p>Se algo falhar, aqui aparecem o motivo, a saída completa e como resolver.</p>
          )}
        </Empty>
      )}
    </div>
  );
}

function Row({
  event,
  remove,
  open,
}: {
  event: Event;
  remove: () => void;
  open: (page: Page) => void;
}) {
  const full = [
    `[${event.area}] ${event.message}`,
    event.sample && `Amostra: ${event.sample}`,
    event.hint,
    event.detail,
  ]
    .filter(Boolean)
    .join('\n');
  return (
    <article className={`event ${event.level}`}>
      <header>
        <strong>{event.message}</strong>
        {event.count > 1 && <span className="muted">{event.count} vezes</span>}
        <span className="spacer" />
        <CopyButton text={full} label="Copiar erro completo" />
        <button className="icon" title="Remover" onClick={remove}>
          <X size={14} />
        </button>
      </header>
      <small className="muted">
        {[event.area, event.sample, when(event.time)].filter(Boolean).join(', ')}
      </small>
      {event.hint && <p>{event.hint}</p>}
      {event.page && event.page !== 'erros' && (
        <button onClick={() => open(event.page as Page)}>
          {event.page === 'configuracoes'
            ? 'Abrir Configurações'
            : event.page === 'tarefas'
              ? 'Ver tarefas'
              : 'Ir para Início'}
        </button>
      )}
      {event.detail && (
        <details>
          <summary>Detalhes técnicos</summary>
          <pre>{event.detail}</pre>
        </details>
      )}
    </article>
  );
}
