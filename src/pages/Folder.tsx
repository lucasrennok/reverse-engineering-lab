import { ChevronDown, ChevronRight, File, FileCode2, FolderOpen, Hammer } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import { call } from '../api';
import { plural } from '../format';
import { useApp, useLoad } from '../store';
import { parents, rows } from '../tree';
import type { Place } from '../types';
import { CodeText } from '../ui/CodeText';
import { Empty, Spinner } from '../ui/common';
import { VirtualList } from '../ui/VirtualList';

type Match = { path: string; line: number; text: string };

/** Navega pela pasta que uma ferramenta gerou, com filtro por nome e busca no conteúdo. */
export function Folder({ tool, place }: { tool: string; place: Place }) {
  const { go, fail, run, runningJob, openSample } = useApp();
  const { data: files } = useLoad<string[]>('files', { tool });
  const [query, setQuery] = useState('');
  const [inside, setInside] = useState(false);
  const { data: matches, loading } = useLoad<Match[]>(
    inside && query.trim().length > 1 ? 'grep' : null,
    { tool, query },
    300,
  );
  const [open, setOpen] = useState<ReadonlySet<string>>(new Set());
  const path = place.tool === tool ? place.path : undefined;
  const { data: file, loading: reading } = useLoad<{
    path: string;
    text: string;
    truncated: boolean;
  }>(path ? 'file' : null, { tool, path });

  useEffect(() => {
    if (path) setOpen((current) => new Set([...current, ...parents(path)]));
  }, [path]);

  const filter = inside ? '' : query.trim().toLowerCase();
  const tree = useMemo(() => {
    const list = files ?? [];
    if (!filter) return rows(list, open);
    return list
      .filter((item) => item.toLowerCase().includes(filter))
      .slice(0, 5000)
      .map((item) => ({ key: item, name: item, depth: 0, folder: false, open: false }));
  }, [files, filter, open]);
  const selected = tree.findIndex((row) => row.key === path);

  function toggle(key: string) {
    setOpen((current) => {
      const next = new Set(current);
      if (!next.delete(key)) next.add(key);
      return next;
    });
  }

  return (
    <div className="columns">
      <aside className="side wide">
        <div className="toolbar">
          <input
            type="search"
            value={query}
            placeholder={inside ? 'Buscar no conteúdo' : 'Filtrar arquivos pelo nome'}
            aria-label="Buscar arquivos"
            onChange={(event) => setQuery(event.target.value)}
          />
          <label className="check">
            <input
              type="checkbox"
              checked={inside}
              onChange={(event) => setInside(event.target.checked)}
            />
            No conteúdo
          </label>
        </div>
        {inside && query.trim().length > 1 ? (
          <VirtualList
            items={matches ?? []}
            rowHeight={42}
            label="Resultados"
            onSelect={(index) => {
              const match = matches![index];
              go({ page: 'codigo', tool, path: match.path, line: match.line });
            }}
            render={(match) => (
              <div className="fn" title={match.path}>
                <span className="mono name">{match.text}</span>
                <small>
                  {match.path.split('/').pop()}:{match.line}
                </small>
              </div>
            )}
          />
        ) : (
          <VirtualList
            items={tree}
            rowHeight={26}
            selected={selected}
            label="Arquivos"
            onSelect={(index) => {
              const row = tree[index];
              if (row.folder) toggle(row.key);
              else go({ page: 'codigo', tool, path: row.key });
            }}
            render={(row) => (
              <div className="tree" style={{ paddingLeft: 8 + row.depth * 14 }} title={row.key}>
                {row.folder ? (
                  row.open ? (
                    <ChevronDown size={14} />
                  ) : (
                    <ChevronRight size={14} />
                  )
                ) : (
                  <File size={13} />
                )}
                <span>{row.name}</span>
              </div>
            )}
          />
        )}
        <footer className="muted small">
          {loading || !files ? (
            <Spinner />
          ) : inside && matches && query.trim().length > 1 ? (
            plural(matches.length, 'resultado', 'resultados')
          ) : (
            plural(files.length, 'arquivo', 'arquivos')
          )}
          <span className="spacer" />
          <button className="link" onClick={() => void call('reveal', { kind: tool }).catch(fail)}>
            <FolderOpen size={13} /> Abrir pasta
          </button>
        </footer>
        {tool === 'apktool' && (
          <div className="toolbar">
            <button
              disabled={!!runningJob('remontar')}
              title="Junta de novo os arquivos desta pasta, com as edições que você fez, em remontado.apk"
              onClick={() => void run('remontar')}
            >
              <Hammer size={14} /> Remontar APK
            </button>
            <button onClick={() => void call('reveal', { kind: 'amostra' }).catch(fail)}>
              Ver resultado
            </button>
          </div>
        )}
      </aside>
      <section className="center">
        {path && (
          <div className="toolbar">
            <span className="mono breakable">{path}</span>
            <span className="spacer" />
            <button
              onClick={() =>
                void openSample('openOutput', { tool, path }, path.split('/').pop() ?? path)
              }
            >
              Abrir como amostra
            </button>
          </div>
        )}
        {file && file.path === path ? (
          <>
            {file.truncated && (
              <p className="muted small pad">Arquivo grande: só os primeiros 3 MB aparecem.</p>
            )}
            <CodeText key={file.path} code={file.text} path={file.path} line={place.line} />
          </>
        ) : (
          <Empty
            icon={FileCode2}
            title={
              path
                ? reading
                  ? 'Abrindo'
                  : 'Não foi possível mostrar como texto'
                : 'Escolha um arquivo'
            }
          />
        )}
      </section>
    </div>
  );
}
