import {
  ChevronDown,
  ChevronRight,
  File,
  FileCode2,
  FolderOpen,
  Hammer,
  PencilLine,
  Save,
  Undo2,
} from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import { call, pickSave } from '../api';
import { plural } from '../format';
import { useApp, useKept, useLoad } from '../store';
import { parents, rows } from '../tree';
import type { Place } from '../types';
import { CodeText } from '../ui/CodeText';
import { Editor } from '../ui/Editor';
import { CopyPrompt, Empty, Spinner } from '../ui/common';
import { VirtualList } from '../ui/VirtualList';

/** Edições ainda não salvas, por amostra e arquivo. */
const drafts = new Map<string, string>();

type Match = { path: string; line: number; text: string };

/** Navega pela pasta que uma ferramenta gerou, com filtro por nome e busca no conteúdo. */
export function Folder({ tool, place }: { tool: string; place: Place }) {
  const { sample, go, fail, notify, run, runningJob, openSample, refresh, ask } = useApp();
  const editable = tool === 'apktool';
  const draftKey = `${sample?.sha256}/${place.path ?? ''}`;
  const [draft, setDraftState] = useState<string | null>(null);
  const { data: files } = useLoad<string[]>('files', { tool });
  const [query, setQuery] = useKept(`${tool}.filtro`, '');
  const [inside, setInside] = useKept(`${tool}.conteudo`, false);
  const { data: matches, loading } = useLoad<Match[]>(
    inside && query.trim().length > 1 ? 'grep' : null,
    { tool, query },
    300,
  );
  const [open, setOpen] = useState<ReadonlySet<string>>(new Set());
  // No Python, começa pelo que o autor escreveu.
  const first = tool === 'python' ? files?.find((item) => item.startsWith('programa/')) : undefined;
  const path = (place.tool === tool ? place.path : undefined) ?? first;
  const { data: file, loading: reading } = useLoad<{
    path: string;
    text: string;
    truncated: boolean;
  }>(path ? 'file' : null, { tool, path });

  useEffect(() => {
    if (path) setOpen((current) => new Set([...current, ...parents(path)]));
  }, [path]);

  // Sair do arquivo no meio de uma edição não perde o que foi digitado.
  useEffect(
    () => setDraftState(editable ? (drafts.get(draftKey) ?? null) : null),
    [draftKey, editable],
  );
  function setDraft(text: string | null) {
    if (text === null) drafts.delete(draftKey);
    else drafts.set(draftKey, text);
    setDraftState(text);
  }
  async function save() {
    try {
      await call('saveFile', { path, text: draft });
      setDraft(null);
      await refresh();
      notify('Arquivo salvo. Use Remontar APK quando terminar as edições.');
    } catch (problem) {
      fail(problem);
    }
  }
  async function undo() {
    const yes = await ask({
      title: 'Voltar este arquivo ao original?',
      text: `As suas edições em ${path} serão descartadas.`,
      action: 'Voltar ao original',
      danger: true,
    });
    if (!yes) return;
    try {
      await call('undoFile', { path });
      setDraft(null);
      await refresh();
    } catch (problem) {
      fail(problem);
    }
  }
  async function saveApk() {
    try {
      const name = sample!.name.replace(/(\.apk)?$/i, '-modificado.apk');
      const target = await pickSave('Salvar APK modificado', name);
      if (target) notify(`APK salvo em ${await call<string>('exportRebuilt', { path: target })}`);
    } catch (problem) {
      fail(problem);
    }
  }
  const edits = new Set(editable ? sample?.edits : []);
  const building = runningJob('remontar');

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
                <span className={edits.has(row.key) ? 'edited' : ''}>{row.name}</span>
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
        {editable && (
          <div className="basket">
            <h3>Modificar o APK</h3>
            {edits.size ? (
              <ul className="links">
                {[...edits].map((item) => (
                  <li key={item}>
                    <button title={item} onClick={() => go({ page: 'codigo', tool, path: item })}>
                      <span className="name edited">{item.split('/').pop()}</span>
                    </button>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="muted small">Abra um Smali ou um XML e clique em Editar.</p>
            )}
            <div className="next">
              <button
                className={sample?.rebuilt === 'pronto' ? '' : 'primary'}
                disabled={!!building}
                title="Junta os arquivos em um APK novo e assina com uma chave de teste"
                onClick={() => void run('remontar')}
              >
                {building ? <Spinner /> : <Hammer size={14} />}{' '}
                {building ? 'Remontando' : 'Remontar APK'}
              </button>
              {sample?.rebuilt === 'pronto' && !building && (
                <button className="primary" onClick={() => void saveApk()}>
                  <Save size={14} /> Salvar APK
                </button>
              )}
            </div>
            {sample?.rebuilt === 'velho' && (
              <p className="warn small">
                Há edições depois da última montagem. Remonte para incluí-las.
              </p>
            )}
            {sample?.rebuilt === 'pronto' && (
              <p className="muted small">
                Desinstale o app original antes: a assinatura é outra, e o Android não deixa
                instalar por cima.
              </p>
            )}
          </div>
        )}
      </aside>
      <section className="center">
        {path && (
          <div className="toolbar">
            <span className="mono breakable">{path}</span>
            <span className="spacer" />
            {editable && draft !== null && (
              <>
                <button className="primary" onClick={() => void save()}>
                  <Save size={14} /> Salvar
                </button>
                <button onClick={() => setDraft(null)}>Cancelar</button>
              </>
            )}
            {editable && draft === null && file?.path === path && !file?.truncated && (
              <button onClick={() => setDraft(file!.text)}>
                <PencilLine size={14} /> Editar
              </button>
            )}
            {draft === null && path && edits.has(path) && (
              <button onClick={() => void undo()}>
                <Undo2 size={14} /> Voltar ao original
              </button>
            )}
            {path.endsWith('.pyasm') && (
              <CopyPrompt path={path} label="Copiar para a IA reescrever em Python" />
            )}
            <button
              onClick={() =>
                void openSample('openOutput', { tool, path }, path.split('/').pop() ?? path)
              }
            >
              Abrir como amostra
            </button>
          </div>
        )}
        {draft !== null && path ? (
          <Editor
            key={path}
            value={draft}
            label={`Editar ${path}`}
            startLine={place.line}
            onChange={setDraft}
            onSave={() => void save()}
          />
        ) : file && file.path === path ? (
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
