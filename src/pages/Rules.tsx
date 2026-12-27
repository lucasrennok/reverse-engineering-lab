import { FilePlus2, FlaskConical, FolderOpen, Save, ScrollText, Trash2, X } from 'lucide-react';
import { useCallback, useEffect, useRef, useState } from 'react';
import { call } from '../api';
import { useApp } from '../store';
import type { RuleFile, RuleMatch } from '../types';
import { Empty, Spinner } from '../ui/common';
import { build, GUIDE, insert, TEMPLATES } from '../yara';

type Check = { problem: { line: number; text: string } | null; rules: string[] };
type Draft = { file: string; name: string; text: string; saved: string };

const LINE = 20;
const EMPTY: Draft = { file: '', name: '', text: '', saved: '' };
/** Fica fora do componente: sair da página para olhar o código não pode apagar a regra. */
let kept: Draft = EMPTY;

export function Rules() {
  const { sample, snippets, setSnippets, fail, notify, ask, refresh } = useApp();
  const [files, setFiles] = useState<RuleFile[]>([]);
  const [draft, setDraftState] = useState<Draft>(kept);
  const [check, setCheck] = useState<Check | null>(null);
  const [hits, setHits] = useState<RuleMatch[] | null>(null);
  const [testing, setTesting] = useState(false);
  const [tab, setTab] = useState<'guia' | 'resultado'>('guia');
  const editor = useRef<HTMLTextAreaElement>(null);
  const [scroll, setScroll] = useState(0);
  const editing = !!(draft.file || draft.text);
  const dirty = draft.text !== draft.saved || draft.name !== draft.file;

  const setDraft = useCallback((next: Draft) => {
    kept = next;
    setDraftState(next);
  }, []);
  const reload = useCallback(() => call<RuleFile[]>('rules').then(setFiles, fail), [fail]);
  useEffect(() => void reload(), [reload]);

  useEffect(() => {
    if (!draft.text.trim()) {
      setCheck(null);
      return;
    }
    let active = true;
    const timer = window.setTimeout(() => {
      call<Check>('checkRule', { text: draft.text }).then((next) => active && setCheck(next), fail);
    }, 350);
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [draft.text, fail]);

  async function canLeave() {
    return (
      !dirty ||
      (await ask({
        title: 'Descartar as mudanças desta regra?',
        text: 'Ela tem alterações que ainda não foram salvas.',
        action: 'Descartar',
        danger: true,
      }))
    );
  }
  async function start(name: string, text: string) {
    if (!(await canLeave())) return false;
    setHits(null);
    let free = name;
    for (let number = 2; files.some((file) => file.name === free); number += 1)
      free = `${name} ${number}`;
    setDraft({ file: '', name: free, text, saved: '' });
    return true;
  }
  async function createFromSnippets() {
    if (!sample) return;
    // Nome de arquivo sem a extensão e sem símbolos que o Windows não aceita.
    const name = sample.name.replace(/\.[^.]*$/, '').replace(/[^\p{L}\p{N} _-]+/gu, ' ');
    if (await start(name.trim().slice(0, 50) || 'regra', build(sample, snippets))) setSnippets([]);
  }
  async function open(name: string) {
    if (name === draft.file || !(await canLeave())) return;
    try {
      const text = await call<string>('readRule', { name });
      setHits(null);
      setDraft({ file: name, name, text, saved: text });
    } catch (problem) {
      fail(problem);
    }
  }
  async function save() {
    const name = draft.name.trim();
    try {
      await call('saveRule', { name, text: draft.text, on: name !== draft.file });
      if (draft.file && draft.file !== name) await call('deleteRule', { name: draft.file });
      setDraft({ file: name, name, text: draft.text, saved: draft.text });
      notify('Regra salva. Ela roda sozinha em cada arquivo que você abrir.');
      await Promise.all([reload(), refresh()]);
    } catch (problem) {
      fail(problem);
    }
  }
  async function remove() {
    if (draft.file) {
      const yes = await ask({
        title: `Apagar ${draft.file}?`,
        text: 'O arquivo da regra é apagado e não dá para desfazer.',
        action: 'Apagar regra',
        danger: true,
      });
      if (!yes) return;
      try {
        await call('deleteRule', { name: draft.file });
      } catch (problem) {
        return fail(problem);
      }
    } else if (!(await canLeave())) return;
    setDraft(EMPTY);
    setHits(null);
    await Promise.all([reload(), refresh()]);
  }
  async function test() {
    setTesting(true);
    setTab('resultado');
    try {
      setHits(await call<RuleMatch[]>('testRule', { text: draft.text }));
    } catch (problem) {
      setHits(null);
      fail(problem);
    } finally {
      setTesting(false);
    }
  }
  function goToLine(line: number) {
    const element = editor.current;
    if (!element || !line) return;
    const lines = draft.text.split('\n');
    const from = lines.slice(0, line - 1).join('\n').length + (line > 1 ? 1 : 0);
    element.focus();
    element.setSelectionRange(from, from + (lines[line - 1]?.length ?? 0));
    element.scrollTop = Math.max(0, (line - 5) * LINE);
  }
  function type(text: string) {
    const element = editor.current;
    const [from, to] = element
      ? [element.selectionStart, element.selectionEnd]
      : [draft.text.length, draft.text.length];
    setDraft({ ...draft, text: draft.text.slice(0, from) + text + draft.text.slice(to) });
    window.requestAnimationFrame(() => {
      element?.focus();
      element?.setSelectionRange(from + text.length, from + text.length);
    });
  }

  const bad = check?.problem ?? null;
  const count = draft.text.split('\n').length;

  return (
    <div className="columns full">
      <aside className="side">
        <div className="toolbar">
          <select
            aria-label="Nova regra a partir de um modelo"
            value=""
            onChange={(event) => {
              const template = TEMPLATES[Number(event.target.value)];
              if (template) void start(template.name, template.text);
            }}
          >
            <option value="" disabled>
              Nova regra a partir de...
            </option>
            {TEMPLATES.map((template, index) => (
              <option key={template.name} value={index}>
                {template.name}
              </option>
            ))}
          </select>
        </div>
        <div className="rule-files">
          {files.map((file) => (
            <button
              key={file.name}
              className={file.name === draft.file ? 'active' : ''}
              title={
                file.problem
                  ? `Linha ${file.problem.line}: ${file.problem.text}`
                  : file.rules.join(', ')
              }
              onClick={() => void open(file.name)}
            >
              <span>{file.name}</span>
              {file.problem && <small className="bad">com erro</small>}
            </button>
          ))}
          {!files.length && <p className="muted small">As regras que você salvar aparecem aqui.</p>}
        </div>
        {snippets.length > 0 && (
          <div className="basket">
            <h3>Trechos separados</h3>
            <ul className="plain">
              {snippets.map((snippet, index) => (
                <li key={index}>
                  <button
                    className="chip mono"
                    title={`${snippet.text}\n\nClique para colocar na regra aberta`}
                    disabled={!editing}
                    onClick={() => setDraft({ ...draft, text: insert(draft.text, snippet) })}
                  >
                    {snippet.text.replace(/\s+/g, ' ').slice(0, 60)}
                  </button>
                  <button
                    className="icon"
                    title="Remover trecho"
                    onClick={() => setSnippets(snippets.filter((_, at) => at !== index))}
                  >
                    <X size={13} />
                  </button>
                </li>
              ))}
            </ul>
            {sample && (
              <button className="primary" onClick={() => void createFromSnippets()}>
                <FilePlus2 size={14} /> Criar regra com eles
              </button>
            )}
          </div>
        )}
        <footer>
          <button
            className="link"
            onClick={() => void call('reveal', { kind: 'regras' }).then(reload, fail)}
          >
            <FolderOpen size={13} /> Abrir pasta
          </button>
        </footer>
      </aside>

      <section className="center">
        {editing ? (
          <>
            <div className="toolbar function-head">
              <input
                value={draft.name}
                aria-label="Nome do arquivo"
                placeholder="Nome do arquivo"
                onChange={(event) => setDraft({ ...draft, name: event.target.value })}
              />
              <span className="spacer" />
              <button
                disabled={!sample || !!bad || testing || !draft.text.trim()}
                title={
                  sample ? `Procura em ${sample.name}, sem salvar` : 'Abra um arquivo para testar'
                }
                onClick={() => void test()}
              >
                {testing ? <Spinner /> : <FlaskConical size={14} />} Testar
              </button>
              <button
                className="primary"
                disabled={!dirty || !draft.name.trim()}
                onClick={() => void save()}
              >
                <Save size={14} /> Salvar
              </button>
              <button
                className="icon"
                title={draft.file ? 'Apagar regra' : 'Descartar'}
                onClick={() => void remove()}
              >
                <Trash2 size={15} />
              </button>
            </div>
            <div className="editor mono">
              <div className="gutter" aria-hidden="true">
                <div style={{ transform: `translateY(${-scroll}px)` }}>
                  {Array.from({ length: count }, (_, index) => (
                    <div key={index} className={bad?.line === index + 1 ? 'bad' : ''}>
                      {index + 1}
                    </div>
                  ))}
                </div>
              </div>
              <textarea
                ref={editor}
                value={draft.text}
                wrap="off"
                spellCheck={false}
                aria-label="Texto da regra"
                onScroll={(event) => setScroll(event.currentTarget.scrollTop)}
                onChange={(event) => setDraft({ ...draft, text: event.target.value })}
                onKeyDown={(event) => {
                  if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 's') {
                    event.preventDefault();
                    if (dirty && draft.name.trim()) void save();
                  } else if (event.key === 'Tab' && !event.shiftKey) {
                    event.preventDefault();
                    type('    ');
                  }
                }}
              />
            </div>
            <div className="toolbar actions-bar" role="status">
              {bad ? (
                <button className="link bad" onClick={() => goToLine(bad.line)}>
                  {bad.line ? `Linha ${bad.line}: ` : ''}
                  {bad.text}
                </button>
              ) : (
                <span className="muted">
                  {check ? `Sem erros: ${check.rules.join(', ')}` : 'Regra vazia'}
                </span>
              )}
            </div>
          </>
        ) : (
          <div className="scroll">
            <h2>Escrever regras YARA</h2>
            <p>
              Uma regra descreve como reconhecer um arquivo: textos, bytes ou estrutura. As que você
              salvar rodam sozinhas em tudo que abrir, e o resultado aparece no Resumo.
            </p>
            <p className="muted">
              Para usar algo que você achou, clique em <strong>Usar em regra</strong> nas páginas
              Textos, Código e Bytes. O app já troca por ?? os endereços que mudam entre versões.
            </p>
            <h2>Comece por um modelo</h2>
            <ul className="plain templates">
              {TEMPLATES.map((template) => (
                <li key={template.name}>
                  <button
                    className="link strong"
                    onClick={() => void start(template.name, template.text)}
                  >
                    {template.name}
                  </button>
                  <span className="muted">{template.when}</span>
                </li>
              ))}
            </ul>
          </div>
        )}
      </section>

      <aside className="side right wide">
        <div className="segmented" role="group" aria-label="Painel">
          <button aria-pressed={tab === 'guia'} onClick={() => setTab('guia')}>
            Guia
          </button>
          <button aria-pressed={tab === 'resultado'} onClick={() => setTab('resultado')}>
            Resultado
          </button>
        </div>
        {tab === 'guia' ? (
          <>
            {GUIDE.map((item) => (
              <div key={item.title}>
                <h3>{item.title}</h3>
                <p className="small muted">{item.text}</p>
                <button
                  className="sample-code mono"
                  title={editing ? 'Clique para colocar no cursor' : 'Abra uma regra para usar'}
                  disabled={!editing}
                  onClick={() => type(item.code)}
                >
                  {item.code.trim()}
                </button>
              </div>
            ))}
            <h3>Antes de confiar em uma regra</h3>
            <p className="small muted">
              Teste em arquivos que ela deve achar e em programas comuns que ela não pode achar. Uma
              regra que bate em tudo não identifica nada.
            </p>
          </>
        ) : testing ? (
          <Spinner />
        ) : hits === null ? (
          <Empty icon={ScrollText} title="Ainda não testada">
            <p>
              {sample
                ? `Clique em Testar para procurar em ${sample.name}.`
                : 'Abra um arquivo para testar a regra nele.'}
            </p>
          </Empty>
        ) : hits.length ? (
          hits.map((match, index) => <Match key={index} match={match} />)
        ) : (
          <Empty icon={ScrollText} title="Não bateu neste arquivo">
            <p>Veja se o texto existe na página Textos e se ele é UTF-16, que precisa de wide.</p>
          </Empty>
        )}
      </aside>
    </div>
  );
}

/** Resultado de uma regra, com cada ocorrência clicável. */
export function Match({ match }: { match: RuleMatch }) {
  const { go } = useApp();
  return (
    <div className="match">
      <h3>
        {match.rule} {match.place && <small className="muted">em {match.place}</small>}
      </h3>
      {match.meta
        .filter(([, value]) => value)
        .map(([name, value]) => (
          <p key={name} className="small breakable">
            <span className="muted">{name}:</span> {value}
          </p>
        ))}
      <ul className="links">
        {match.hits.map((hit, index) => (
          <li key={index}>
            <button
              title={match.place ? 'Procurar nos textos' : `Posição 0x${hit.offset.toString(16)}`}
              onClick={() =>
                go(
                  match.place
                    ? { page: 'textos', query: hit.preview }
                    : { page: 'bytes', offset: hit.offset, len: hit.len },
                )
              }
            >
              <span className="name">{hit.preview}</span>
              <span className="muted">{hit.name}</span>
            </button>
          </li>
        ))}
      </ul>
      {!match.hits.length && (
        <p className="muted small">Bateu pela estrutura do arquivo, sem trechos.</p>
      )}
    </div>
  );
}
