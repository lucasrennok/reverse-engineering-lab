import { FolderSearch, RefreshCw, Square, TriangleAlert } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import { call } from '../api';
import { bytes, count, plural } from '../format';
import { useApp } from '../store';
import type { FolderRow, FolderScan } from '../types';
import { Empty, Spinner } from '../ui/common';
import { VirtualList } from '../ui/VirtualList';
import { LEVELS } from './Summary';

type Show = '' | 'regra' | 'sem' | 'alto' | 'problema';

/** Fica fora do componente: abrir um arquivo da lista não pode perder o resultado. */
let kept: { job: number; scan: FolderScan | null } = { job: 0, scan: null };

const high = (row: FolderRow) => row.findings.filter(([level]) => level === 'alto').length;
const matched = (row: FolderRow) => [...new Set(row.yara.map((match) => match.rule))];
const program = (row: FolderRow) => !!row.kind && row.kind !== 'raw' && row.kind !== 'zip';

/** Uma pasta inteira: o que é cada arquivo, os sinais dele e as regras YARA que bateram. */
export function Batch() {
  const { jobs, scanFolder, openSample, go, fail } = useApp();
  const [scan, setScan] = useState(kept.scan);
  const [query, setQuery] = useState('');
  const [rule, setRule] = useState('');
  const [show, setShow] = useState<Show>('');
  const [programs, setPrograms] = useState(false);
  const [chosen, setChosen] = useState<string | null>(null);
  const job = jobs.find((item) => item.tool === 'pasta');
  const running = job?.state === 'rodando';

  useEffect(() => {
    if (!job) return;
    let active = true;
    const before = kept.job === job.id ? (kept.scan?.rows ?? []) : [];
    call<FolderScan>('folderRows', { index: before.length }).then((next) => {
      if (!active) return;
      kept = { job: job.id, scan: { ...next, rows: [...before, ...next.rows] } };
      setScan(kept.scan);
    }, fail);
    return () => {
      active = false;
    };
  }, [job, fail]);

  const totals = useMemo(() => {
    const map = new Map<string, number>();
    for (const row of scan?.rows ?? [])
      for (const name of matched(row)) map.set(name, (map.get(name) ?? 0) + 1);
    return map;
  }, [scan]);
  const rows = useMemo(() => {
    const needle = query.trim().toLowerCase();
    const keep: Record<Show, (row: FolderRow) => boolean> = {
      '': () => true,
      regra: (row) => row.yara.length > 0,
      sem: (row) => !row.yara.length,
      alto: (row) => high(row) > 0,
      problema: (row) => !!row.error,
    };
    return (scan?.rows ?? [])
      .filter(
        (row) =>
          row.name.toLowerCase().includes(needle) &&
          keep[show](row) &&
          (!programs || program(row)) &&
          (!rule || row.yara.some((match) => match.rule === rule)),
      )
      .sort(
        (a, b) =>
          matched(b).length - matched(a).length ||
          high(b) - high(a) ||
          a.name.localeCompare(b.name),
      );
  }, [scan, query, show, programs, rule]);
  const detail = rows.find((row) => row.path === chosen);

  if (!scan) {
    return (
      <Empty icon={FolderSearch} title="Analise uma pasta inteira de uma vez">
        <p>
          O app identifica cada arquivo, procura sinais e passa as suas regras YARA em todos. Serve
          para achar o que vale abrir primeiro e para ver se uma regra bate em arquivos que não
          devia. Nada é executado.
        </p>
        <button className="primary" disabled={running} onClick={() => void scanFolder()}>
          {running && <Spinner />} Escolher pasta
        </button>
      </Empty>
    );
  }
  return (
    <div className="stack">
      <div className="toolbar">
        <strong className="value" title={scan.folder}>
          {scan.folder}
        </strong>
        <span className="muted nowrap">
          {running
            ? `${count(scan.done)} de ${count(scan.total)} arquivos`
            : plural(scan.done, 'arquivo', 'arquivos')}
        </span>
        <span className="spacer" />
        {running ? (
          <button onClick={() => void call('cancelJob', { job: job.id }).catch(fail)}>
            <Square size={13} /> Cancelar
          </button>
        ) : (
          <>
            <button
              title="Use depois de mudar uma regra"
              onClick={() => void scanFolder(scan.folder)}
            >
              <RefreshCw size={14} /> Analisar de novo
            </button>
            <button onClick={() => void scanFolder()}>
              <FolderSearch size={14} /> Outra pasta
            </button>
          </>
        )}
      </div>
      {running && <progress max={scan.total} value={scan.done} aria-label="Andamento" />}
      {scan.problems.length > 0 && (
        <div className="notice">
          <TriangleAlert size={17} />
          <p>Regras que não rodaram: {scan.problems.join('; ')}.</p>
          <button onClick={() => go({ page: 'regras' })}>Corrigir</button>
        </div>
      )}
      {scan.cut && (
        <div className="notice">
          <TriangleAlert size={17} />
          <p>
            A pasta tem mais de {count(scan.total)} arquivos. Só os primeiros entraram; escolha uma
            subpasta para ver o resto.
          </p>
        </div>
      )}
      <div className="toolbar wrap">
        <input
          type="search"
          value={query}
          placeholder="Filtrar por nome"
          aria-label="Filtrar por nome"
          onChange={(event) => setQuery(event.target.value)}
        />
        <select
          aria-label="Mostrar"
          value={show}
          onChange={(event) => setShow(event.target.value as Show)}
        >
          <option value="">Todos</option>
          <option value="regra">Com regra</option>
          <option value="sem">Sem regra</option>
          <option value="alto">Com sinal alto</option>
          <option value="problema">Com problema</option>
        </select>
        <label className="check">
          <input
            type="checkbox"
            checked={programs}
            onChange={(event) => setPrograms(event.target.checked)}
          />
          Só programas
        </label>
        {scan.rules.map((name) => (
          <button
            key={name}
            className={`chip ${rule === name ? 'active' : ''}`}
            aria-pressed={rule === name}
            title="Mostrar só os arquivos em que esta regra bateu"
            onClick={() => setRule(rule === name ? '' : name)}
          >
            {name} <small>{count(totals.get(name) ?? 0)}</small>
          </button>
        ))}
        {!scan.rules.length && (
          <span className="muted small">
            Você ainda não tem regras.{' '}
            <button className="link" onClick={() => go({ page: 'regras' })}>
              Criar uma
            </button>
          </span>
        )}
      </div>
      <div className="columns">
        <section className="center">
          {rows.length ? (
            <VirtualList
              items={rows}
              rowHeight={30}
              selected={detail ? rows.indexOf(detail) : -1}
              label="Arquivos da pasta"
              onSelect={(at) => setChosen(rows[at].path)}
              onOpen={(at) => void openSample('open', { path: rows[at].path }, rows[at].name)}
              render={(row) => (
                <div className="batch-row">
                  <span className="mono value" title={row.name}>
                    {row.name}
                  </span>
                  <span className="muted value">{row.kindLabel}</span>
                  <span className={high(row) ? 'bad' : 'muted'}>
                    {row.error
                      ? 'Problema'
                      : high(row)
                        ? plural(high(row), 'sinal alto', 'sinais altos')
                        : row.findings.length
                          ? plural(row.findings.length, 'sinal', 'sinais')
                          : ''}
                  </span>
                  <span className="value warn" title={matched(row).join(', ')}>
                    {matched(row).join(', ')}
                  </span>
                </div>
              )}
            />
          ) : (
            <Empty
              icon={FolderSearch}
              title={scan.rows.length ? 'Nada com esse filtro' : 'Lendo os arquivos'}
            />
          )}
        </section>
        {detail && (
          <aside className="side right">
            <h3 className="breakable">{detail.name}</h3>
            <p className="muted small">
              {[detail.kindLabel, bytes(detail.size)].filter(Boolean).join(', ')}
            </p>
            <button
              className="primary"
              onClick={() => void openSample('open', { path: detail.path }, detail.name)}
            >
              Abrir para análise
            </button>
            {detail.error && <p className="warn">{detail.error}</p>}
            {detail.yara.length > 0 && <h3>Regras que bateram</h3>}
            {detail.yara.map((match, index) => (
              <div key={index}>
                <strong>{match.rule}</strong>
                {match.place && <small className="muted"> em {match.place}</small>}
                <ul className="plain small">
                  {match.hits.map((hit, at) => (
                    <li key={at} className="mono breakable">
                      {hit.preview}
                    </li>
                  ))}
                </ul>
              </div>
            ))}
            {detail.findings.length > 0 && <h3>Sinais</h3>}
            <ul className="plain">
              {detail.findings.map(([level, title]) => (
                <li key={title}>
                  {title} <small className="muted">{LEVELS[level]}</small>
                </li>
              ))}
            </ul>
          </aside>
        )}
      </div>
    </div>
  );
}
