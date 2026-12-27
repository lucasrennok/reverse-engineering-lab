import { ArrowDown, Save, ScrollText, Undo2 } from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState, type KeyboardEvent } from 'react';
import { call, pickSave } from '../api';
import { hex, plural } from '../format';
import { useApp, useLoad } from '../store';

const ROW = 16;
const HEIGHT = 22;
/** O navegador limita a altura de um elemento; acima disso a rolagem passa a ser proporcional. */
const MAX_HEIGHT = 8_000_000;

type Chunk = {
  offset: number;
  total: number;
  hex: string;
  changed: number[];
  address: string | null;
};
type Hit = { offset: number; len: number; wrapped: boolean } | null;

export function Bytes() {
  const { sample, place, setFocus, fail, notify, refresh, goAddress, ask, addSnippet } = useApp();
  const total = sample?.size ?? 0;
  const [cursor, setCursor] = useState(place.offset ?? 0);
  const [selection, setSelection] = useState(1);
  const [query, setQuery] = useState('');
  const [target, setTarget] = useState('');
  const [first, setFirst] = useState(0);
  const [visible, setVisible] = useState(30);
  const [typed, setTyped] = useState('');
  const box = useRef<HTMLDivElement>(null);

  const rowCount = Math.ceil(total / ROW);
  const height = Math.min(rowCount * HEIGHT, MAX_HEIGHT);
  const lastFirst = Math.max(0, rowCount - visible + 1);
  const start = Math.max(0, first - 40) * ROW;
  const { data } = useLoad<Chunk>('hex', { offset: start, len: (visible + 80) * ROW });

  const show = useCallback(
    (offset: number) => {
      const element = box.current;
      if (!element) return;
      const row = Math.floor(offset / ROW);
      const from = Math.max(0, Math.min(lastFirst, row - Math.floor(visible / 3)));
      const range = height - element.clientHeight;
      element.scrollTop = lastFirst ? (from / lastFirst) * range : 0;
      setFirst(from);
    },
    [height, lastFirst, visible],
  );

  useEffect(() => {
    const element = box.current;
    if (element) setVisible(Math.max(5, Math.ceil(element.clientHeight / HEIGHT)));
  }, []);
  // Reposicionar só quando o destino muda; redimensionar a janela não pode tirar a pessoa do lugar.
  const showRef = useRef(show);
  showRef.current = show;
  useEffect(() => {
    if (place.offset === undefined) return;
    setCursor(place.offset);
    setSelection(place.len ?? 1);
    showRef.current(place.offset);
  }, [place]);
  useEffect(() => {
    setFocus(cursor);
    return () => setFocus(null);
  }, [cursor, setFocus]);
  useEffect(() => setTyped(''), [cursor]);

  const changed = useMemo(() => new Set(data?.changed), [data]);
  const byteAt = (offset: number) => {
    const at = data ? (offset - data.offset) * 2 : -1;
    return data && at >= 0 && at < data.hex.length ? data.hex.slice(at, at + 2) : '';
  };

  async function patch(command: string, args: object) {
    try {
      await call(command, args);
      await refresh();
    } catch (problem) {
      fail(problem);
    }
  }

  async function find(from: number) {
    if (!query.trim()) return;
    try {
      const hit = await call<Hit>('findBytes', { query, from });
      if (!hit) return fail({ area: 'Bytes', message: 'Nada encontrado' });
      if (hit.wrapped) notify('Chegou ao fim e continuou do começo');
      setCursor(hit.offset);
      setSelection(hit.len);
      show(hit.offset);
    } catch (problem) {
      fail(problem);
    }
  }

  function jump() {
    const text = target.trim();
    if (!text) return;
    const offset = parseInt(text.replace(/^0x/i, ''), 16);
    if (!/^(0x)?[0-9a-f]+$/i.test(text))
      return fail({ area: 'Bytes', message: 'Digite uma posição em hexadecimal' });
    if (offset < total) {
      setCursor(offset);
      setSelection(1);
      show(offset);
    } else void goAddress(text);
  }

  async function save() {
    const name = sample!.name.replace(/(\.[^.]*)?$/, '-alterado$1');
    try {
      const path = await pickSave('Salvar cópia alterada', name);
      if (path) notify(`Cópia salva em ${await call<string>('exportPatched', { path })}`);
    } catch (problem) {
      fail(problem);
    }
  }

  async function undoAll() {
    const yes = await ask({
      title: 'Desfazer todas as alterações?',
      text: 'O app volta a mostrar o arquivo como ele é. Cópias já salvas não mudam.',
      action: 'Desfazer todas',
      danger: true,
    });
    if (yes) await patch('undoPatches', { offset: 0, len: 0 });
  }

  function keys(event: KeyboardEvent) {
    const moves: Record<string, number> = {
      ArrowLeft: -1,
      ArrowRight: 1,
      ArrowUp: -ROW,
      ArrowDown: ROW,
      PageUp: -ROW * (visible - 2),
      PageDown: ROW * (visible - 2),
    };
    if (event.key in moves && !event.altKey) {
      event.preventDefault();
      const next = Math.max(0, Math.min(total - 1, cursor + moves[event.key]));
      setCursor(next);
      setSelection(1);
      const row = Math.floor(next / ROW);
      if (row < first || row > first + visible - 3) show(next);
    } else if (/^[0-9a-f]$/i.test(event.key) && !event.ctrlKey && !event.metaKey) {
      event.preventDefault();
      if (!typed) return setTyped(event.key);
      const value = typed + event.key;
      setTyped('');
      void patch('patchBytes', { offset: cursor, hex: value }).then(() =>
        setCursor((at) => (at === cursor ? Math.min(total - 1, at + 1) : at)),
      );
      setSelection(1);
    } else if (event.key === 'Escape') setTyped('');
  }

  const rowsShown = Array.from(
    { length: Math.min(visible + 1, rowCount - first) },
    (_, i) => first + i,
  );
  const selected = Array.from({ length: Math.min(selection, 8) }, (_, i) => byteAt(cursor + i));
  const numbers = Array.from({ length: 8 }, (_, i) => parseInt(byteAt(cursor + i) || '0', 16));
  const view = new DataView(new Uint8Array(numbers).buffer);

  return (
    <div className="stack">
      <div className="toolbar wrap">
        <input
          type="search"
          className="grow"
          value={query}
          aria-label="Buscar bytes"
          placeholder={'Buscar bytes (4d 5a 90) ou um texto ("senha")'}
          onChange={(event) => setQuery(event.target.value)}
          onKeyDown={(event) => event.key === 'Enter' && void find(cursor + 1)}
        />
        <button onClick={() => void find(cursor + 1)}>
          <ArrowDown size={14} /> Próximo
        </button>
        <input
          className="short mono"
          value={target}
          aria-label="Ir para posição ou endereço"
          placeholder="Ir para 0x..."
          onChange={(event) => setTarget(event.target.value)}
          onKeyDown={(event) => event.key === 'Enter' && jump()}
        />
        {!!sample?.patches && (
          <>
            <button onClick={() => void undoAll()}>
              <Undo2 size={14} /> Desfazer {plural(sample.patches, 'byte', 'bytes')}
            </button>
            <button className="primary" onClick={() => void save()}>
              <Save size={14} /> Salvar cópia alterada
            </button>
          </>
        )}
      </div>
      <div className="columns">
        <div
          className="hex mono"
          ref={box}
          tabIndex={0}
          role="grid"
          aria-label="Bytes do arquivo"
          onKeyDown={keys}
          onScroll={(event) => {
            const element = event.currentTarget;
            const range = height - element.clientHeight;
            setFirst(range > 0 ? Math.round((element.scrollTop / range) * lastFirst) : 0);
            setVisible(Math.max(5, Math.ceil(element.clientHeight / HEIGHT)));
          }}
        >
          <div style={{ height }}>
            <div className="hex-rows">
              {rowsShown.map((row) => {
                const offsets = Array.from({ length: ROW }, (_, i) => row * ROW + i).filter(
                  (at) => at < total,
                );
                const mark = (at: number) =>
                  `${at >= cursor && at < cursor + selection ? 'sel' : ''} ${changed.has(at) ? 'changed' : ''}`;
                const pick = (at: number) => {
                  setCursor(at);
                  setSelection(1);
                };
                return (
                  <div key={row} className="hex-row" style={{ height: HEIGHT }} role="row">
                    <span className="at">{hex(row * ROW)}</span>
                    <span className="cells">
                      {offsets.map((at) => {
                        const value = byteAt(at);
                        return (
                          <span
                            key={at}
                            className={`${mark(at)} ${value === '00' ? 'zero' : ''}`}
                            onMouseDown={() => pick(at)}
                          >
                            {at === cursor && typed ? `${typed}_` : value || '··'}
                          </span>
                        );
                      })}
                    </span>
                    <span className="chars">
                      {offsets.map((at) => {
                        const code = parseInt(byteAt(at) || '0', 16);
                        return (
                          <span key={at} className={mark(at)} onMouseDown={() => pick(at)}>
                            {code >= 32 && code < 127 ? String.fromCharCode(code) : '.'}
                          </span>
                        );
                      })}
                    </span>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
        <aside className="side right">
          <h3>No cursor</h3>
          <dl className="mini">
            <dt>Posição</dt>
            <dd className="mono">0x{cursor.toString(16)}</dd>
            <CursorAddress offset={cursor} />
            <dt>Bytes</dt>
            <dd className="mono breakable">{selected.join(' ')}</dd>
            <dt>8 bits</dt>
            <dd className="mono">{view.getUint8(0)}</dd>
            <dt>16 bits</dt>
            <dd className="mono">{view.getUint16(0, true)}</dd>
            <dt>32 bits</dt>
            <dd className="mono">{view.getUint32(0, true)}</dd>
            <dt>64 bits</dt>
            <dd className="mono breakable">{view.getBigUint64(0, true).toString()}</dd>
          </dl>
          <p className="muted small">
            Números em little-endian. Para alterar, clique em um byte e digite o novo valor em
            hexadecimal. O arquivo original nunca é modificado: use Salvar cópia alterada.
          </p>
          <button
            title="Usa os bytes destacados ou, se for um só, os 16 a partir do cursor"
            onClick={() =>
              void addSnippet({
                kind: 'bytes',
                offset: cursor,
                len: selection > 1 ? selection : 16,
              })
            }
          >
            <ScrollText size={14} /> Usar em regra
          </button>
          {changed.has(cursor) && (
            <button onClick={() => void patch('undoPatches', { offset: cursor, len: 1 })}>
              <Undo2 size={14} /> Desfazer este byte
            </button>
          )}
        </aside>
      </div>
    </div>
  );
}

function CursorAddress({ offset }: { offset: number }) {
  const { sample, goAddress } = useApp();
  const { data } = useLoad<Chunk>(sample?.sections.length ? 'hex' : null, { offset, len: 1 }, 120);
  if (!data?.address) return null;
  return (
    <>
      <dt>Endereço</dt>
      <dd>
        <button
          className="link mono"
          title="Ver a função ou o texto"
          onClick={() => void goAddress(data.address!)}
        >
          {data.address}
        </button>
      </dd>
    </>
  );
}
