import { Download } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import { call, pickSave } from '../api';
import { useApp, useLoad } from '../store';
import { Spinner } from '../ui/common';

const FORMATS = [
  ['html', 'HTML'],
  ['md', 'Markdown'],
  ['json', 'JSON'],
] as const;

export function Report() {
  const { sample, fail, notify } = useApp();
  const [notes, setNotes] = useState(sample?.notes ?? '');
  const [state, setState] = useState<'salvo' | 'salvando'>('salvo');
  const [version, setVersion] = useState(0);
  const { data: preview } = useLoad<string>('report', { format: 'html', from: version });
  const pending = useRef<number | undefined>(undefined);
  const latest = useRef(notes);
  const sha256 = sample?.sha256;

  // `summary` traz as anotações salvas; a página pode ter ficado aberta antes disso.
  useEffect(() => {
    void call<{ notes: string } | null>('summary').then((saved) => {
      if (saved && pending.current === undefined) setNotes((latest.current = saved.notes));
    }, fail);
    return () => {
      if (pending.current === undefined) return;
      window.clearTimeout(pending.current);
      void call('notes', { text: latest.current }).catch(fail);
    };
  }, [sha256, fail]);

  function write(text: string) {
    setNotes(text);
    latest.current = text;
    setState('salvando');
    window.clearTimeout(pending.current);
    pending.current = window.setTimeout(() => {
      pending.current = undefined;
      call('notes', { text }).then(() => {
        setState('salvo');
        setVersion((value) => value + 1);
      }, fail);
    }, 500);
  }

  async function save(format: string) {
    try {
      const path = await pickSave('Salvar relatório', `${sample!.name}-analise.${format}`);
      if (path) notify(`Relatório salvo em ${await call<string>('report', { format, path })}`);
    } catch (problem) {
      fail(problem);
    }
  }

  return (
    <div className="report">
      <section>
        <h2>Suas anotações</h2>
        <textarea
          value={notes}
          aria-label="Suas anotações"
          placeholder="O que o programa faz? Como você descobriu? O que falta conferir?"
          onChange={(event) => write(event.target.value)}
        />
        <p className="muted small">{state === 'salvo' ? 'Salvo' : 'Salvando'}</p>
        <h2>Exportar</h2>
        <div className="next">
          {FORMATS.map(([format, name]) => (
            <button key={format} onClick={() => void save(format)}>
              <Download size={15} /> {name}
            </button>
          ))}
        </div>
        <p className="muted small">
          Entram a identificação, os sinais, os endereços de rede, as funções que você marcou,
          renomeou ou comentou, as alterações e as anotações. O HTML pode ser impresso em PDF pelo
          navegador.
        </p>
      </section>
      {preview ? (
        <iframe title="Prévia do relatório" sandbox="" srcDoc={preview} />
      ) : (
        <div className="empty">
          <Spinner />
        </div>
      )}
    </div>
  );
}
