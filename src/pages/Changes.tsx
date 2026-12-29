import { PencilLine, Undo2 } from 'lucide-react';
import { useState } from 'react';
import { call } from '../api';
import { plural } from '../format';
import { useApp, useLoad } from '../store';
import type { Change } from '../types';
import { Empty, Spinner } from '../ui/common';

const KINDS: Record<Change['kind'], string> = {
  codigo: 'Instrução',
  texto: 'Texto',
  bytes: 'Bytes',
  arquivo: 'Arquivo do APK',
};

/** Tudo o que a pessoa mudou na amostra, com desfazer item por item. */
export function Changes() {
  const { sample, go, refresh, fail, ask, notify } = useApp();
  const { data, loading } = useLoad<Change[]>('changes', {
    patches: sample?.patches,
    edits: sample?.edits.length,
  });
  const [busy, setBusy] = useState(false);

  async function undo(list: Change[]) {
    setBusy(true);
    try {
      for (const item of list) {
        if (item.kind === 'arquivo') await call('undoFile', { path: item.path });
        else await call('undoPatches', { offset: item.offset, len: item.len });
      }
      notify(`${plural(list.length, 'alteração desfeita', 'alterações desfeitas')}`);
    } catch (problem) {
      fail(problem);
    } finally {
      await refresh();
      setBusy(false);
    }
  }
  async function undoFile(item: Change) {
    const yes = await ask({
      title: 'Voltar este arquivo ao original?',
      text: `Todas as suas edições em ${item.path} serão descartadas.`,
      action: 'Voltar ao original',
      danger: true,
    });
    if (yes) await undo([item]);
  }
  async function undoAll() {
    const yes = await ask({
      title: 'Desfazer todas as alterações?',
      text: 'O app volta a mostrar o arquivo como ele é. Cópias já salvas não mudam.',
      action: 'Desfazer todas',
      danger: true,
    });
    if (yes) await undo(data ?? []);
  }

  if (!data?.length) {
    if (loading) return <Empty icon={PencilLine} title="Lendo as alterações" />;
    return (
      <Empty icon={PencilLine} title="Nenhuma alteração nesta amostra">
        <p>
          Quando você inverter um salto, trocar um texto, mudar bytes ou editar um Smali, cada
          mudança aparece aqui e pode ser desfeita sozinha.
        </p>
      </Empty>
    );
  }
  const files = data.some((item) => item.kind === 'arquivo');
  return (
    <div className="scroll narrow">
      <div className="changes-head">
        <h2>{plural(data.length, 'alteração', 'alterações')}</h2>
        <span className="spacer" />
        {files && (
          <button onClick={() => go({ page: 'codigo', tool: 'apktool' })}>
            Ir para Remontar APK
          </button>
        )}
        <button disabled={busy} onClick={() => void undoAll()}>
          {busy ? <Spinner /> : <Undo2 size={14} />} Desfazer todas
        </button>
      </div>
      <p className="muted small">
        O arquivo original nunca muda. Estas alterações entram na cópia que você salvar.
      </p>
      <ul className="changes">
        {data.map((item) => (
          <li key={item.kind + (item.path ?? item.offset)}>
            <div className="changes-head">
              <strong>{KINDS[item.kind]}</strong>
              <button className="link breakable" onClick={() => go(item.go)}>
                {item.place}
              </button>
              <span className="spacer" />
              <button
                disabled={busy}
                aria-label={`Desfazer ${item.place}`}
                onClick={() => void (item.kind === 'arquivo' ? undoFile(item) : undo([item]))}
              >
                <Undo2 size={14} /> Desfazer
              </button>
            </div>
            <div className="before-after mono">
              <div>
                <small className="muted">Antes</small>
                <pre>{item.before || '(vazio)'}</pre>
              </div>
              <div>
                <small className="muted">Depois</small>
                <pre>{item.after || '(vazio)'}</pre>
              </div>
            </div>
          </li>
        ))}
      </ul>
    </div>
  );
}
