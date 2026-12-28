import { FolderOpen, FolderSearch, Trash2, TriangleAlert } from 'lucide-react';
import { call } from '../api';
import { bytes, plural, when } from '../format';
import { useApp } from '../store';
import type { Recent } from '../types';

export function Home() {
  const {
    choose,
    scanFolder,
    recents,
    openSample,
    tools,
    detecting,
    go,
    ask,
    fail,
    reloadRecents,
    sample,
    closeSample,
  } = useApp();
  const missing = tools.filter((tool) => tool.state !== 'ok');

  async function forget(item: Recent) {
    const yes = await ask({
      title: `Tirar ${item.name} do histórico?`,
      text: 'Apaga os nomes, comentários, anotações, alterações e o código recuperado desta amostra. O arquivo original não é apagado.',
      action: 'Apagar trabalho salvo',
      danger: true,
    });
    if (!yes) return;
    try {
      await call('forget', { sha256: item.sha256 });
      if (sample?.sha256 === item.sha256) await closeSample();
      else await reloadRecents();
    } catch (problem) {
      fail(problem);
    }
  }

  return (
    <div className="scroll narrow">
      <button className="drop" onClick={() => void choose()}>
        <FolderOpen size={30} strokeWidth={1.4} />
        <strong>Abrir um arquivo para análise</strong>
        <span className="muted">
          Clique ou arraste para cá. EXE, DLL, ELF, SO, APK, DEX, JAR, ou qualquer outro para ver em
          bytes.
        </span>
      </button>
      <button className="wide-button" onClick={() => void scanFolder()}>
        <FolderSearch size={16} /> Analisar uma pasta inteira de uma vez
      </button>

      {!detecting && missing.length > 0 && (
        <div className="notice">
          <TriangleAlert size={17} />
          <p>
            {missing.map((tool) => tool.name).join(', ')}{' '}
            {missing.length === 1 ? 'não está pronto' : 'não estão prontos'}. O app funciona sem{' '}
            {missing.length === 1 ? 'ele' : 'eles'}, mas alguns arquivos não poderão virar código.
          </p>
          <button onClick={() => go({ page: 'configuracoes' })}>Ver ferramentas</button>
        </div>
      )}

      <h2>Recentes</h2>
      {recents.length === 0 ? (
        <p className="muted">
          As amostras que você abrir aparecem aqui, com nomes e anotações salvos.
        </p>
      ) : (
        <table className="table">
          <thead>
            <tr>
              <th>Arquivo</th>
              <th>Tipo</th>
              <th className="right">Tamanho</th>
              <th>Trabalho salvo</th>
              <th>Aberto em</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {recents.map((item) => (
              <tr key={item.sha256} className={item.exists ? '' : 'off'}>
                <td>
                  <button
                    className="link strong"
                    disabled={!item.exists}
                    title={item.exists ? item.path : `Não está mais em ${item.path}`}
                    onClick={() => void openSample('open', { path: item.path }, item.name)}
                  >
                    {item.name}
                  </button>
                  {item.parent && <small className="muted"> de {item.parent}</small>}
                  {!item.exists && <small className="muted"> (arquivo não encontrado)</small>}
                </td>
                <td>{item.kind}</td>
                <td className="right">{bytes(item.size)}</td>
                <td>
                  {[
                    item.work && plural(item.work, 'anotação', 'anotações'),
                    item.patches && plural(item.patches, 'byte alterado', 'bytes alterados'),
                  ]
                    .filter(Boolean)
                    .join(', ') || <span className="muted">Nenhum</span>}
                </td>
                <td>{when(item.openedAt)}</td>
                <td>
                  <button
                    className="icon"
                    title="Tirar do histórico"
                    onClick={() => void forget(item)}
                  >
                    <Trash2 size={15} />
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}
