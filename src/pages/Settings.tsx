import { CircleAlert, CircleCheck, CircleDashed, FolderOpen, RefreshCw } from 'lucide-react';
import { useEffect, useState, type ReactNode } from 'react';
import { call, pickFolder } from '../api';
import { bytes } from '../format';
import { useApp, useLoad } from '../store';
import type { Settings, Tool } from '../types';
import { Spinner } from '../ui/common';

/** Tudo salva na hora. Cada opção diz o que muda e quando passa a valer. */
export function SettingsPage() {
  const { settings, saveSettings, start, tools, detecting, detect, sample, openSample, ask, fail } =
    useApp();
  const { data: usage } = useLoad<number>('usage');
  const [analysisChanged, setAnalysisChanged] = useState(false);
  const analysis = (change: Partial<Settings>) => {
    setAnalysisChanged(true);
    void saveSettings(change);
  };

  async function setPath(id: string, path: string | null) {
    const paths = { ...settings.paths };
    if (path) paths[id] = path;
    else delete paths[id];
    await saveSettings({ paths });
    await detect();
  }

  async function reset() {
    const yes = await ask({
      title: 'Voltar às configurações de fábrica?',
      text: 'Os caminhos escolhidos à mão também voltam para a detecção automática. Suas análises não são afetadas.',
      action: 'Restaurar',
    });
    if (yes && start) {
      await saveSettings(start.defaults);
      await detect();
    }
  }

  return (
    <div className="scroll narrow settings">
      <section>
        <header>
          <h2>Ferramentas</h2>
          <button disabled={detecting} onClick={() => void detect()}>
            {detecting ? <Spinner /> : <RefreshCw size={14} />}
            {detecting ? 'Procurando' : 'Procurar de novo'}
          </button>
        </header>
        <p className="muted">
          O app procura sozinho nos discos, em Arquivos de Programas, em Downloads e no PATH. Só
          indique uma pasta se ele não achar ou se você quiser outra versão.
        </p>
        {tools.map((tool) => (
          <ToolRow key={tool.id} tool={tool} setPath={setPath} busy={detecting} />
        ))}
        {!tools.length && detecting && <Spinner />}
      </section>

      <section>
        <h2>Uso das ferramentas</h2>
        <Row
          name="Tempo máximo por tarefa"
          help="Depois disso a ferramenta é encerrada. O que o Ghidra já exportou fica guardado."
        >
          <NumberField
            value={settings.toolMinutes}
            min={1}
            max={600}
            unit="minutos"
            save={(v) => void saveSettings({ toolMinutes: v })}
          />
        </Row>
        <Row
          name="Funções por vez no Ghidra"
          help="Limite do botão Descompilar tudo. Uma função isolada sempre pode ser pedida na página Código."
        >
          <NumberField
            value={settings.ghidraFunctions}
            min={1}
            max={100000}
            unit="funções"
            save={(v) => void saveSettings({ ghidraFunctions: v })}
          />
        </Row>
        <Row
          name="Núcleos do processador"
          help="Automático usa metade, para o PC continuar respondendo."
        >
          <select
            aria-label="Núcleos do processador"
            value={settings.threads}
            onChange={(event) => void saveSettings({ threads: Number(event.target.value) })}
          >
            <option value={0}>Automático</option>
            {[...new Set([1, 2, 4, 6, 8, 12, 16, settings.threads])]
              .filter(Boolean)
              .sort((a, b) => a - b)
              .map((value) => (
                <option key={value} value={value}>
                  {value}
                </option>
              ))}
          </select>
        </Row>
        <Row
          name="Memória para Ghidra e JADX"
          help="Aumente se uma tarefa falhar com OutOfMemoryError."
        >
          <select
            aria-label="Memória para Ghidra e JADX"
            value={settings.javaMemoryMb}
            onChange={(event) => void saveSettings({ javaMemoryMb: Number(event.target.value) })}
          >
            <option value={0}>Automático</option>
            {[...new Set([2048, 4096, 8192, 16384, settings.javaMemoryMb])]
              .filter(Boolean)
              .sort((a, b) => a - b)
              .map((value) => (
                <option key={value} value={value}>
                  {bytes(value * 1024 * 1024)}
                </option>
              ))}
          </select>
        </Row>
        <Row
          name="Dar nomes legíveis a código ofuscado (JADX)"
          help='Troca nomes como "a.b.c" por outros únicos. Pode desligar a ligação entre a página Código e o Java, porque os nomes mudam.'
        >
          <Toggle
            label="Dar nomes legíveis a código ofuscado"
            on={settings.jadxDeobfuscate}
            set={(on) => void saveSettings({ jadxDeobfuscate: on })}
          />
        </Row>
      </section>

      <section>
        <header>
          <h2>Análise</h2>
          {analysisChanged && sample && (
            <button
              onClick={() => {
                setAnalysisChanged(false);
                void openSample('open', { path: sample.path }, sample.name);
              }}
            >
              <RefreshCw size={14} /> Analisar {sample.name} de novo
            </button>
          )}
        </header>
        <Row
          name="Tamanho mínimo dos textos"
          help="Menor mostra mais textos e mais lixo. Vale na próxima análise."
        >
          <NumberField
            value={settings.minString}
            min={3}
            max={32}
            unit="letras"
            save={(v) => analysis({ minString: v })}
          />
        </Row>
        <Row
          name="Tamanho máximo de arquivo"
          help="O arquivo inteiro fica na memória durante a análise."
        >
          <NumberField
            value={settings.maxFileMb}
            min={16}
            max={4096}
            unit="MB"
            save={(v) => analysis({ maxFileMb: v })}
          />
        </Row>
        <Row
          name="Reabrir a última amostra ao iniciar"
          help="Volta com nomes, comentários e código recuperado."
        >
          <Toggle
            label="Reabrir a última amostra ao iniciar"
            on={settings.reopenLast}
            set={(on) => void saveSettings({ reopenLast: on })}
          />
        </Row>
      </section>

      <section>
        <h2>Aparência</h2>
        <Row name="Tema">
          <select
            aria-label="Tema"
            value={settings.theme}
            onChange={(event) =>
              void saveSettings({ theme: event.target.value as Settings['theme'] })
            }
          >
            <option value="dark">Escuro</option>
            <option value="light">Claro</option>
            <option value="system">Igual ao sistema</option>
          </select>
        </Row>
        <Row name="Tamanho da letra no código">
          <NumberField
            value={settings.codeSize}
            min={10}
            max={22}
            unit="px"
            save={(v) => void saveSettings({ codeSize: v })}
          />
        </Row>
      </section>

      <section>
        <h2>Dados do app</h2>
        <Row
          name="Pasta de dados"
          help={`${start?.dataDir ?? ''}${usage !== null ? `, ${bytes(usage)} em uso` : ''}. Para liberar espaço, tire amostras do histórico na página Início.`}
        >
          <button onClick={() => void call('reveal', { kind: 'dados' }).catch(fail)}>
            <FolderOpen size={14} /> Abrir
          </button>
        </Row>
        <Row name="Configurações de fábrica">
          <button onClick={() => void reset()}>Restaurar</button>
        </Row>
        <p className="muted small">
          Sentinel Lab {start?.version}. Nada é enviado pela internet e nenhuma amostra é executada.
        </p>
      </section>
    </div>
  );
}

function ToolRow({
  tool,
  setPath,
  busy,
}: {
  tool: Tool;
  setPath: (id: string, path: string | null) => Promise<void>;
  busy: boolean;
}) {
  const { fail } = useApp();
  const Icon =
    tool.state === 'ok' ? CircleCheck : tool.state === 'problema' ? CircleAlert : CircleDashed;
  return (
    <div className={`tool ${tool.state}`}>
      <Icon size={18} />
      <div>
        <strong>
          {tool.name} {tool.version && <span className="muted">{tool.version}</span>}
        </strong>
        <p>{tool.purpose}</p>
        {tool.path && (
          <p className="mono breakable muted small">
            {tool.path}
            {tool.source === 'manual' && ' (escolhido por você)'}
          </p>
        )}
        {tool.message && (
          <p className={tool.state === 'ok' ? 'muted small' : 'warn small'}>{tool.message}</p>
        )}
      </div>
      <div className="next">
        {tool.state !== 'ok' && (
          <button onClick={() => void call('reveal', { kind: `site:${tool.id}` }).catch(fail)}>
            Baixar
          </button>
        )}
        <button
          disabled={busy}
          onClick={() =>
            void pickFolder(`Pasta do ${tool.name}`).then(
              (path) => (path ? setPath(tool.id, path) : null),
              fail,
            )
          }
        >
          Escolher pasta
        </button>
        {tool.source === 'manual' && (
          <button disabled={busy} onClick={() => void setPath(tool.id, null)}>
            Voltar ao automático
          </button>
        )}
      </div>
    </div>
  );
}

function Row({ name, help, children }: { name: string; help?: string; children: ReactNode }) {
  return (
    <div className="setting">
      <div>
        <strong>{name}</strong>
        {help && <p className="muted small breakable">{help}</p>}
      </div>
      {children}
    </div>
  );
}

/** Só salva ao terminar de digitar, para não gravar "1" no caminho de "120". */
function NumberField({
  value,
  min,
  max,
  unit,
  save,
}: {
  value: number;
  min: number;
  max: number;
  unit: string;
  save: (value: number) => void;
}) {
  const [text, setText] = useState(String(value));
  useEffect(() => setText(String(value)), [value]);
  function commit() {
    const next = Math.round(parseFloat(text));
    if (!isFinite(next)) return setText(String(value));
    const fixed = Math.min(max, Math.max(min, next));
    setText(String(fixed));
    if (fixed !== value) save(fixed);
  }
  return (
    <span className="number">
      <input
        type="number"
        aria-label={unit}
        value={text}
        min={min}
        max={max}
        onChange={(event) => setText(event.target.value)}
        onBlur={commit}
        onKeyDown={(event) => event.key === 'Enter' && commit()}
      />
      <span className="muted">{unit}</span>
    </span>
  );
}

function Toggle({ on, set, label }: { on: boolean; set: (on: boolean) => void; label: string }) {
  return (
    <button
      className="toggle"
      role="switch"
      aria-checked={on}
      aria-label={label}
      onClick={() => set(!on)}
    >
      <i />
    </button>
  );
}
