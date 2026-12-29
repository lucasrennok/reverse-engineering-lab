import { CircleHelp, Play, TriangleAlert } from 'lucide-react';
import { useState } from 'react';
import { bytes, count } from '../format';
import { useApp } from '../store';
import type { Area, Evidence, Fact, Finding, Level, Tool } from '../types';
import { Match } from './Rules';
import { CopyButton, CopyPrompt, Spinner } from '../ui/common';

export const LEVELS: Record<Level, string> = {
  alto: 'Alto',
  atencao: 'Atenção',
  info: 'Informação',
};
const AREAS: Record<Area, string> = {
  code: 'Código',
  data: 'Dados',
  resource: 'Recursos',
  import: 'Ligações e metadados',
  other: 'Outros',
};

export function Summary() {
  const { sample, go, tools, runAll, runningJob } = useApp();
  if (!sample) return null;
  const areas = [...new Set(sample.map.map((cell) => cell.area))];
  const recovered = sample.outputs.length > 0 || sample.counts.decompiled > 0;
  const pending = tools.filter((item) => sample.pending.includes(item.id));
  const ready = pending.filter((item) => item.state === 'ok');
  const missing = pending.filter((item) => item.state !== 'ok');
  const job = ['completa', 'python', ...sample.tools].map(runningJob).find(Boolean);
  const python = sample.pending.includes('python');
  const names = (list: Tool[]) => list.map((item) => item.name).join(' e ');

  return (
    <div className="scroll">
      {sample.warnings.map((warning) => (
        <div className="notice" key={warning}>
          <TriangleAlert size={17} />
          <p>{warning}</p>
        </div>
      ))}

      <div className="summary">
        <section>
          <h2>Identificação</h2>
          <dl className="facts">
            {sample.facts.map((fact) => (
              <FactRow key={fact.label} fact={fact} />
            ))}
            {(['md5', 'sha1', 'sha256'] as const).map((name) => (
              <div key={name}>
                <dt>{name === 'md5' ? 'MD5' : name === 'sha1' ? 'SHA-1' : 'SHA-256'}</dt>
                <dd className="mono breakable">
                  {sample[name]} <CopyButton text={sample[name]} />
                </dd>
              </div>
            ))}
          </dl>

          {sample.protections.length > 0 && (
            <>
              <h2>Proteções do binário</h2>
              <dl className="facts">
                {sample.protections.map((fact) => (
                  <FactRow key={fact.label} fact={fact} />
                ))}
              </dl>
            </>
          )}

          {sample.sections.length > 0 && (
            <>
              <h2>Seções</h2>
              <table className="table compact">
                <thead>
                  <tr>
                    <th>Nome</th>
                    <th>Endereço</th>
                    <th className="right">Tamanho</th>
                    <th>Acesso</th>
                    <th className="right">Entropia</th>
                  </tr>
                </thead>
                <tbody>
                  {sample.sections.map((section, index) => (
                    <tr key={index}>
                      <td>
                        <i className={`swatch area-${section.area}`} />
                        {section.size > 0 ? (
                          <button
                            className="link mono"
                            onClick={() => go({ page: 'bytes', offset: section.offset })}
                          >
                            {section.name || '(sem nome)'}
                          </button>
                        ) : (
                          <span className="mono">{section.name || '(sem nome)'}</span>
                        )}
                      </td>
                      <td className="mono">{section.va === '0x0' ? '' : section.va}</td>
                      <td className="right">{bytes(section.size)}</td>
                      <td className="mono">{section.perms}</td>
                      <td className={`right ${section.entropy > 7.2 ? 'bad' : ''}`}>
                        {section.entropy.toFixed(2).replace('.', ',')}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </>
          )}
          <div className="legend">
            {areas.map((area) => (
              <span key={area}>
                <i className={`swatch area-${area}`} /> {AREAS[area]}
              </span>
            ))}
            {sample.sections.length > 0 && (
              <span>
                <i className="swatch hot" /> Compactado ou cifrado
              </span>
            )}
          </div>
        </section>

        <section>
          <h2>Por onde seguir</h2>
          <div className="next">
            {job ? (
              <button className="primary" onClick={() => go({ page: 'tarefas' })}>
                <Spinner /> {job.label}
              </button>
            ) : (
              (python || ready.length > 0) && (
                <button className="primary" onClick={() => void runAll()}>
                  <Play size={15} /> {python ? 'Extrair o código Python' : 'Análise completa'}
                </button>
              )
            )}
            {!job && !ready.length && missing.length > 0 && (
              <button className="primary" onClick={() => go({ page: 'configuracoes' })}>
                Configurar {names(missing)}
              </button>
            )}
            {recovered && (
              <button
                onClick={() =>
                  go({ page: 'codigo', tool: sample.outputs.find((id) => id === 'python') })
                }
              >
                Ver o código recuperado
              </button>
            )}
            {sample.entry && (
              <button onClick={() => go({ page: 'codigo', id: sample.entry!, at: sample.entry! })}>
                Ir para o início do programa
              </button>
            )}
            {sample.counts.strings > 0 && (
              <button onClick={() => go({ page: 'textos', category: 'url' })}>
                Ver endereços de rede
              </button>
            )}
            <CopyPrompt label="Copiar resumo para IA" />
          </div>
          {!job && python && (
            <p className="muted small">
              Este programa foi escrito em Python {sample.python}. O app separa os módulos dele e
              mostra as instruções de cada um. Não precisa de ferramenta externa.
            </p>
          )}
          {!job && ready.length > 0 && (
            <p className="muted small">
              A análise completa recupera o código com {names(ready)}
              {ready.length > 1 && ', um depois do outro'}, e avisa quando terminar.
              {missing.length > 0 && ` Falta configurar: ${names(missing)}.`}
            </p>
          )}

          {sample.yara.length > 0 && (
            <>
              <h2>Suas regras YARA que bateram</h2>
              {sample.yara.map((match, index) => (
                <Match key={index} match={match} />
              ))}
            </>
          )}

          <h2>
            Sinais encontrados{' '}
            {sample.findings.length > 0 && (
              <small className="muted">{count(sample.findings.length)}</small>
            )}
          </h2>
          <p className="muted small">
            São indícios para guiar a leitura do código. Programas legítimos também fazem estas
            coisas.
          </p>
          {sample.findings.length === 0 && <p>Nenhuma regra encontrou algo neste arquivo.</p>}
          {sample.findings.map((finding) => (
            <FindingRow key={finding.title} finding={finding} />
          ))}
        </section>
      </div>
    </div>
  );
}

function FactRow({ fact }: { fact: Fact }) {
  return (
    <div>
      <dt>
        {fact.label}
        {fact.help && (
          <span className="help" title={fact.help}>
            <CircleHelp size={13} aria-label={fact.help} />
          </span>
        )}
      </dt>
      <dd
        className={`breakable ${fact.tone === 'ruim' ? 'warn' : fact.tone === 'bom' ? 'good' : ''}`}
      >
        {fact.value}
      </dd>
    </div>
  );
}

function FindingRow({ finding }: { finding: Finding }) {
  const { go } = useApp();
  const [all, setAll] = useState(false);
  const shown = all ? finding.evidence : finding.evidence.slice(0, 5);

  function open(evidence: Evidence) {
    if (evidence.kind === 'import') go({ page: 'importacoes', id: evidence.target });
    else if (evidence.kind === 'string') go({ page: 'textos', index: Number(evidence.target) });
    else if (evidence.kind === 'section')
      go({ page: 'bytes', offset: parseInt(evidence.target, 16) });
    else go({ page: 'pacote' });
  }

  return (
    <article className={`finding ${finding.level}`}>
      <header>
        <strong>{finding.title}</strong>
        <span className="level">{LEVELS[finding.level]}</span>
      </header>
      <p>{finding.explain}</p>
      <div className="evidence">
        {shown.map((evidence, index) => (
          <button
            key={index}
            className="chip mono"
            title={evidence.label}
            onClick={() => open(evidence)}
          >
            {evidence.label}
          </button>
        ))}
        {finding.evidence.length > shown.length && (
          <button className="link" onClick={() => setAll(true)}>
            Mostrar mais {finding.evidence.length - shown.length}
          </button>
        )}
      </div>
    </article>
  );
}
