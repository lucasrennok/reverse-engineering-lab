import { ListChecks, Square } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import { call } from '../api';
import { duration, when } from '../format';
import { useApp } from '../store';
import type { Job } from '../types';
import { CopyButton, Empty, Spinner } from '../ui/common';

const STATES = { rodando: 'Rodando', pronto: 'Pronto', falhou: 'Falhou', cancelado: 'Cancelado' };

export function Tasks() {
  const { jobs, sample, tools, run, go, fail } = useApp();
  const [open, setOpen] = useState<number | null>(null);
  const [now, setNow] = useState(Date.now());
  const running = jobs.some((job) => job.state === 'rodando');
  const shown = open ?? jobs.find((job) => job.state === 'rodando')?.id ?? jobs[0]?.id;

  useEffect(() => {
    if (!running) return;
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [running]);

  if (!jobs.length) {
    return (
      <Empty icon={ListChecks} title="Nenhuma tarefa nesta sessão">
        <p>O andamento das ferramentas e da análise de pastas aparece aqui.</p>
        {sample?.tools.map((id) => {
          const tool = tools.find((item) => item.id === id && item.state === 'ok');
          return (
            tool && (
              <button key={id} onClick={() => void run(id)}>
                Rodar {tool.name} em {sample.name}
              </button>
            )
          );
        })}
      </Empty>
    );
  }
  return (
    <div className="scroll narrow">
      {jobs.map((job) => (
        <Task
          key={job.id}
          job={job}
          open={job.id === shown}
          now={now}
          toggle={() => setOpen(job.id === shown ? -1 : job.id)}
          cancel={() => void call('cancelJob', { job: job.id }).catch(fail)}
          see={
            job.tool === 'pasta'
              ? () => go({ page: 'pasta' })
              : job.state === 'pronto' && job.sample === sample?.sha256
                ? () =>
                    go({
                      page: 'codigo',
                      tool: ['ghidra', 'remontar', 'completa'].includes(job.tool)
                        ? undefined
                        : job.tool,
                    })
                : undefined
          }
        />
      ))}
    </div>
  );
}

function Task(props: {
  job: Job;
  open: boolean;
  now: number;
  toggle: () => void;
  cancel: () => void;
  see?: () => void;
}) {
  const { job, open, now, toggle, cancel, see } = props;
  const text = job.error?.detail || job.log.join('\n');
  return (
    <article className={`task ${job.state}`}>
      <header>
        <button className="task-title" aria-expanded={open} onClick={toggle}>
          {job.state === 'rodando' && <Spinner />}
          <strong>{job.label}</strong>
          <span className={`state ${job.state}`}>{STATES[job.state]}</span>
          <small className="muted">
            {when(job.started)}, {duration((job.ended || now) - job.started)}
          </small>
        </button>
        {see && (
          <button onClick={see}>{job.tool === 'pasta' ? 'Ver resultado' : 'Ver código'}</button>
        )}
        {job.state === 'rodando' && (
          <button onClick={cancel}>
            <Square size={13} /> Cancelar
          </button>
        )}
      </header>
      {job.percent !== null && job.state === 'rodando' && (
        <progress max={100} value={job.percent} aria-label="Andamento" />
      )}
      {job.message && <p>{job.message}</p>}
      {job.error?.hint && <p className="muted">{job.error.hint}</p>}
      {open && text && (
        <div className="log">
          <CopyButton text={text} label="Copiar saída" />
          <Output text={text} />
        </div>
      )}
    </article>
  );
}

/** Acompanha o fim da saída, a menos que a pessoa tenha rolado para ler algo acima. */
function Output({ text }: { text: string }) {
  const box = useRef<HTMLPreElement>(null);
  const following = useRef(true);
  useEffect(() => {
    if (box.current && following.current) box.current.scrollTop = box.current.scrollHeight;
  }, [text]);
  return (
    <pre
      ref={box}
      onScroll={({ currentTarget: element }) => {
        following.current = element.scrollTop + element.clientHeight > element.scrollHeight - 30;
      }}
    >
      {text}
    </pre>
  );
}
