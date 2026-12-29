import { Check, Copy, LoaderCircle, Save, Sparkles, type LucideIcon } from 'lucide-react';
import { useEffect, useRef, useState, type ReactNode } from 'react';
import { call, pickSave } from '../api';
import { count } from '../format';
import { useApp } from '../store';
import type { User } from '../types';

export function Spinner() {
  return <LoaderCircle className="spin" size={16} aria-label="Carregando" />;
}

export function Empty({
  icon: Icon,
  title,
  children,
}: {
  icon: LucideIcon;
  title: string;
  children?: ReactNode;
}) {
  return (
    <div className="empty">
      <Icon size={28} strokeWidth={1.5} />
      <strong>{title}</strong>
      {children}
    </div>
  );
}

export function CopyButton({ text, label = 'Copiar' }: { text: string; label?: string }) {
  const { fail } = useApp();
  const [done, setDone] = useState(false);
  useEffect(() => {
    if (!done) return;
    const timer = window.setTimeout(() => setDone(false), 1500);
    return () => window.clearTimeout(timer);
  }, [done]);
  return (
    <button
      className="icon"
      title={label}
      onClick={(event) => {
        event.stopPropagation();
        navigator.clipboard.writeText(text).then(() => setDone(true), fail);
      }}
    >
      {done ? <Check size={14} /> : <Copy size={14} />}
    </button>
  );
}

/** Texto que vira campo ao clicar. Enter salva, Esc desiste. */
export function Editable({
  value,
  placeholder,
  label,
  onSave,
  editing,
  setEditing,
  className = '',
}: {
  value: string;
  placeholder: string;
  label: string;
  onSave: (text: string) => void;
  editing: boolean;
  setEditing: (on: boolean) => void;
  className?: string;
}) {
  const cancelled = useRef(false);
  if (!editing) {
    return (
      <button
        className={`editable ${value ? '' : 'placeholder'} ${className}`}
        title={label}
        onClick={() => setEditing(true)}
      >
        {value || placeholder}
      </button>
    );
  }
  return (
    <input
      autoFocus
      aria-label={label}
      className={className}
      defaultValue={value}
      placeholder={placeholder}
      onFocus={(event) => {
        cancelled.current = false;
        event.target.select();
      }}
      onKeyDown={(event) => {
        event.stopPropagation();
        if (event.key === 'Escape') cancelled.current = true;
        if (event.key === 'Escape' || event.key === 'Enter') event.currentTarget.blur();
      }}
      onBlur={(event) => {
        setEditing(false);
        if (!cancelled.current && event.target.value !== value) onSave(event.target.value);
      }}
    />
  );
}

/** Lista de funções que usam algo. Clicar vai direto para a instrução. */
export function Users({ users, empty }: { users: User[]; empty: string }) {
  const { go, sample } = useApp();
  // No Android, "onCreate" sozinho não diz nada; a classe vai junto.
  const label = (user: User) =>
    sample?.sections.length ? user.name : `${user.group.split('.').pop()}.${user.name}`;
  if (!users.length) return <p className="muted small">{empty}</p>;
  return (
    <ul className="links">
      {users.map((user) => (
        <li key={user.id + user.at}>
          <button
            title={`${user.group} ${user.at}`}
            onClick={() => go({ page: 'codigo', id: user.id, at: user.at })}
          >
            <span className="name">{label(user)}</span>
            {user.count > 1 && <span className="muted">{user.count}×</span>}
          </button>
        </li>
      ))}
    </ul>
  );
}

/** Aparece em qualquer página enquanto houver bytes alterados. */
export function SavePatched() {
  const { sample, notify, fail } = useApp();
  if (!sample?.patches) return null;
  async function save(name: string) {
    try {
      const path = await pickSave('Salvar cópia alterada', name);
      if (path) notify(`Cópia salva em ${await call<string>('exportPatched', { path })}`);
    } catch (problem) {
      fail(problem);
    }
  }
  return (
    <button
      className="primary"
      title="Grava um arquivo novo com as suas alterações. O original não muda."
      onClick={() => void save(sample.name.replace(/(\.[^.]*)?$/, '-alterado$1'))}
    >
      <Save size={15} /> Salvar cópia alterada
    </button>
  );
}

/** Copia um pedido pronto para colar em uma IA. Sem `id`, usa o resumo da análise. */
export function CopyPrompt({
  id = '',
  deep = false,
  path,
  label,
}: {
  id?: string;
  deep?: boolean;
  /** Módulo Python extraído, em vez de uma função. */
  path?: string;
  label: string;
}) {
  const { notify, fail } = useApp();
  const [busy, setBusy] = useState(false);
  async function copy() {
    setBusy(true);
    try {
      const text = path
        ? await call<string>('promptFile', { path })
        : await call<string>('prompt', { id, on: deep });
      await navigator.clipboard.writeText(text);
      notify(`Copiado, ${count(text.length)} letras. Agora é só colar na IA.`);
    } catch (problem) {
      fail(problem);
    } finally {
      setBusy(false);
    }
  }
  return (
    <button
      disabled={busy}
      title="Copia o código e o contexto com as perguntas prontas. O app não envia nada sozinho."
      onClick={() => void copy()}
    >
      {busy ? <Spinner /> : <Sparkles size={14} />} {label}
    </button>
  );
}
