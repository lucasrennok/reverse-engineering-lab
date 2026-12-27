import { invoke, isTauri } from '@tauri-apps/api/core';
import { open, save } from '@tauri-apps/plugin-dialog';
import type { AppError } from './types';

const BRIDGE = 'http://127.0.0.1:5174';

/** Qualquer falha vira um AppError, para a tela de erros ter sempre o mesmo formato. */
export function toError(problem: unknown): AppError {
  const base: AppError = { area: 'App', message: '', detail: '', hint: '', page: '' };
  if (problem && typeof problem === 'object' && 'message' in problem) {
    const known = problem as Partial<AppError>;
    return { ...base, ...known, message: known.message || 'Erro sem descrição' };
  }
  return { ...base, message: String(problem) || 'Erro sem descrição' };
}

/** Único caminho até o motor em Rust. No navegador, usa a ponte de desenvolvimento. */
export async function call<T>(command: string, args: object = {}): Promise<T> {
  if (isTauri()) return invoke<T>('engine', { command, args });
  let response: Response;
  try {
    response = await fetch(BRIDGE, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ command, args }),
    });
  } catch {
    throw toError({
      message: 'O motor de análise não está rodando',
      hint: 'Abra o app com "npm run app". Para usar no navegador, deixe "npm run bridge" aberto em outro terminal.',
    });
  }
  const body: unknown = await response.json();
  if (!response.ok) throw toError(body);
  return body as T;
}

export async function pickFile(title: string): Promise<string | null> {
  if (!isTauri()) return window.prompt(`${title}\n\nCaminho completo:`);
  const chosen = await open({ title, multiple: false });
  return typeof chosen === 'string' ? chosen : null;
}

export async function pickFolder(title: string): Promise<string | null> {
  if (!isTauri()) return window.prompt(`${title}\n\nCaminho completo:`);
  const chosen = await open({ title, multiple: false, directory: true });
  return typeof chosen === 'string' ? chosen : null;
}

export async function pickSave(title: string, name: string): Promise<string | null> {
  if (!isTauri()) return window.prompt(`${title}\n\nSalvar em:`, `/tmp/${name}`);
  return save({ title, defaultPath: name });
}
