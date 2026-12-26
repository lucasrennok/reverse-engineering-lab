import { invoke } from '@tauri-apps/api/core';

export const MAX_ARTIFACT_BYTES = 64 * 1024 * 1024;

export type Report = {
  name: string;
  kind: string;
  size: number;
  sha256: string;
  findings: string[];
  strings: string[];
  arch?: string;
};

function formatKind(name: string): string {
  const lower = name.toLowerCase();
  if (lower.endsWith('.apk')) return 'APK';
  if (lower.endsWith('.exe')) return 'PE/EXE';
  if (lower.endsWith('.elf')) return 'ELF';
  return 'Desconhecido';
}

export async function analyzeArtifact(
  file: Pick<File, 'name' | 'size' | 'arrayBuffer'>,
): Promise<Report> {
  if (file.size > MAX_ARTIFACT_BYTES) throw new Error('O limite inicial é 64 MiB por arquivo.');

  const bytes = new Uint8Array(await file.arrayBuffer());
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  const sha256 = [...new Uint8Array(digest)]
    .map((byte) => byte.toString(16).padStart(2, '0'))
    .join('');
  const kind = formatKind(file.name);

  try {
    return await invoke<Report>('analyze_file', { name: file.name, bytes: Array.from(bytes) });
  } catch {
    return {
      name: file.name,
      kind,
      size: file.size,
      sha256,
      findings:
        kind === 'Desconhecido'
          ? ['Formato não reconhecido. Selecione APK, EXE ou ELF.']
          : [
              'Hash SHA-256 calculado no dispositivo.',
              'Para inspeção estrutural, use o núcleo Rust compilado.',
            ],
      strings: [],
      arch: 'Núcleo Rust indisponível',
    };
  }
}
