import { beforeEach, describe, expect, it, vi } from 'vitest';
import { invoke } from '@tauri-apps/api/core';
import { analyzeArtifact, MAX_ARTIFACT_BYTES } from './analyze';

vi.mock('@tauri-apps/api/core', () => ({ invoke: vi.fn() }));

function artifact(name: string, bytes = new TextEncoder().encode('sample').buffer) {
  return {
    name,
    size: bytes.byteLength,
    arrayBuffer: vi.fn().mockResolvedValue(bytes),
  } as unknown as File;
}

describe('analyzeArtifact', () => {
  beforeEach(() => vi.resetAllMocks());

  it('blocks an oversized file before reading it', async () => {
    const input = {
      name: 'large.exe',
      size: MAX_ARTIFACT_BYTES + 1,
      arrayBuffer: vi.fn(),
    } as unknown as File;
    await expect(analyzeArtifact(input)).rejects.toThrow('64 MiB');
    expect(input.arrayBuffer).not.toHaveBeenCalled();
    expect(invoke).not.toHaveBeenCalled();
  });

  it.each([
    ['tool.apk', 'APK'],
    ['tool.EXE', 'PE/EXE'],
    ['tool.elf', 'ELF'],
    ['tool.bin', 'Desconhecido'],
  ])('returns a local fallback for %s', async (name, kind) => {
    vi.mocked(invoke).mockRejectedValueOnce(new Error('bridge offline'));
    const report = await analyzeArtifact(artifact(name));
    expect(report.kind).toBe(kind);
    expect(report.sha256).toHaveLength(64);
    expect(report.arch).toBe('Núcleo Rust indisponível');
  });

  it('returns the Rust report when the desktop bridge succeeds', async () => {
    const expected = {
      name: 'x.exe',
      kind: 'PE/EXE',
      size: 2,
      sha256: 'a'.repeat(64),
      findings: [],
      strings: [],
    };
    vi.mocked(invoke).mockResolvedValueOnce(expected);
    await expect(analyzeArtifact(artifact('x.exe'))).resolves.toEqual(expected);
    expect(invoke).toHaveBeenCalledWith('analyze_file', expect.objectContaining({ name: 'x.exe' }));
  });

  it('propagates local file read errors', async () => {
    const input = {
      name: 'bad.apk',
      size: 10,
      arrayBuffer: vi.fn().mockRejectedValue(new Error('read failed')),
    } as unknown as File;
    await expect(analyzeArtifact(input)).rejects.toThrow('read failed');
  });
});
