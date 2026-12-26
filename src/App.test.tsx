import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { invoke, isTauri } from '@tauri-apps/api/core';
import { open } from '@tauri-apps/plugin-dialog';
import App from './App';

vi.mock('@tauri-apps/api/core', () => ({ invoke: vi.fn(), isTauri: vi.fn(() => false) }));
vi.mock('@tauri-apps/plugin-dialog', () => ({ open: vi.fn() }));

function selectFile(container: HTMLElement, name: string) {
  const input = container.querySelector('input[type="file"]');
  if (!input) throw new Error('File input was not rendered');
  const file = new File(['sample'], name, { type: 'application/octet-stream' });
  Object.defineProperty(file, 'arrayBuffer', {
    value: async () => new TextEncoder().encode('sample').buffer,
  });
  fireEvent.change(input, { target: { files: [file] } });
}

afterEach(() => {
  cleanup();
  vi.resetAllMocks();
});

describe('Sentinel Lab UI', () => {
  it('shows the local workspace and navigates between analysis modules', async () => {
    render(<App />);
    expect(screen.getByText('Workspace local')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: /Ameaças/ }));
    expect(screen.getByRole('heading', { name: 'Ameaças' })).toBeTruthy();
  });

  it('opens the settings destination from the sandbox notice', () => {
    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: /Configurar sandbox/ }));
    expect(screen.getByRole('heading', { name: 'Configurações' })).toBeTruthy();
  });

  it('opens the configuration route from the sidebar', () => {
    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: 'Configurações' }));
    expect(screen.getByRole('heading', { name: 'Configurações' })).toBeTruthy();
  });

  it('opens the browser file picker in non-Tauri mode', () => {
    const clickSpy = vi.spyOn(HTMLInputElement.prototype, 'click').mockImplementation(() => {});
    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: /Nova análise/ }));
    expect(clickSpy).toHaveBeenCalledOnce();
  });

  it('treats cancelling the native picker as a no-op', async () => {
    vi.mocked(isTauri).mockReturnValue(true);
    vi.mocked(open).mockResolvedValueOnce(null);
    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: /Nova análise/ }));
    await waitFor(() => expect(open).toHaveBeenCalledOnce());
    expect(invoke).not.toHaveBeenCalled();
    expect(screen.queryByText('Preparando inspeção local…')).toBeNull();
  });

  it('displays a safe error when native analysis rejects with a non-Error value', async () => {
    vi.mocked(isTauri).mockReturnValue(true);
    vi.mocked(open).mockRejectedValueOnce('dialog failure');
    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: /Nova análise/ }));
    await waitFor(() =>
      expect(screen.getByText('Não foi possível analisar o arquivo local.')).toBeTruthy(),
    );
  });

  it('opens the native file picker in the desktop app and sends only its path to Rust', async () => {
    vi.mocked(isTauri).mockReturnValue(true);
    vi.mocked(open).mockResolvedValueOnce('C:\\samples\\sample.exe');
    vi.mocked(invoke).mockResolvedValueOnce({
      name: 'sample.exe',
      kind: 'PE/EXE',
      size: 2 * 1024 * 1024,
      sha256: 'c'.repeat(64),
      findings: ['streamed hash'],
      strings: [],
    });
    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: /Nova análise/ }));
    await waitFor(() => expect(screen.getByText('streamed hash')).toBeTruthy());
    expect(invoke).toHaveBeenCalledWith('analyze_path', { path: 'C:\\samples\\sample.exe' });
    expect(screen.getByText('2.00 MB')).toBeTruthy();
  });

  it('shows a selected artifact and its report', async () => {
    vi.mocked(invoke).mockResolvedValueOnce({
      name: 'sample.exe',
      kind: 'PE/EXE',
      size: 4096,
      sha256: 'b'.repeat(64),
      findings: ['hash local'],
      strings: [],
    });
    const { container } = render(<App />);
    selectFile(container, 'sample.exe');
    await waitFor(() => expect(screen.getByText('sample.exe')).toBeTruthy());
    expect(screen.getAllByText(/PE\/EXE/).length).toBeGreaterThan(0);
    expect(screen.getByText('4.0 KB')).toBeTruthy();
    expect(screen.getByText('hash local')).toBeTruthy();
  });

  it('shows the browser fallback when the Tauri command is unavailable', async () => {
    vi.mocked(invoke).mockRejectedValueOnce(new Error('desktop unavailable'));
    const { container } = render(<App />);
    selectFile(container, 'sample.apk');
    await waitFor(() => expect(screen.getByText(/Hash SHA-256 calculado/)).toBeTruthy());
    expect(screen.getByText('APK')).toBeTruthy();
  });

  it('shows a clear error when reading a browser-selected file fails', async () => {
    const { container } = render(<App />);
    const input = container.querySelector('input[type="file"]');
    if (!input) throw new Error('File input was not rendered');
    const unreadable = new File([], 'broken.exe');
    Object.defineProperty(unreadable, 'arrayBuffer', {
      value: () => Promise.reject('read failed'),
    });
    fireEvent.change(input, { target: { files: [unreadable] } });
    await waitFor(() =>
      expect(screen.getByText('Não foi possível ler o arquivo local.')).toBeTruthy(),
    );
  });

  it('ignores an empty file selection', () => {
    const { container } = render(<App />);
    const input = container.querySelector('input[type="file"]');
    if (!input) throw new Error('File input was not rendered');
    fireEvent.change(input, { target: { files: [] } });
    expect(screen.getByText('Nenhum artefato analisado ainda')).toBeTruthy();
  });

  it('reports files over the configured limit without analyzing them', async () => {
    const { container } = render(<App />);
    const input = container.querySelector('input[type="file"]');
    if (!input) throw new Error('File input was not rendered');
    const large = new File([], 'large.exe');
    Object.defineProperty(large, 'size', { value: 64 * 1024 * 1024 + 1 });
    fireEvent.change(input, { target: { files: [large] } });
    await waitFor(() => expect(screen.getByText(/limite inicial é 64 MiB/)).toBeTruthy());
    expect(invoke).not.toHaveBeenCalled();
  });
});
