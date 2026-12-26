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
    expect(screen.getByText('Sem classificação automática de risco.')).toBeTruthy();
    expect(screen.queryByText('Módulos de análise')).toBeNull();
  });

  it('renders different content for each navigation destination', () => {
    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: 'Descompilação' }));
    expect(screen.getByText('Pseudocódigo de funções')).toBeTruthy();
    expect(screen.getByText(/GHIDRA_HOME/)).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Comportamento' }));
    expect(screen.getByText(/não executa amostras nesta versão/)).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Rede' }));
    expect(screen.getByText(/Importação de PCAP/)).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Análise estática' }));
    expect(screen.getByText('Nenhum artefato nesta sessão')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Relatórios' }));
    expect(screen.getByText(/relatório exportável/)).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Visão geral' }));
    expect(screen.getByText('Módulos de análise')).toBeTruthy();
  });

  it('runs the Ghidra bridge and displays returned pseudocode', async () => {
    vi.mocked(isTauri).mockReturnValue(true);
    vi.mocked(open).mockResolvedValueOnce('C:\\samples\\demo.exe');
    vi.mocked(invoke).mockResolvedValueOnce({
      name: 'demo.exe',
      kind: 'PE/EXE',
      tool: 'Ghidra Headless',
      output: 'int main(void) { return 0; }',
    });
    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: 'Descompilação' }));
    fireEvent.click(screen.getByRole('button', { name: 'Executar descompilação' }));
    await waitFor(() => expect(screen.getByText('int main(void) { return 0; }')).toBeTruthy());
    expect(invoke).toHaveBeenCalledWith('decompile_path', { path: 'C:\\samples\\demo.exe' });
  });

  it('runs JADX and Apktool bridges and shows persistent output locations', async () => {
    vi.mocked(isTauri).mockReturnValue(true);
    vi.mocked(open)
      .mockResolvedValueOnce('C:\\samples\\demo.apk')
      .mockResolvedValueOnce('C:\\samples\\demo.apk');
    vi.mocked(invoke)
      .mockResolvedValueOnce({
        name: 'demo.apk',
        tool: 'JADX',
        output_dir: 'C:\\Users\\Lucas\\AppData\\Local\\sentinel\\jadx-demo',
        file_count: 12,
        total_bytes: 4096,
        files: ['sources/MainActivity.java'],
      })
      .mockResolvedValueOnce({
        name: 'demo.apk',
        tool: 'Apktool',
        output_dir: 'C:\\Users\\Lucas\\AppData\\Local\\sentinel\\apktool-demo',
        file_count: 20,
        total_bytes: 8192,
        files: ['smali/MainActivity.smali'],
      });
    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: 'Descompilação' }));
    fireEvent.click(screen.getByRole('button', { name: 'Selecionar APK e executar JADX' }));
    await waitFor(() => expect(screen.getByText('sources/MainActivity.java')).toBeTruthy());
    fireEvent.click(screen.getByRole('button', { name: 'Selecionar APK e executar Apktool' }));
    await waitFor(() => expect(screen.getByText('smali/MainActivity.smali')).toBeTruthy());
    expect(invoke).toHaveBeenNthCalledWith(1, 'decompile_apk_jadx', {
      path: 'C:\\samples\\demo.apk',
    });
    expect(invoke).toHaveBeenNthCalledWith(2, 'decode_apktool', { path: 'C:\\samples\\demo.apk' });
  });

  it('explains that Ghidra integration requires the desktop app in browser mode', () => {
    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: 'Descompilação' }));
    fireEvent.click(screen.getByRole('button', { name: 'Executar descompilação' }));
    expect(screen.getByText(/só está disponível na janela desktop/)).toBeTruthy();
  });

  it('opens the settings destination from the sandbox notice', () => {
    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: /Configurar sandbox/ }));
    expect(screen.getByRole('heading', { name: 'Configurações' })).toBeTruthy();
  });

  it('can dismiss the security notice', () => {
    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: 'Fechar aviso' }));
    expect(screen.queryByText('Análises executadas localmente')).toBeNull();
  });

  it('opens reports from the overview shortcut', () => {
    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: /Abrir relatórios/ }));
    expect(screen.getByRole('heading', { name: 'Relatórios' })).toBeTruthy();
  });

  it('opens settings from the behavior safety link', () => {
    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: 'Comportamento' }));
    fireEvent.click(screen.getByRole('button', { name: 'Ver limites de segurança' }));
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

  it('shows extracted strings in the static analysis route', async () => {
    vi.mocked(isTauri).mockReturnValue(true);
    vi.mocked(open).mockResolvedValueOnce('C:\\samples\\strings.exe');
    vi.mocked(invoke).mockResolvedValueOnce({
      name: 'strings.exe',
      kind: 'PE/EXE',
      size: 512,
      sha256: 'd'.repeat(64),
      findings: ['Cabecalho PE identificado'],
      strings: ['hello-local-string'],
      arch: 'x86_64',
    });
    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: /Nova análise/ }));
    await waitFor(() => expect(screen.getByText('Cabecalho PE identificado')).toBeTruthy());
    fireEvent.click(screen.getByRole('button', { name: 'Análise estática' }));
    expect(screen.getByText('Strings extraídas (1)')).toBeTruthy();
    expect(screen.getByText('hello-local-string')).toBeTruthy();
  });

  it('shows empty strings and missing architecture safely, and keeps threat status contextual', async () => {
    vi.mocked(isTauri).mockReturnValue(true);
    vi.mocked(open).mockResolvedValueOnce('C:\\samples\\minimal.elf');
    vi.mocked(invoke).mockResolvedValueOnce({
      name: 'minimal.elf',
      kind: 'ELF',
      size: 0,
      sha256: 'e'.repeat(64),
      findings: [],
      strings: [],
    });
    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: /Nova análise/ }));
    await waitFor(() => expect(screen.getByText('minimal.elf')).toBeTruthy());
    fireEvent.click(screen.getByRole('button', { name: 'Análise estática' }));
    expect(screen.getByText('Não identificada')).toBeTruthy();
    expect(screen.getByText('Nenhuma string ASCII retornada pelo analisador.')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: /Ameaças/ }));
    expect(screen.getByText('Sem classificação automática de risco.')).toBeTruthy();
  });

  it('exports the current report as JSON', async () => {
    vi.mocked(invoke).mockRejectedValueOnce(new Error('browser mode'));
    const createObjectURL = URL.createObjectURL;
    const revokeObjectURL = URL.revokeObjectURL;
    const createSpy = vi.fn(() => 'blob:local-report');
    const revokeSpy = vi.fn();
    Object.defineProperty(URL, 'createObjectURL', { configurable: true, value: createSpy });
    Object.defineProperty(URL, 'revokeObjectURL', { configurable: true, value: revokeSpy });
    const anchorClick = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
    try {
      const { container } = render(<App />);
      selectFile(container, 'report.apk');
      await waitFor(() => expect(screen.getByText('report.apk')).toBeTruthy());
      fireEvent.click(screen.getByRole('button', { name: 'Relatórios' }));
      fireEvent.click(screen.getByRole('button', { name: 'Baixar JSON' }));
      expect(createSpy).toHaveBeenCalledOnce();
      expect(revokeSpy).toHaveBeenCalledWith('blob:local-report');
      expect(anchorClick).toHaveBeenCalledOnce();
    } finally {
      Object.defineProperty(URL, 'createObjectURL', { configurable: true, value: createObjectURL });
      Object.defineProperty(URL, 'revokeObjectURL', { configurable: true, value: revokeObjectURL });
    }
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
