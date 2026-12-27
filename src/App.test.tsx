import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { invoke, isTauri } from '@tauri-apps/api/core';
import { open } from '@tauri-apps/plugin-dialog';
import App from './App';

vi.mock('@tauri-apps/api/core', () => ({ invoke: vi.fn(), isTauri: vi.fn(() => false) }));
vi.mock('@tauri-apps/plugin-dialog', () => ({ open: vi.fn() }));

const report = {
  name: 'sample.apk',
  kind: 'APK',
  size: 8192,
  sha256: 'a'.repeat(64),
  findings: ['APK reconhecido'],
  strings: ['https://cdn.example.com/update.apk', 'powershell -enc payload'],
  arch: 'DEX',
};

function seedSession(currentReport = report, path: string | null = 'C:\\samples\\sample.apk') {
  localStorage.setItem(
    'sentinel.session.v2',
    JSON.stringify({
      report: currentReport,
      path,
      decompilation: null,
      jadx: null,
      apktool: null,
    }),
  );
}
function nav(label: string) {
  return within(screen.getByRole('navigation', { name: 'Navegação principal' })).getByRole(
    'button',
    {
      name: label,
    },
  );
}
function browserFileInput(container: HTMLElement) {
  const element = container.querySelector('input[type="file"]');
  if (!(element instanceof HTMLInputElement)) throw new Error('File input was not rendered');
  return element;
}

afterEach(() => {
  cleanup();
  localStorage.clear();
  document.documentElement.removeAttribute('data-theme');
  vi.resetAllMocks();
});

describe('Sentinel Lab', () => {
  it('shows readable navigation and routes the top settings button', () => {
    render(<App />);
    expect(screen.getByText('AMOSTRA ATIVA')).toBeTruthy();
    fireEvent.click(screen.getByLabelText('Configurações'));
    expect(screen.getByRole('heading', { name: 'Configurações' })).toBeTruthy();
    expect(screen.getByText('JAVA_HOME')).toBeTruthy();
  });

  it('loads one native sample once and keeps it active across module navigation', async () => {
    vi.mocked(isTauri).mockReturnValue(true);
    vi.mocked(open).mockResolvedValueOnce('C:\\samples\\selected.apk');
    vi.mocked(invoke).mockResolvedValueOnce({ ...report, name: 'selected.apk' });
    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: /Nova amostra/ }));
    await waitFor(() => expect(screen.getAllByText('selected.apk').length).toBeGreaterThan(0));
    expect(invoke).toHaveBeenCalledWith('analyze_path', { path: 'C:\\samples\\selected.apk' });
    fireEvent.click(nav('Análise estática'));
    expect(screen.getByText('APK reconhecido')).toBeTruthy();
    expect(open).toHaveBeenCalledOnce();
    expect(localStorage.getItem('sentinel.session.v2')).toContain('selected.apk');
  });

  it('keeps an empty native selection as a no-op', async () => {
    vi.mocked(isTauri).mockReturnValue(true);
    vi.mocked(open).mockResolvedValueOnce(null);
    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: /Nova amostra/ }));
    await waitFor(() => expect(open).toHaveBeenCalledOnce());
    expect(invoke).not.toHaveBeenCalled();
    expect(screen.queryByRole('status')).toBeNull();
  });

  it('opens the browser picker and imports a browser file into the active session', async () => {
    const click = vi.spyOn(HTMLInputElement.prototype, 'click').mockImplementation(() => {});
    const { container } = render(<App />);
    fireEvent.click(screen.getByRole('button', { name: /Nova amostra/ }));
    expect(click).toHaveBeenCalledOnce();
    const file = new File(['MZdata'], 'browser.exe', { type: 'application/octet-stream' });
    Object.defineProperty(file, 'arrayBuffer', {
      value: async () => new TextEncoder().encode('MZdata').buffer,
    });
    vi.mocked(invoke).mockResolvedValueOnce({ ...report, name: 'browser.exe', kind: 'PE/EXE' });
    fireEvent.change(browserFileInput(container), { target: { files: [file] } });
    await waitFor(() => expect(screen.getAllByText('browser.exe').length).toBeGreaterThan(0));
    expect(JSON.parse(localStorage.getItem('sentinel.session.v2') ?? '{}').path).toBeNull();
  });

  it('shows a file read error from the browser picker', async () => {
    const { container } = render(<App />);
    const file = new File([], 'broken.exe');
    Object.defineProperty(file, 'arrayBuffer', {
      value: () => Promise.reject(new Error('read error')),
    });
    fireEvent.change(browserFileInput(container), { target: { files: [file] } });
    await waitFor(() => expect(screen.getByRole('alert').textContent).toContain('read error'));
  });

  it('uses the same selected APK for JADX without opening another picker', async () => {
    seedSession();
    vi.mocked(isTauri).mockReturnValue(true);
    vi.mocked(invoke).mockResolvedValueOnce({
      name: report.name,
      tool: 'JADX',
      output_dir: 'C:\\sentinel\\recovered\\jadx',
      file_count: 4,
      total_bytes: 2048,
      files: ['sources/MainActivity.java'],
    });
    render(<App />);
    fireEvent.click(nav('Descompilação'));
    fireEvent.click(screen.getByRole('button', { name: 'Executar JADX no APK ativo' }));
    await waitFor(() => expect(screen.getByText('sources/MainActivity.java')).toBeTruthy());
    expect(open).not.toHaveBeenCalled();
    expect(invoke).toHaveBeenCalledWith('decompile_apk_jadx', {
      path: 'C:\\samples\\sample.apk',
      jadxHome: null,
      javaHome: null,
    });
  });

  it('passes configured Ghidra and Java paths for the active PE sample', async () => {
    seedSession({ ...report, name: 'sample.exe', kind: 'PE/EXE' }, 'C:\\samples\\sample.exe');
    localStorage.setItem(
      'sentinel.settings.v2',
      JSON.stringify({
        javaHome: 'C:\\Java\\jdk-25',
        ghidraHome: 'D:\\ghidra_12.2_PUBLIC',
        jadxHome: '',
        apktoolPath: '',
      }),
    );
    vi.mocked(isTauri).mockReturnValue(true);
    vi.mocked(invoke).mockResolvedValueOnce({
      name: 'sample.exe',
      kind: 'PE/EXE',
      tool: 'Ghidra Headless',
      output: 'int main() { return 0; }',
    });
    render(<App />);
    fireEvent.click(nav('Descompilação'));
    fireEvent.click(screen.getByRole('button', { name: 'Descompilar esta amostra' }));
    await waitFor(() => expect(screen.getByText('int main() { return 0; }')).toBeTruthy());
    expect(invoke).toHaveBeenCalledWith('decompile_path', {
      path: 'C:\\samples\\sample.exe',
      ghidraHome: 'D:\\ghidra_12.2_PUBLIC',
      javaHome: 'C:\\Java\\jdk-25',
    });
  });

  it('runs Apktool on the same active APK and shows the returned directory', async () => {
    seedSession();
    vi.mocked(isTauri).mockReturnValue(true);
    vi.mocked(invoke).mockResolvedValueOnce({
      name: report.name,
      tool: 'Apktool',
      output_dir: 'C:\\sentinel\\recovered\\apktool',
      file_count: 7,
      total_bytes: 3072,
      files: ['AndroidManifest.xml', 'smali/MainActivity.smali'],
    });
    render(<App />);
    fireEvent.click(nav('Descompilação'));
    fireEvent.click(screen.getByRole('button', { name: 'Executar Apktool no APK ativo' }));
    await waitFor(() => expect(screen.getByText('AndroidManifest.xml')).toBeTruthy());
    expect(screen.getByText('7 arquivos · 3.0 KB')).toBeTruthy();
    expect(open).not.toHaveBeenCalled();
  });

  it('shows the actual native tool failure and records it in logs', async () => {
    seedSession();
    vi.mocked(isTauri).mockReturnValue(true);
    vi.mocked(invoke).mockRejectedValueOnce('Ghidra falhou: Java 25 não localizado');
    render(<App />);
    fireEvent.click(nav('Descompilação'));
    fireEvent.click(screen.getByRole('button', { name: 'Executar Apktool no APK ativo' }));
    await waitFor(() => expect(screen.getByRole('alert').textContent).toContain('Java 25'));
    expect(invoke).toHaveBeenCalledWith('decode_apktool', {
      path: 'C:\\samples\\sample.apk',
      apktoolPath: null,
      javaHome: null,
    });
    fireEvent.click(nav('Logs'));
    expect(screen.getByText(/Ghidra falhou: Java 25/)).toBeTruthy();
  });

  it('shows an Error object from the Ghidra command without replacing its details', async () => {
    seedSession({ ...report, kind: 'PE/EXE', name: 'sample.exe' }, 'C:\\samples\\sample.exe');
    vi.mocked(isTauri).mockReturnValue(true);
    vi.mocked(invoke).mockRejectedValueOnce(new Error('JDK incorreto para esta versão do Ghidra'));
    render(<App />);
    fireEvent.click(nav('Descompilação'));
    fireEvent.click(screen.getByRole('button', { name: 'Descompilar esta amostra' }));
    await waitFor(() => expect(screen.getByRole('alert').textContent).toContain('JDK incorreto'));
    fireEvent.click(nav('Análise estática'));
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('rejects desktop tools when the saved sample has no native path', async () => {
    seedSession(report, null);
    render(<App />);
    fireEvent.click(nav('Descompilação'));
    fireEvent.click(screen.getByRole('button', { name: 'Executar JADX no APK ativo' }));
    expect(screen.getByRole('alert').textContent).toContain('Selecione um APK como amostra ativa');
    expect(invoke).not.toHaveBeenCalled();
  });

  it('explains desktop-only Ghidra when a browser sample has no path', () => {
    seedSession({ ...report, kind: 'PE/EXE', name: 'browser.exe' }, null);
    render(<App />);
    fireEvent.click(nav('Descompilação'));
    fireEvent.click(screen.getByRole('button', { name: 'Descompilar esta amostra' }));
    expect(screen.getByRole('alert').textContent).toContain('Selecione novamente a amostra');
  });

  it('does not duplicate scan buttons throughout the feature pages', () => {
    seedSession();
    render(<App />);
    fireEvent.click(nav('Ameaças'));
    expect(screen.getAllByRole('button', { name: /Nova amostra/ })).toHaveLength(1);
    expect(screen.getByText(/PowerShell com padrão/)).toBeTruthy();
    fireEvent.click(nav('Rede'));
    expect(screen.getByText('https://cdn.example.com/update.apk')).toBeTruthy();
  });

  it('shows explicit empty states for modules when there is no sample', () => {
    render(<App />);
    fireEvent.click(nav('Análise estática'));
    expect(screen.getByText('Nenhuma amostra ativa')).toBeTruthy();
    fireEvent.click(nav('Comportamento'));
    expect(screen.getByText(/isolamento WSL2 ou VM/)).toBeTruthy();
    fireEvent.click(nav('Rede'));
    expect(screen.getByText('Nenhuma amostra ativa')).toBeTruthy();
    fireEvent.click(nav('Relatórios'));
    expect(screen.getByText('Nenhuma amostra ativa')).toBeTruthy();
  });

  it('shows no threat matches and no network indicators for a clean string set', () => {
    seedSession({ ...report, strings: ['hello from local binary'] });
    render(<App />);
    fireEvent.click(nav('Ameaças'));
    expect(screen.getByText(/Nenhuma correspondência/)).toBeTruthy();
    fireEvent.click(nav('Rede'));
    expect(screen.getByText(/Nenhum indicador textual reconhecido/)).toBeTruthy();
  });

  it('persists the active sample when switching pages and exporting reports', async () => {
    seedSession();
    const originalCreate = URL.createObjectURL;
    const originalRevoke = URL.revokeObjectURL;
    const create = vi.fn(() => 'blob:report');
    const revoke = vi.fn();
    Object.defineProperty(URL, 'createObjectURL', { configurable: true, value: create });
    Object.defineProperty(URL, 'revokeObjectURL', { configurable: true, value: revoke });
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
    try {
      render(<App />);
      fireEvent.click(nav('Análise estática'));
      expect(screen.getByText('APK reconhecido')).toBeTruthy();
      fireEvent.click(nav('Relatórios'));
      fireEvent.click(screen.getByRole('button', { name: 'Exportar JSON' }));
      expect(create).toHaveBeenCalledOnce();
      expect(click).toHaveBeenCalledOnce();
      expect(revoke).toHaveBeenCalledWith('blob:report');
    } finally {
      Object.defineProperty(URL, 'createObjectURL', { configurable: true, value: originalCreate });
      Object.defineProperty(URL, 'revokeObjectURL', { configurable: true, value: originalRevoke });
    }
  });

  it('adds saved decompilation and Android outputs as report links', () => {
    localStorage.setItem(
      'sentinel.session.v2',
      JSON.stringify({
        report,
        path: 'C:\\samples\\sample.apk',
        decompilation: null,
        jadx: {
          name: report.name,
          tool: 'JADX',
          output_dir: 'C:\\out\\jadx',
          file_count: 1,
          total_bytes: 10,
          files: ['A.java'],
        },
        apktool: {
          name: report.name,
          tool: 'Apktool',
          output_dir: 'C:\\out\\apktool',
          file_count: 1,
          total_bytes: 10,
          files: ['AndroidManifest.xml'],
        },
      }),
    );
    render(<App />);
    fireEvent.click(nav('Relatórios'));
    fireEvent.click(screen.getByRole('button', { name: /Saída JADX/ }));
    expect(screen.getByRole('heading', { name: 'Descompilação' })).toBeTruthy();
  });

  it('opens the static section from the report and clears visible logs', () => {
    seedSession();
    localStorage.setItem(
      'sentinel.logs.v2',
      JSON.stringify([{ id: 'log-clear', time: 'agora', kind: 'info', message: 'evento local' }]),
    );
    render(<App />);
    fireEvent.click(nav('Relatórios'));
    fireEvent.click(screen.getByRole('button', { name: 'Abrir análise estática do relatório' }));
    expect(screen.getByRole('heading', { name: 'Análise estática' })).toBeTruthy();
    fireEvent.click(nav('Logs'));
    fireEvent.click(screen.getByRole('button', { name: 'Limpar logs' }));
    expect(screen.getByText('Nenhum evento registrado nesta sessão.')).toBeTruthy();
  });

  it('saves and applies the light theme', () => {
    render(<App />);
    fireEvent.click(screen.getByLabelText('Configurações'));
    fireEvent.change(screen.getByLabelText('Tema'), { target: { value: 'light' } });
    expect(document.documentElement.dataset.theme).toBe('light');
    expect(localStorage.getItem('sentinel.theme.v1')).toContain('light');
  });

  it('loads malformed stored settings safely and lets a user set the Ghidra path', async () => {
    localStorage.setItem('sentinel.settings.v2', '{not-json');
    vi.mocked(open).mockResolvedValueOnce('D:\\ghidra_12.2_PUBLIC');
    render(<App />);
    fireEvent.click(screen.getByLabelText('Configurações'));
    fireEvent.click(screen.getAllByRole('button', { name: 'Escolher pasta' })[1]);
    await waitFor(() =>
      expect((screen.getByLabelText('GHIDRA_HOME') as HTMLInputElement).value).toBe(
        'D:\\ghidra_12.2_PUBLIC',
      ),
    );
    fireEvent.click(screen.getByRole('button', { name: 'Salvar caminhos' }));
    expect(JSON.parse(localStorage.getItem('sentinel.settings.v2') ?? '{}').ghidraHome).toBe(
      'D:\\ghidra_12.2_PUBLIC',
    );
  });

  it('updates tool paths from text fields and reports a path picker error', async () => {
    vi.mocked(open).mockRejectedValueOnce('dialog indisponível');
    render(<App />);
    fireEvent.click(screen.getByLabelText('Configurações'));
    fireEvent.change(screen.getByLabelText('JADX_HOME'), {
      target: { value: 'C:\\Program Files\\jadx-gui' },
    });
    fireEvent.click(screen.getAllByRole('button', { name: 'Escolher pasta' })[2]);
    await waitFor(() =>
      expect(screen.getByRole('alert').textContent).toContain('dialog indisponível'),
    );
    expect((screen.getByLabelText('JADX_HOME') as HTMLInputElement).value).toBe(
      'C:\\Program Files\\jadx-gui',
    );
  });

  it('clears app data through the Tauri command after confirmation', async () => {
    seedSession();
    vi.mocked(isTauri).mockReturnValue(true);
    vi.mocked(invoke).mockResolvedValueOnce(undefined);
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    render(<App />);
    fireEvent.click(screen.getByLabelText('Configurações'));
    fireEvent.click(screen.getByRole('button', { name: /Limpar histórico/ }));
    await waitFor(() => expect(invoke).toHaveBeenCalledWith('clear_recovered_outputs'));
    await waitFor(() => expect(screen.getByText('Nenhuma selecionada')).toBeTruthy());
  });

  it('keeps app data when the reset confirmation is declined', () => {
    seedSession();
    vi.spyOn(window, 'confirm').mockReturnValue(false);
    render(<App />);
    fireEvent.click(screen.getByLabelText('Configurações'));
    fireEvent.click(screen.getByRole('button', { name: /Limpar histórico/ }));
    expect(screen.getByText('sample.apk')).toBeTruthy();
    expect(invoke).not.toHaveBeenCalled();
  });

  it('clears persisted sample and logs from settings', () => {
    seedSession();
    localStorage.setItem(
      'sentinel.logs.v2',
      JSON.stringify([{ id: '1', message: 'old', kind: 'info' }]),
    );
    render(<App />);
    fireEvent.click(screen.getByLabelText('Configurações'));
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    fireEvent.click(screen.getByRole('button', { name: /Limpar histórico/ }));
    expect(localStorage.getItem('sentinel.session.v2')).toBeNull();
    expect(localStorage.getItem('sentinel.logs.v2')).toBeNull();
    expect(screen.getByText('Nenhuma selecionada')).toBeTruthy();
  });

  it('opens search from the top bar and navigates to a matching section', () => {
    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: 'Buscar seção' }));
    fireEvent.change(screen.getByRole('textbox', { name: 'Buscar seção' }), {
      target: { value: 'Logs' },
    });
    fireEvent.keyDown(screen.getByRole('textbox', { name: 'Buscar seção' }), { key: 'Enter' });
    expect(screen.getByRole('heading', { name: 'Logs' })).toBeTruthy();
  });

  it('opens activity notifications and routes to Logs', () => {
    localStorage.setItem(
      'sentinel.logs.v2',
      JSON.stringify([
        { id: 'log-1', time: 'agora', kind: 'success', message: 'Análise concluída' },
      ]),
    );
    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: 'Notificações' }));
    expect(screen.getByText('Análise concluída')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Abrir logs' }));
    expect(screen.getByRole('heading', { name: 'Logs' })).toBeTruthy();
  });

  it('copies an extracted network indicator when clipboard is available', async () => {
    seedSession();
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText },
    });
    render(<App />);
    fireEvent.click(nav('Rede'));
    fireEvent.click(screen.getByRole('button', { name: 'Copiar' }));
    await waitFor(() =>
      expect(writeText).toHaveBeenCalledWith('https://cdn.example.com/update.apk'),
    );
  });

  it('loads invalid saved session data without crashing', () => {
    localStorage.setItem('sentinel.session.v2', 'bad json');
    render(<App />);
    expect(screen.getByText('Nenhuma selecionada')).toBeTruthy();
  });
});
