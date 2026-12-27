import React from 'react';
import ReactDOM from 'react-dom/client';
import '@fontsource-variable/atkinson-hyperlegible-next';
import '@fontsource-variable/atkinson-hyperlegible-mono';
import './style.css';
import { call } from './api';
import { AppProvider } from './store';
import App from './App';

// Falhas da própria interface também aparecem na página Erros.
const report = (text: string, detail: string) =>
  void call('reportProblem', { text, detail }).catch(() => {});
window.addEventListener('error', (event) => {
  const stack = event.error instanceof Error ? (event.error.stack ?? '') : '';
  report(event.message, stack);
});
window.addEventListener('unhandledrejection', (event) => {
  report('Falha em uma tarefa da interface', String(event.reason));
});

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <AppProvider>
      <App />
    </AppProvider>
  </React.StrictMode>,
);
