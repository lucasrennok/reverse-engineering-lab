// Decide a próxima versão pelos commits (Conventional Commits) e escreve as notas da release.
// Uso no GitHub Actions: node scripts/release.mjs notas.md
import { execFileSync } from 'node:child_process';
import { appendFileSync, readFileSync, writeFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const SUBJECT = /^(\w+)(?:\([^)]*\))?(!)?: (.+)$/;

const read = (subject) => {
  const [, type = '', breaking = '', text = subject] = SUBJECT.exec(subject) ?? [];
  return { type, breaking: !!breaking, text };
};

/** Versão seguinte, ou vazio quando nada mudou para quem usa o app (só docs, testes, ci...). */
export function nextVersion(last, subjects) {
  const commits = subjects.map(read);
  const [major, minor, patch] = last.split('.').map(Number);
  const breaking = commits.some((commit) => commit.breaking);
  // Antes da 1.0, uma quebra de compatibilidade sobe o número do meio.
  if (breaking && major > 0) return `${major + 1}.0.0`;
  if (breaking || commits.some((commit) => commit.type === 'feat'))
    return `${major}.${minor + 1}.0`;
  if (commits.some((commit) => ['fix', 'perf'].includes(commit.type)))
    return `${major}.${minor}.${patch + 1}`;
  return '';
}

export function notes(subjects, first) {
  const commits = subjects.map(read);
  const list = (title, types) => {
    const items = commits.filter((commit) => types.includes(commit.type));
    return items.length ? [`## ${title}`, '', ...items.map((item) => `- ${item.text}`), ''] : [];
  };
  return [
    'Baixe o **Sentinel-Lab-instalador.exe** abaixo e abra. Funciona no Windows 10 e 11, de 64 bits.',
    '',
    'O instalador ainda não tem assinatura digital, então o Windows pode avisar que não reconhece o app. ' +
      'Para conferir se o arquivo é o mesmo que o GitHub gerou, compare com o `SHA256SUMS.txt`: ' +
      '`Get-FileHash Sentinel-Lab-instalador.exe`.',
    '',
    ...(first
      ? ['Primeira versão com instalador. O que o app faz está no README.', '']
      : [...list('Novidades', ['feat']), ...list('Correções', ['fix', 'perf'])]),
  ].join('\n');
}

function main(target) {
  const git = (...args) => execFileSync('git', args, { encoding: 'utf8' }).trim();
  const tag = git('tag', '--list', 'v[0-9]*', '--merged', 'HEAD', '--sort=-v:refname').split(
    '\n',
  )[0];
  const range = tag ? `${tag}..HEAD` : 'HEAD';
  const subjects = git('log', '--no-merges', '--format=%s', range).split('\n').filter(Boolean);
  const version = tag
    ? nextVersion(tag.slice(1), subjects)
    : JSON.parse(readFileSync('package.json', 'utf8')).version;
  writeFileSync(target, notes(subjects, !tag));
  if (process.env.GITHUB_OUTPUT) appendFileSync(process.env.GITHUB_OUTPUT, `version=${version}\n`);
  console.log(version ? `Próxima versão: ${version}` : 'Nada para publicar');
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href)
  main(process.argv[2] ?? 'notas.md');
