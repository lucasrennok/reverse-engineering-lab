export type Row = { key: string; name: string; depth: number; folder: boolean; open: boolean };

/**
 * Transforma uma lista de caminhos em linhas de árvore, só com o que está aberto.
 * Pastas com um único filho são unidas ("com/exemplo/app"), como em editores de código.
 */
export function rows(paths: string[], open: ReadonlySet<string>): Row[] {
  type Node = { folders: Map<string, Node>; files: string[] };
  const make = (): Node => ({ folders: new Map(), files: [] });
  const root = make();
  for (const path of paths) {
    const parts = path.split('/');
    const file = parts.pop()!;
    let node = root;
    for (const part of parts) {
      let next = node.folders.get(part);
      if (!next) node.folders.set(part, (next = make()));
      node = next;
    }
    node.files.push(file);
  }
  const out: Row[] = [];
  const visit = (node: Node, prefix: string, depth: number) => {
    for (const [first, child] of [...node.folders].sort(([a], [b]) => a.localeCompare(b))) {
      let name = first;
      let current = child;
      while (current.files.length === 0 && current.folders.size === 1) {
        const [[next, only]] = [...current.folders];
        name += `/${next}`;
        current = only;
      }
      const key = prefix + name;
      const isOpen = open.has(key);
      out.push({ key, name, depth, folder: true, open: isOpen });
      if (isOpen) visit(current, `${key}/`, depth + 1);
    }
    for (const file of node.files) {
      out.push({ key: prefix + file, name: file, depth, folder: false, open: false });
    }
  };
  visit(root, '', 0);
  return out;
}

/** Todas as pastas que contêm o arquivo, para abrir a árvore até ele. */
export function parents(path: string): string[] {
  const parts = path.split('/').slice(0, -1);
  return parts.map((_, index) => parts.slice(0, index + 1).join('/'));
}
