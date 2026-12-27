import { useMemo } from 'react';
import { bytes } from '../format';
import { useApp } from '../store';

/**
 * Faixa que representa o arquivo inteiro, do primeiro ao último byte. A cor diz o que há em cada
 * trecho, a altura mostra a entropia e o marcador acompanha o que está aberto na tela.
 */
export function FileMap() {
  const { sample, go, focus } = useApp();
  const cells = useMemo(() => {
    // Dentro de um APK ou ZIP tudo já vem compactado; vermelho ali não diria nada.
    const packed = (entropy: number) => !!sample?.sections.length && entropy > 7.2;
    return sample?.map.map((cell) => (
      <button
        key={cell.offset}
        tabIndex={-1}
        className={`cell area-${cell.area}`}
        title={`${cell.name}\nPosição 0x${cell.offset.toString(16)}\nEntropia ${cell.entropy.toFixed(1).replace('.', ',')} de 8`}
        onClick={() => go({ page: 'bytes', offset: cell.offset })}
      >
        <span
          className={packed(cell.entropy) ? 'hot' : ''}
          style={{ height: `${12 + cell.entropy * 11}%` }}
        />
      </button>
    ));
  }, [go, sample]);
  if (!sample) return null;
  return (
    <div className="file-map" aria-label={`Mapa do arquivo, ${bytes(sample.size)}`} role="group">
      {cells}
      {focus !== null && (
        <i className="marker" style={{ left: `${Math.min(99.8, (focus / sample.size) * 100)}%` }} />
      )}
    </div>
  );
}
