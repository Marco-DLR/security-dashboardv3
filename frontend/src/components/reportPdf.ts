// Exporta un reporte mensual a PDF (carta) sin pasar por el diálogo de impresión.
// Clona el panel en un contenedor fuera de pantalla con el estilo claro `.pdf-export`,
// lo rasteriza y lo pagina cortando solo entre bloques, filas o renglones de tabla.

const PAGE_WIDTH_PX = 816; // carta a 96 ppp: 8.5 in
const PAGE_HEIGHT_PX = 1056; // 11 in
const PX_TO_PT = 0.75;
const TOP_MARGIN_PX = 46; // ~12 mm en páginas 2+
const BOTTOM_MARGIN_PX = 50; // espacio para el pie de página
const SCALE = 2;

// Elementos que nunca deben quedar partidos entre dos páginas.
const ATOMIC_SELECTOR = [
  '.monthly-report-print-brand', '.monthly-report-heading', '.monthly-report-meta', '.monthly-report-metrics .metric-card',
  '.monthly-report-list h3', '.monthly-report-list > div:not(.table-scroll) > div', '.monthly-report-list > p',
  '.monthly-report-events tr', '.monthly-report-footnote',
].join(',');

function breakPoints(root: HTMLElement) {
  const origin = root.getBoundingClientRect().top;
  const boxes = Array.from(root.querySelectorAll<HTMLElement>(ATOMIC_SELECTOR)).map((element) => {
    const rect = element.getBoundingClientRect();
    return { top: rect.top - origin, bottom: rect.bottom - origin };
  });
  const candidates = new Set<number>();
  boxes.forEach(({ top, bottom }) => { candidates.add(Math.floor(top)); candidates.add(Math.ceil(bottom)); });
  return Array.from(candidates)
    .filter((y) => !boxes.some(({ top, bottom }) => y > top + 1 && y < bottom - 1))
    .sort((a, b) => a - b);
}

function paginate(totalHeight: number, breaks: number[]) {
  const slices: Array<{ start: number; end: number }> = [];
  let start = 0;
  let first = true;
  while (start < totalHeight - 1) {
    const available = PAGE_HEIGHT_PX - BOTTOM_MARGIN_PX - (first ? 0 : TOP_MARGIN_PX);
    const limit = start + available;
    if (limit >= totalHeight) {
      slices.push({ start, end: totalHeight });
      break;
    }
    // Último corte seguro que llene al menos un tercio de la página; si no hay, corte duro.
    const safe = breaks.filter((y) => y > start + available / 3 && y <= limit);
    const end = safe.length ? safe[safe.length - 1] : limit;
    slices.push({ start, end });
    start = end;
    first = false;
  }
  return slices;
}

export async function downloadReportPdf(panel: HTMLElement, filename: string) {
  const [{ default: html2canvas }, { jsPDF }] = await Promise.all([import('html2canvas'), import('jspdf')]);

  const host = document.createElement('div');
  host.className = 'pdf-export';
  host.style.width = `${PAGE_WIDTH_PX}px`;
  const clone = panel.cloneNode(true) as HTMLElement;
  clone.removeAttribute('id');
  clone.querySelectorAll('[id]').forEach((element) => element.removeAttribute('id'));
  host.appendChild(clone);
  document.body.appendChild(host);

  try {
    await document.fonts.ready;
    await Promise.all(Array.from(clone.querySelectorAll('img')).map((image) => image.complete ? Promise.resolve() : new Promise((resolve) => { image.onload = image.onerror = resolve; })));

    // Recorta el relleno inferior para no generar una última página vacía.
    const origin = clone.getBoundingClientRect().top;
    const lastContent = Math.max(0, ...Array.from(clone.querySelectorAll<HTMLElement>(ATOMIC_SELECTOR)).map((element) => element.getBoundingClientRect().bottom - origin));
    const totalHeight = Math.ceil(Math.min(clone.getBoundingClientRect().height, lastContent + 24));
    const slices = paginate(totalHeight, breakPoints(clone));
    const canvas = await html2canvas(clone, { scale: SCALE, backgroundColor: '#ffffff', useCORS: true, logging: false, width: PAGE_WIDTH_PX, windowWidth: PAGE_WIDTH_PX });

    const pdf = new jsPDF({ unit: 'pt', format: 'letter', orientation: 'portrait', compress: true });
    const pageWidthPt = pdf.internal.pageSize.getWidth();
    const pageHeightPt = pdf.internal.pageSize.getHeight();

    slices.forEach(({ start, end }, index) => {
      const slice = document.createElement('canvas');
      slice.width = canvas.width;
      slice.height = Math.max(1, Math.round((end - start) * SCALE));
      const context = slice.getContext('2d');
      if (!context) throw new Error('El navegador no permitió dibujar el PDF.');
      context.fillStyle = '#ffffff';
      context.fillRect(0, 0, slice.width, slice.height);
      context.drawImage(canvas, 0, Math.round(start * SCALE), canvas.width, slice.height, 0, 0, slice.width, slice.height);

      if (index > 0) pdf.addPage();
      const top = index === 0 ? 0 : TOP_MARGIN_PX * PX_TO_PT;
      pdf.addImage(slice.toDataURL('image/jpeg', 0.92), 'JPEG', 0, top, pageWidthPt, (end - start) * PX_TO_PT, undefined, 'FAST');
      pdf.setFont('helvetica', 'normal');
      pdf.setFontSize(7);
      pdf.setTextColor(96, 113, 123);
      pdf.text('YANKUILOTL SOC · Reporte mensual', 14 * 2.835, pageHeightPt - 18);
      pdf.text(`Página ${index + 1} de ${slices.length}`, pageWidthPt - 14 * 2.835, pageHeightPt - 18, { align: 'right' });
    });

    pdf.save(filename);
  } finally {
    host.remove();
  }
}
