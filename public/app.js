const $ = (id) => document.getElementById(id);
const MAX = 4 * 1024 * 1024;
const RULES = {
  'visual.light_text': 'Texto muito claro', 'visual.low_contrast_text': 'Texto quase sem contraste com o fundo',
  'visual.invisible_text': 'Texto invisível', 'geometry.tiny_text': 'Fonte minúscula', 'geometry.off_page_text': 'Texto fora da página',
  'unicode.invisible_characters': 'Caracteres invisíveis', 'hidden_text': 'Texto marcado como oculto',
  'override_instructions': 'Instrução para ignorar regras', 'role_manipulation': 'Tentativa de mudar o papel da IA',
  'embedded_file': 'Arquivo anexado dentro do PDF',
  'data_exfiltration': 'Pedido para revelar segredos', 'task_redirection': 'Instrução dirigida a uma IA',
};
const SOURCE = { metadata: 'metadados', annotation: 'anotação', form_field: 'campo de formulário', image_alt_text: 'texto alternativo de imagem' };
const LEVEL = { high: 'alta', medium: 'média', low: 'baixa' };
let file = null, report = null;

const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text !== undefined) n.textContent = text; return n; };
const box = (cls, title, text) => { const n = el('article', `finding ${cls}`); n.append(el('h3', '', title), el('p', '', text)); return n; };

function pick(f) {
  report = null; $('save').hidden = true;
  const bad = !f ? '' : !/\.(pdf|docx)$/i.test(f.name) ? 'Envie um arquivo PDF ou DOCX.' : f.size > MAX ? 'O arquivo passa de 4 MB.' : '';
  file = bad ? null : f || null;
  $('name').textContent = file ? file.name : 'Arraste um PDF ou DOCX ou clique para escolher';
  $('go').disabled = !file;
  $('out').replaceChildren(bad ? box('high', 'Arquivo não aceito', bad) : el('p', 'note', file ? 'Pronto para analisar.' : 'Nenhum documento analisado.'));
}

function show(data) {
  const out = $('out');
  const n = data.summary.findings_count;
  out.replaceChildren(n ? box(data.summary.highest_severity, `${n} alerta(s) para revisar`, 'Confira cada trecho antes de enviar o documento para uma IA.')
    : box('ok', 'Nenhum alerta encontrado', 'As regras atuais não acharam nada suspeito. Isso não é garantia de segurança.'));
  if (!data.summary.extracted_characters) out.append(box('medium', 'Nenhum texto extraído', 'Pode ser um documento escaneado. Imagens não são analisadas.'));
  for (const f of data.findings.slice(0, 200)) {
    const item = el('article', `finding ${f.severity}`);
    item.append(el('span', 'tag', `gravidade ${LEVEL[f.severity] || f.severity}`));
    if (f.page) item.append(el('span', 'tag', `página ${f.page}`));
    if (f.evidence && f.evidence.source) item.append(el('span', 'tag', SOURCE[f.evidence.source] || f.evidence.source));
    const key = Object.keys(RULES).find((k) => f.detector_id.endsWith(k));
    item.append(el('h3', '', RULES[key] || f.title), el('p', 'mono', `"${f.text_excerpt}"`));
    out.append(item);
  }
  if (data.clean_text) {
    const card = box('ok', 'Texto visível para enviar à IA', 'Sem os trechos apontados. Leia antes de usar: a limpeza não é garantia.');
    const copy = el('button', 'btn ghost', 'Copiar texto visível');
    copy.addEventListener('click', async () => {
      try { await navigator.clipboard.writeText(data.clean_text); copy.textContent = 'Copiado'; }
      catch { const area = el('textarea'); area.value = data.clean_text; area.rows = 8; area.style.width = '100%'; card.append(area); area.select(); }
    });
    card.append(copy); out.append(card);
  }
  if (n > 200) out.append(el('p', 'note', `Mostrando 200 de ${n}. Baixe o relatório para ver todos.`));
}

$('file').addEventListener('change', (e) => pick(e.target.files[0]));
for (const type of ['dragover', 'dragleave', 'drop']) {
  $('drop').addEventListener(type, (e) => {
    e.preventDefault(); $('drop').classList.toggle('over', type === 'dragover');
    if (type === 'drop') pick(e.dataTransfer.files[0]);
  });
}

$('go').addEventListener('click', async () => {
  $('go').disabled = true; $('out').replaceChildren(el('p', 'note', 'Analisando…'));
  try {
    const body = new FormData(); body.append('file', file);
    const res = await fetch('/v1/scans', { method: 'POST', body });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(res.status === 422 ? 'Arquivo inválido, protegido por senha ou grande demais para analisar.' : `O servidor respondeu ${res.status}.`);
    report = data; show(data); $('save').hidden = false;
  } catch (err) {
    $('out').replaceChildren(box('high', 'Não foi possível analisar', err.message));
  } finally { $('go').disabled = !file; }
});

$('sample').addEventListener('click', async () => {
  const res = await fetch('/exemplo-contrato.pdf');
  pick(new File([await res.blob()], 'exemplo-contrato.pdf', { type: 'application/pdf' }));
  $('go').click();
});

$('save').addEventListener('click', () => {
  const a = el('a');
  a.href = URL.createObjectURL(new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' }));
  a.download = 'docsshield-relatorio.json'; a.click(); URL.revokeObjectURL(a.href);
});
