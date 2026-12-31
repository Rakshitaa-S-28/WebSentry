// Synthetic vulnerable JavaScript fixture for Stage 6D Semgrep testing.
export function renderNote(el, untrustedHtml, expr) {
  el.innerHTML = untrustedHtml;
  return eval(expr);
}
