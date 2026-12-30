// Aviso de cookies/armazenamento essencial. Sem rastreamento: só guarda a escolha do aviso.
(function () {
  var KEY = 'docsshield-aviso-privacidade';
  try { if (localStorage.getItem(KEY)) return; } catch (e) { return; }
  var bar = document.createElement('div');
  bar.setAttribute('role', 'region'); bar.setAttribute('aria-label', 'Aviso de cookies');
  bar.style.cssText = 'position:fixed;left:12px;right:12px;bottom:12px;z-index:9999;max-width:720px;margin:0 auto;background:#141a22;color:#f2f5f8;border-radius:12px;padding:14px 16px;font:14px/1.5 system-ui,sans-serif;box-shadow:0 8px 30px rgba(0,0,0,.35)';
  bar.innerHTML = '<strong>Privacidade:</strong> usamos apenas cookies e armazenamento local essenciais para o site funcionar, sem publicidade nem rastreamento. ' +
    '<a href="privacidade.html" style="color:#8ecbff">Privacidade</a> · <a href="termos.html" style="color:#8ecbff">Termos</a> · <a href="cookies.html" style="color:#8ecbff">Cookies</a> ' +
    '<button type="button" style="margin-left:10px;padding:8px 16px;border:0;border-radius:8px;background:#2f9e6e;color:#fff;font-weight:600;cursor:pointer">Entendi</button>';
  bar.querySelector('button').addEventListener('click', function () {
    try { localStorage.setItem(KEY, new Date().toISOString()); } catch (e) {}
    bar.remove();
  });
  (document.body || document.documentElement).appendChild(bar);
})();
