/* Visionneuse mobile : sur téléphone / tablette (ou appli installée sur
   l'écran d'accueil), les liens vers un PDF, un document, un plan ou une photo
   s'ouvrent dans la page /visionneuse de l'appli (barre « ← Retour »,
   Partager, Télécharger) au lieu du lecteur plein écran du téléphone, d'où
   l'on ne pouvait plus revenir. Sur ordinateur, rien ne change.
   Les liens de téléchargement (?dl=1 ou attribut download) ne sont pas touchés. */
(function () {
  var mobile = (window.matchMedia && (matchMedia('(display-mode: standalone)').matches ||
                matchMedia('(pointer: coarse)').matches)) || window.navigator.standalone === true;
  if (!mobile) return;
  var MOTIFS = [
    /^\/bons\/\d+\/pdf$/,
    /^\/audits\/\d+\/pdf$/,
    /^\/demandes\/\d+\/pdf$/,
    /^\/propositions\/\d+\/pdf$/,
    /^\/portail\/[^\/]+\/bon\/\d+\/pdf$/,
    /^\/portail\/[^\/]+\/audits\/\d+\/pdf$/,
    /^\/documents\/\d+\/voir$/,
    /^\/portail\/[^\/]+\/documents\/\d+\/voir$/,
    /^\/clients\/plans\/\d+$/,
    /^\/bons\/photos\/\d+$/,
    /^\/static\/.+\.pdf$/i
  ];
  document.addEventListener('click', function (e) {
    if (e.defaultPrevented || e.button > 0 || e.metaKey || e.ctrlKey) return;
    var a = e.target.closest ? e.target.closest('a[href]') : null;
    if (!a || a.hasAttribute('download')) return;
    var u;
    try { u = new URL(a.getAttribute('href'), location.href); } catch (err) { return; }
    if (u.origin !== location.origin || u.searchParams.get('dl')) return;
    if (!MOTIFS.some(function (r) { return r.test(u.pathname); })) return;
    e.preventDefault();
    var titre = (a.getAttribute('title') || a.textContent || '').replace(/\s+/g, ' ').trim().slice(0, 80);
    location.href = '/visionneuse?src=' + encodeURIComponent(u.pathname + u.search) +
                    (titre ? '&titre=' + encodeURIComponent(titre) : '');
  });
})();
