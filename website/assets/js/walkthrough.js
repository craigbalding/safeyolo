// Capability switches on walkthrough pages. Each [data-walk] container holds
// .mx-pick buttons (data-cap), route items (data-caps), request rows (data-ok,
// optional data-why on the reason cell) and [data-capname] labels.
(function () {
  document.querySelectorAll('[data-walk]').forEach(function (walk) {
    var buttons = walk.querySelectorAll('.mx-pick button[data-cap]');
    if (!buttons.length) return;
    function has(list, cap) { return (list || '').split(' ').indexOf(cap) >= 0; }
    function show(cap) {
      buttons.forEach(function (b) { b.setAttribute('aria-pressed', b.dataset.cap === cap ? 'true' : 'false'); });
      walk.querySelectorAll('[data-caps]').forEach(function (item) {
        item.classList.toggle('in', has(item.dataset.caps, cap));
        item.classList.toggle('out', !has(item.dataset.caps, cap));
      });
      walk.querySelectorAll('[data-capname]').forEach(function (label) { label.textContent = cap; });
      walk.querySelectorAll('tr[data-ok]').forEach(function (row) {
        var ok = has(row.dataset.ok, cap), verdict = row.children[1], why = row.children[2];
        if (why.dataset.base === undefined) why.dataset.base = why.textContent;
        var labels = row.closest('table').dataset;
        verdict.textContent = ok ? (labels.yes || 'Allowed') : (labels.no || 'Refused');
        verdict.className = ok ? 'ok' : 'no';
        why.textContent = (!ok && why.dataset.why) ? why.dataset.why : why.dataset.base;
      });
    }
    buttons.forEach(function (b) { b.addEventListener('click', function () { show(b.dataset.cap); }); });
    show(buttons[0].dataset.cap);
  });
})();
