const dialog = document.querySelector('#search');
const trigger = document.querySelector('#open-search');
const input = dialog.querySelector('input');
const suggestions = dialog.querySelector('#search-suggestions');
const status = dialog.querySelector('[role=status]');
const results = dialog.querySelector('#search-results');

const sections = {
  'how-it-works': 'How it works', journey: 'Journey', cli: 'CLI reference',
  dispatch: 'Dispatch', snapshots: 'Dispatch', topics: 'Topics',
};

function renderMatch(match, label) {
  const link = document.createElement('a');
  link.href = match.url;
  const badge = document.createElement('small');
  badge.textContent = label;
  const title = document.createElement('strong');
  title.textContent = match.title;
  const snippet = document.createElement('span');
  // Only interpret Pagefind's highlight markers, never HTML from the excerpt.
  match.excerpt.split(/<\/?mark>/).forEach((part, i) => {
    const node = i % 2 ? document.createElement('mark') : document.createTextNode('');
    node.textContent = part;
    snippet.append(node);
  });
  link.append(badge, title, snippet);
  results.append(link);
}

let searchIndex;
let searchQueue = Promise.resolve();
async function loadSearchPages(term) {
  const pagefind = await import('/pagefind/pagefind.js');
  const originalFetch = window.fetch;
  let failed = false;
  // Pagefind 1.6 swallows index-chunk errors. Observe its requests in this
  // context, and serialize searches while this scoped observer is installed.
  window.fetch = async (...args) => {
    const url = new URL(args[0] instanceof Request ? args[0].url : args[0], location.href);
    const required = url.origin === location.origin && url.pathname.startsWith('/pagefind/');
    try {
      const response = await originalFetch(...args);
      if (required) {
        if (!response.ok) failed = true;
        // Pagefind can also swallow a failure while reading the response body.
        else await response.clone().arrayBuffer();
      }
      return response;
    } catch (error) {
      if (required) failed = true;
      throw error;
    }
  };
  try {
    searchIndex ||= pagefind.createInstance({ noWorker: true });
    const { results: hits } = await searchIndex.search(term);
    const pages = await Promise.all(hits.map(hit => hit.data().catch(() => {
      failed = true;
      return null;
    })));
    if (failed) throw new Error('Search index could not load');
    return pages;
  } catch (error) {
    await searchIndex?.destroy();
    searchIndex = null;
    throw error;
  } finally {
    window.fetch = originalFetch;
  }
}

async function search(query) {
  try {
    const term = query.toLowerCase().replace(/^safeyolo\s+/, '');
    const words = term.split(/\s+/);
    const request = searchQueue.then(() => loadSearchPages(term));
    searchQueue = request.catch(() => {});
    const pages = await request;
    if (input.value.trim() !== query) return;

    // Pagefind returns one page for the entire CLI. Rank its commands independently.
    const matches = [];
    for (const page of pages) {
      const section = page.url.split('/')[1];
      const label = sections[section] || 'SafeYOLO';
      for (const match of page.sub_results) {
        // A page can match separate words in completely unrelated sections.
        const name = match.title.toLowerCase();
        if (words.length > 1 || term.startsWith('-')) {
          const text = name + ' ' + match.plain_excerpt.toLowerCase();
          if (!words.every(word => text.includes(word))) continue;
        }
        let rank = label === 'Dispatch' ? 4 : 3;
        if (section === 'cli') {
          if (name === term || term.startsWith('-')) rank = 0;
          else if (name.startsWith(term + ' ')) rank = 2;
        } else if (label !== 'Dispatch' && name.includes(term)) rank = 1;
        matches.push({ match, label, rank });
      }
    }
    matches.sort((a, b) => a.rank - b.rank);
    results.replaceChildren();
    for (const { match, label } of matches) renderMatch(match, label);
    status.textContent = matches.length
      ? matches.length + (matches.length === 1 ? ' result' : ' results')
      : 'No results. Try a shorter phrase or a command name.';
  } catch {
    if (input.value.trim() === query) status.textContent = 'Search could not load. Please try again.';
  }
}

let timer;
function update() {
  clearTimeout(timer);
  const query = input.value.trim();
  suggestions.hidden = Boolean(query);
  results.replaceChildren();
  status.textContent = query ? 'Searching…' : '';
  if (query) timer = setTimeout(() => search(query), 120);
}

function openSearch() {
  dialog.showModal();
  input.focus();
  input.select();
  results.scrollTop = 0;
}

trigger.hidden = false;
trigger.addEventListener('click', openSearch);
input.addEventListener('input', update);
suggestions.addEventListener('click', event => {
  if (event.target.tagName !== 'BUTTON') return;
  input.value = event.target.textContent;
  input.focus();
  update();
});
dialog.querySelector('#close-search').onclick = () => dialog.close();
results.addEventListener('click', event => {
  if (event.target.closest('a')) dialog.close();
});
dialog.querySelector('form').onsubmit = event => {
  event.preventDefault();
  results.firstElementChild?.click();
};

document.addEventListener('keydown', event => {
  if (event.isComposing || event.altKey || event.defaultPrevented) return;
  if (dialog.open) {
    if (event.key === 'Escape') {
      event.preventDefault();
      dialog.close();
      if (document.activeElement === document.body || dialog.contains(document.activeElement)) trigger.focus();
      return;
    }
    if (!['ArrowDown', 'ArrowUp'].includes(event.key)) return;
    event.preventDefault();
    const current = results.querySelector('a:focus');
    const next = event.key === 'ArrowDown'
      ? (current ? current.nextElementSibling : results.firstElementChild)
      : (current ? current.previousElementSibling : results.lastElementChild);
    (next || input).focus();
    return;
  }
  if (event.target.closest('input, textarea, select, [contenteditable]')) return;
  const modifier = event.ctrlKey || event.metaKey;
  if ((modifier && event.key.toLowerCase() === 'k') || (!modifier && event.key === '/')) {
    event.preventDefault();
    openSearch();
  }
});
