'use strict';
const report = JSON.parse(document.getElementById('report').textContent);
const pages = report.timelines || [], attempts = report.ci || [], investigations = report.investigations || [];
const byId = new Map([...pages, ...attempts, ...investigations].map(x => [x.local_ref, x]));
const filter = document.getElementById('filter'), state = document.getElementById('state');
const list = document.getElementById('list'), detail = document.getElementById('detail');
const label = v => v === null || v === undefined ? 'unknown' : String(v);
const duration = v => typeof v === 'number' ? `${v / 1000} s (${v} ms)` : 'unknown';
function node(tag, value, parent) {
  const el = document.createElement(tag);
  if (value !== undefined) el.textContent = label(value);
  if (parent) parent.append(el);
  return el;
}
function link(parent, text, ref) {
  const a = node('a', text, parent);
  a.href = ref.startsWith('#') || /^https?:\/\//.test(ref) ? ref : '#';
  return a;
}
function local(parent, text, ref) { if (byId.has(ref)) return link(parent, text, `#${ref}`); return node('span', 'evidence unavailable', parent); }
function data(parent, value) { node('pre', JSON.stringify(value, null, 2), parent); }
function table(parent, headings, values) {
  const t = node('table', undefined, parent), h = node('tr', undefined, node('thead', undefined, t));
  headings.forEach(v => node('th', v, h));
  const body = node('tbody', undefined, t);
  values.forEach(row => { const tr = node('tr', undefined, body); row.forEach(v => { const td = node('td', undefined, tr); if (typeof v === 'function') v(td); else td.textContent = label(v); }); });
  return t;
}
function phase(parent, title, value, total) {
  node('p', `${title}: ${duration(value)}`, parent);
  if (typeof value !== 'number' || !(total > 0)) return;
  const bar = node('div', undefined, parent); bar.className = 'bar'; bar.setAttribute('aria-hidden', 'true');
  node('span', undefined, bar).style.width = `${Math.max(0, Math.min(100, 100 * value / total))}%`;
}
const context = report.audience === 'operator_only' ? 'operator only. Local generation grants no publication authority.' : 'selected report. This file grants no access to its source records.';
document.getElementById('context').textContent = `Audience: ${context} Exported ${new Date(report.exported_at).toISOString()}. Evidence cutoff ${report.observed_at === null ? 'unavailable' : new Date(report.observed_at).toISOString()}. ${report.status}. Reopening does not refresh evidence.`;
document.getElementById('evidence').textContent = JSON.stringify(report, null, 2);
for (const value of [...new Set(pages.map(p => p.monitor_state))].sort()) { const opt = node('option', value, state); opt.value = value; }
function card(title, description, ref) {
  const el = node('section', undefined, document.getElementById('highlights')); el.className = 'card';
  node('h2', title, el); node('p', description, el); if (ref) local(el, 'Open evidence', ref);
}
card('Oldest actionable wait', report.oldest_wait ? `${duration(report.oldest_wait.elapsed_ms)} · ${report.oldest_wait.kind}` : 'No evidenced actionable wait in this selection.', report.oldest_wait?.work_ref);
card('Largest evidenced delay', duration(report.largest_delay_ms), report.largest_delay?.work_ref);
card('Investigation needing disposition', report.next_investigation ? 'A recorded investigation needs disposition.' : 'Unavailable without a recorded investigation link.', report.next_investigation);
let savedFocus = null, savedScroll = 0;
function renderList() {
  list.replaceChildren();
  const selected = pages.filter(p => (!state.value || p.monitor_state === state.value) && `${p.current?.title} ${p.work_id} ${p.monitor_state}`.toLowerCase().includes(filter.value.toLowerCase()));
  if (!selected.length) { node('p', 'No Work in this audience and filter.', list); return; }
  table(list, ['Work and exact output', 'State and source', 'Actionable wait'], selected.map(p => [
    td => { local(td, p.current?.title || p.local_ref, p.local_ref); node('p', p.current?.target_ref || 'Output unavailable', td); },
    `${p.monitor_state} · ${p.source?.freshness || 'unavailable'} · ${p.source?.recorder || 'unknown source'}`,
    td => { for (const w of p.pending || []) { node('p', `${w.action.kind} · ${duration(w.open_age_ms)}`, td); if (w.cause?.blocker_ref) local(td, 'Trace the blocker', w.cause.blocker_ref); else node('p', 'Cause unknown', td); } }
  ]));
}
function back(parent) { const a = link(parent, '← Back to filtered Work', '#'); a.className = 'back'; }
function work(p) {
  node('h1', p.current?.title || p.local_ref, detail);
  node('p', `${p.monitor_state} · ${p.source?.freshness || 'unavailable'} · ${p.source?.recorder || 'unknown'}`, detail);
  node('p', `${p.work_id} · version ${label(p.current?.version)} · output ${label(p.current?.target_generation)}`, detail);
  if (p.current?.target_ref) link(detail, 'Exact output', p.current.target_ref);
  if (p.current?.external_ref) { node('span', ' · ', detail); link(detail, 'Issue or PR', p.current.external_ref); }
  node('h2', 'Elapsed and work', detail);
  for (const [name, value] of Object.entries(p.durations || {})) if (name !== 'limits') phase(detail, name.replaceAll('_', ' '), value, p.durations.assignment_to_integration_ms);
  node('p', p.durations?.limits, detail).className = 'limits';
  node('h2', 'Actionable waits', detail);
  for (const wait of p.pending || []) {
    node('h3', `${wait.action.kind} · attempt ${label(wait.action.claim_generation)}`, detail);
    phase(detail, 'Ready to first observed access', wait.ready_to_access_ms, wait.open_age_ms);
    phase(detail, 'Still open at cutoff', wait.open_age_ms, wait.open_age_ms);
    node('p', `Next actor: ${label(wait.action.participant?.id)}. Cause: ${typeof wait.cause === 'object' ? wait.cause.kind : 'unknown'}`, detail);
    if (wait.cause?.blocker_ref) local(detail, 'Trace the blocker', wait.cause.blocker_ref);
  }
  node('h2', 'Integration', detail); data(detail, p.integration);
  node('h2', 'Build and test evidence', detail);
  if (!p.ci_refs?.length) node('p', 'Unavailable. No retained CI attempt was selected for this Work.', detail);
  for (const ref of p.ci_refs || []) local(detail, `${ref} · open build/test split`, ref);
  node('h2', 'Investigations', detail);
  for (const i of investigations.filter(i => i.work_ref === p.local_ref)) { local(detail, `${i.hypothesis} · ${i.disposition}`, i.local_ref); node('p', `Owner: ${label(i.owner)}`, detail); }
  if (p.historical_handoffs?.length) { node('h2', 'Historical handoff endpoints', detail); table(detail, ['From', 'To', 'Recorded interval', 'Source'], p.historical_handoffs.map(h => [h.from, h.to, duration(h.elapsed_ms), `${h.origin} · ${h.source}`])); }
  node('h2', 'Attempts and retained events', detail);
  table(detail, ['Event', 'Attempt/output', 'Output state', 'Operation', 'Boundary'], (p.events || []).map(e => [e.event_id, `${e.claim_generation}/${e.target_generation}`, e.output_state || 'boundary', e.operation, new Date(e.at).toISOString()]));
  node('p', 'Rejected or superseded historical outputs retain their own attempt and output generation. Current acceptance applies only to the current output.', detail);
  const facts = node('details', undefined, detail); node('summary', 'Sources and coverage', facts); data(facts, p);
}
function ci(c) {
  node('h1', c.name, detail); node('p', `${c.origin} · run ${c.run_id} · attempt ${c.run_attempt} · job ${c.id} · ${label(c.conclusion)}`, detail);
  local(detail, 'Open owning Work', c.work_ref);
  if (c.url) { node('span', ' · ', detail); link(detail, 'Original CI job', c.url); }
  if (c.target_ref) { node('span', ' · ', detail); link(detail, 'Recorded source output', c.target_ref); }
  node('p', `Head source: ${label(c.head_sha)} · recorded output match: ${label(c.output_match)}`, detail);
  node('p', `Platform: ${label(c.labels)} · profile: ${label(c.profile)} · workload: ${label(c.workload)} · cache: ${label(c.cache?.state)}`, detail);
  phase(detail, 'Whole job provider wall', c.provider_wall_ms, c.provider_wall_ms);
  node('h2', 'Provider steps', detail);
  table(detail, ['Step', 'Conclusion', 'Provider wall', 'Precision'], (c.steps || []).map(s => [s.name, s.conclusion, duration(s.provider_wall_ms), `${s.precision_ms} ms`]));
  node('h2', 'Runner phases', detail);
  if (!c.phases?.length) node('p', 'Unavailable. Provider step wall does not establish compile or test execution time.', detail);
  for (const phaseRecord of c.phases || []) { phase(detail, `${phaseRecord.name} · ${phaseRecord.status}`, phaseRecord.elapsed_ms, c.provider_wall_ms); node('p', `Source: ${label(phaseRecord.source)} · precision ${label(phaseRecord.precision_ms)} ms`, detail); }
  data(detail, c.coverage);
}
function investigation(i) {
  node('h1', i.hypothesis, detail); node('p', `${i.origin} · owner ${label(i.owner)} · ${i.disposition}`, detail);
  local(detail, 'Owning Work', i.work_ref);
  if (i.reference) { node('span', ' · ', detail); link(detail, 'Existing investigation', i.reference); }
  if (i.repair_ref) { node('span', ' · ', detail); link(detail, 'Exact repair', i.repair_ref); }
  node('h2', 'Matched comparison', detail); node('p', i.comparison, detail);
  const before = byId.get(i.baseline_ref), after = byId.get(i.result_ref);
  if (before && after && i.comparison.startsWith('matched ')) {
    const step = c => (c.steps || []).find(s => s.name === c.workload);
    table(detail, ['Selected workload', 'Baseline provider wall', 'Result provider wall'], [[before.workload, duration(step(before)?.provider_wall_ms), duration(step(after)?.provider_wall_ms)]]);
    node('p', 'Provider wall uses the original step endpoints. Runner phases, cache and skipped work remain in each attempt.', detail);
  }
  local(detail, 'Baseline attempt', i.baseline_ref); node('span', ' · ', detail); local(detail, 'Result attempt', i.result_ref);
  node('p', `Experiment cost: ${duration(i.experiment_cost_ms)} (${label(i.experiment_cost_scope)}) · allowance ${i.allowance?.kind}: ${duration(i.allowance?.limit_ms)}`, detail);
  node('p', i.allowance?.enforcement, detail);
}
function route() {
  const ref = location.hash.slice(1), selected = byId.get(ref), wasDetail = !detail.hidden;
  detail.hidden = !selected; list.hidden = !!selected; document.getElementById('controls').hidden = !!selected;
  if (!selected) { if (ref) node('p', 'Evidence unavailable in this audience.', list); if (savedFocus?.isConnected) savedFocus.focus(); window.scrollTo(0, savedScroll); return; }
  if (!wasDetail) { if (document.activeElement?.tagName === 'A') savedFocus = document.activeElement; savedScroll = window.scrollY; }
  detail.replaceChildren(); back(detail);
  if (pages.includes(selected)) work(selected); else if (attempts.includes(selected)) ci(selected); else investigation(selected);
  back(detail); detail.focus(); window.scrollTo(0, 0);
}
filter.addEventListener('input', renderList); state.addEventListener('change', renderList);
window.addEventListener('hashchange', route);
document.addEventListener('keydown', e => {
  if (e.key === 'Escape') location.hash = '';
  if (e.key === '/' && !['INPUT', 'SELECT', 'TEXTAREA'].includes(document.activeElement.tagName)) { e.preventDefault(); history.replaceState(null, '', location.pathname + location.search); route(); filter.focus(); }
});
renderList(); route();
