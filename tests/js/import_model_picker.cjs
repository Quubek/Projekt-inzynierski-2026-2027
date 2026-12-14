// Testujemy rzeczywisty skrypt formularza w izolacji, bez serwera i przeglądarki.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const {html, models} = JSON.parse(fs.readFileSync(0, 'utf8'));
const script = html.match(/<script>([\s\S]*?)<\/script>/)[1];

async function setup(detectedId = 'hdfs_v1_count_logreg') {
  const elements = new Map();
  for (const match of html.matchAll(/\bid="([^"]+)"/g)) {
    elements.set(match[1], {
      value: '', hidden: false, disabled: false, textContent: '', files: [], options: [],
      replaceChildren(...options) { this.options = options; this.value = options[0]?.value || ''; },
    });
  }
  const el = id => elements.get(id);
  el('source').value = 'auto';
  el('scope').value = 'unknown';
  const requests = [];
  let detectionCalls = 0;
  class Xhr {
    constructor() { this.upload = {}; requests.push(this); }
    open(method, url) { this.method = method; this.url = url; }
    setRequestHeader() {}
    send(file) { this.file = file; }
    abort() { this.onabort(); }
  }
  const context = vm.createContext({
    document: {getElementById: el}, URL, URLSearchParams, XMLHttpRequest: Xhr,
    Option: function(text, value) { this.text = text; this.value = value; },
    fetch: async path => ({ok: true, json: async () => {
      if (path === '/api/v1/models') return {models};
      detectionCalls++;
      return {model_id: detectedId, reason: detectedId ? 'Rozpoznano HDFS.' : 'Wybierz źródło ręcznie.'};
    }}),
  });
  vm.runInContext(script, context);
  await new Promise(setImmediate); // Zakończenie pobierania katalogu.
  const change = (id, value) => { el(id).value = value; el(id).onchange(); };
  const prepare = () => el('upload').onsubmit({preventDefault() {}});
  const file = (name = 'sample.log', text = 'sample blk_1') => ({
    name, size: text.length, lastModified: 1,
    slice(start, end) { assert.ok(end <= 512 * 1024); return {text: async () => text.slice(start, end)}; },
  });
  return {el, requests, change, prepare, file, detectionCalls: () => detectionCalls};
}

async function main() {
  const {el, change, requests, prepare, file} = await setup();
  assert.equal(el('source').value, 'auto');
  assert.equal(new Set(el('source').options.map(item => item.value)).size, el('source').options.length);
  change('source', 'hdfs');
  assert.equal(el('input-format').options.length, 3);
  assert.equal(el('model').value, 'hdfs_v1_count_logreg');
  assert.equal(el('model').options.length, 4);
  change('model', 'hdfs_v1_tfidf_linearsvc');
  change('input-format', 'hdfs_tracebench_csv');
  assert.equal(el('model').value, 'hdfs_v3_tracebench_linearsvc');
  assert.equal(el('model').options.length, 2);
  assert.equal(el('file').accept, '.csv');
  change('source', 'ssh');
  assert.equal(el('model').value, 'ssh_outlier');
  assert.equal(el('model').disabled, true);
  assert.equal(el('format-field').hidden, true);
  change('source', 'windows');
  assert.match(el('source-description').textContent, /EVTX/);
  change('source', 'hdfs');
  el('file').files = [file()];
  await prepare();
  assert.equal(el('confirmation').hidden, false);
  assert.equal(requests.length, 0); // Przygotowanie nigdy nie wysyła pliku.
  assert.match(el('selection-reason').textContent, /wszystkie wpisy/);
  change('source', 'ssh');
  el('confirm-analysis').onclick();
  assert.equal(el('confirmation').hidden, true);
  assert.equal(requests.length, 0); // Nieaktualnego potwierdzenia nie da się użyć.
  change('source', 'hdfs');
  await prepare();
  el('confirm-analysis').onclick();
  assert.equal(requests.length, 1);
  const params = new URL(requests[0].url, 'http://localhost').searchParams;
  assert.equal(params.get('model_id'), 'hdfs_v1_count_logreg');
  assert.equal(params.get('source'), 'HDFS_v1');
  assert.equal(params.get('log_format'), 'hdfs');
  assert.equal(requests[0].file, el('file').files[0]);
  assert.equal(el('submit').disabled, true);
  el('confirm-analysis').onclick();
  assert.equal(requests.length, 1); // Powtórne kliknięcie nie uruchamia drugiego żądania.
  requests[0].status = 200;
  requests[0].responseText = JSON.stringify({analysis_id: 'analysis-1', event_count: 1, finding_count: 0});
  requests[0].onload();
  assert.equal(el('submit').disabled, false);
  assert.match(el('results-link').href, /view=analysis&analysis_id=analysis-1/);

  const auto = await setup();
  auto.el('file').files = [auto.file()];
  await auto.prepare();
  assert.equal(auto.detectionCalls(), 1);
  assert.equal(auto.requests.length, 0);
  assert.match(auto.el('selection-summary').textContent, /HDFS_v1/);
  auto.el('edit-selection').onclick();
  assert.equal(auto.el('source').value, 'hdfs');
  assert.equal(auto.el('input-format').value, 'hdfs_v1_logs');
  assert.equal(auto.el('model').value, 'hdfs_v1_count_logreg');
  assert.equal(auto.el('confirmation').hidden, true);

  const unknown = await setup(null);
  unknown.el('file').files = [unknown.file()];
  await unknown.prepare();
  assert.equal(unknown.requests.length, 0);
  assert.match(unknown.el('status').textContent, /ręcznie/);
  assert.equal(unknown.el('submit').disabled, false);

  const trace = await setup();
  trace.el('file').files = [trace.file('trace.csv', 'TaskID,E1\ntask-1,2')];
  await trace.prepare();
  assert.equal(trace.detectionCalls(), 0);
  assert.equal(trace.requests.length, 0);
  assert.match(trace.el('selection-summary').textContent, /TraceBench/);
  trace.el('confirm-analysis').onclick();
  const traceParams = new URL(trace.requests[0].url, 'http://localhost').searchParams;
  assert.equal(traceParams.get('model_id'), 'hdfs_v3_tracebench_linearsvc');
  assert.equal(traceParams.has('log_format'), false);

  const stale = await setup();
  stale.el('file').files = [stale.file()];
  await stale.prepare();
  stale.el('scope').value = 'complete'; // Podmiana nawet bez zdarzenia onchange.
  stale.el('confirm-analysis').onclick();
  assert.equal(stale.requests.length, 0);
  assert.match(stale.el('status').textContent, /ponownie/);

  const mismatch = await setup();
  mismatch.change('source', 'hdfs');
  mismatch.el('file').files = [mismatch.file('wrong.csv')];
  await mismatch.prepare();
  assert.equal(mismatch.requests.length, 0);
  assert.match(mismatch.el('status').textContent, /\.log, \.txt lub JSONL/);
  console.log('Import model picker: all checks passed');
}
main().catch(error => { console.error(error); process.exitCode = 1; });
