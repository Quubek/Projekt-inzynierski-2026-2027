const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const {html, analysis} = JSON.parse(fs.readFileSync(0, 'utf8'));
const script = html.match(/<script>([\s\S]*?)<\/script>/)[1];

async function setup(data) {
  const elements = new Map(), downloads = [], blobs = new Map();
  class Element {
    constructor(tag) { this.tag = tag; this.children = []; this.options = []; this.style = {}; this.value = ''; this.disabled = false; }
    set id(value) { this.identifier = value; elements.set(value, this); }
    get id() { return this.identifier; }
    set textContent(value) { this.text = String(value); this.children = []; }
    get textContent() { return this.text || this.children.map(node => node.textContent).join(''); }
    append(...nodes) { this.children.push(...nodes.map(node => typeof node === 'string' ? textNode(node) : node)); }
    prepend(...nodes) { this.children.unshift(...nodes); }
    replaceChildren(...nodes) { this.text = ''; this.children = nodes; }
    add(option) { this.options.push(option); }
    createTHead() { this.head = new Element('thead'); this.append(this.head); return this.head; }
    createTBody() { this.body = new Element('tbody'); this.append(this.body); return this.body; }
    insertRow() { const row = new Element('tr'); this.append(row); return row; }
    insertCell() { const cell = new Element('td'); this.append(cell); return cell; }
    click() { if (this.download) downloads.push({name: this.download, blob: blobs.get(this.href)}); }
  }
  function textNode(text) { const node = new Element('text'); node.textContent = text; return node; }
  for (const match of html.matchAll(/\bid="([^"]+)"/g)) { const node = new Element('div'); node.id = match[1]; }
  const el = id => elements.get(id);
  el('finding-source').value = 'all';
  class BlobURL extends URL {
    static createObjectURL(blob) { const name = 'blob:' + blobs.size; blobs.set(name, blob); return name; }
    static revokeObjectURL(name) { blobs.delete(name); }
  }
  const context = vm.createContext({
    document: {getElementById: el, createElement: tag => new Element(tag), createTextNode: textNode},
    Node: Element, Option: function(text, value) { this.text = text; this.value = value; },
    location: {pathname: '/results/' + data.analysis_id}, URL: BlobURL, Blob,
    window: {print() {}}, fetch: async () => ({ok: true, text: async () => JSON.stringify(data)}),
  });
  vm.runInContext(script, context);
  await new Promise(setImmediate);
  assert.equal(el('status').textContent, '', 'Skrypt strony powinien zakończyć wczytywanie');
  const change = (id, value) => { el(id).value = String(value); el(id).onchange(); };
  const rows = key => el(key).children[0]?.body?.children || [];
  return {el, change, rows, downloads};
}

async function main() {
  const page = await setup(analysis);
  const {el, change, rows, downloads} = page;
  assert.equal(rows('events').length, 50);
  assert.equal(rows('groups').length, 50);
  assert.equal(rows('findings').length, 50);
  assert.equal(el('events-previous').disabled, true);
  change('events-page', 21);
  assert.equal(rows('events').length, 1);
  assert.equal(rows('events')[0].children[0].textContent, '1001');
  assert.match(el('events-range').textContent, /1001–1001 z 1001/);
  assert.equal(el('events-next').disabled, true);
  assert.equal(el('groups-page').value, '1');
  change('groups-page', 21);
  assert.equal(rows('groups')[0].children[0].textContent, 'blk_1001');
  change('findings-page', 21);
  assert.equal(rows('findings').length, 1);
  change('events-size', 25);
  assert.equal(el('events-page').value, '1');
  assert.equal(rows('events').length, 25);
  el('events-next').onclick();
  assert.equal(rows('events')[0].children[0].textContent, '26');
  el('events-previous').onclick();
  assert.equal(rows('events')[0].children[0].textContent, '1');
  change('events-page', -1);
  assert.equal(el('events-page').value, '1');
  change('events-page', 100000);
  assert.equal(el('events-page').value, '41');

  change('finding-source', 'rules');
  assert.equal(el('findings-page').value, '1');
  const ruleCount = analysis.findings.filter(item => ['rules', 'both'].includes(item.source)).length;
  assert.match(el('findings-range').textContent, new RegExp(`Pasuje do filtrów: ${ruleCount}\\.`));
  assert.ok(rows('findings').every(row => ['Reguły', 'Reguły + model'].includes(row.children[2].textContent)));
  change('finding-source', 'ml');
  assert.ok(rows('findings').every(row => ['Model ML', 'Reguły + model'].includes(row.children[2].textContent)));
  assert.equal(el('groups-page').value, '21');
  assert.equal(el('events-page').value, '41');

  el('search').value = 'needle'; el('search').oninput();
  assert.equal(el('events-page').value, '1');
  assert.match(el('events-range').textContent, /Pasuje do filtrów: 120\./);
  change('level', 'ERROR');
  assert.match(el('events-range').textContent, /Pasuje do filtrów: 60\./);
  el('search').value = 'missing'; el('search').oninput();
  assert.equal(rows('events').length, 0);
  assert.equal(el('events').textContent, 'Brak wyników dla wybranych filtrów.');
  assert.equal(el('events-next').disabled, true);
  assert.match(el('events-range').textContent, /Wyświetlono 0–0 z 0/);
  el('reset-events').onclick();
  assert.equal(el('search').value, '');
  assert.match(el('events-range').textContent, /Pasuje do filtrów: 1001\./);
  el('reset-findings').onclick();
  assert.equal(el('finding-source').value, 'all');

  // Aktywne filtry i dalsza strona nie mogą ograniczyć eksportu.
  el('search').value = 'needle'; el('search').oninput();
  change('finding-source', 'ml');
  change('events-page', 2);
  el('download-json').onclick(); el('download-csv').onclick();
  assert.equal(downloads.length, 2);
  const json = JSON.parse(await downloads[0].blob.text());
  assert.equal(json.events.length, 1001);
  assert.equal(json.groups.length, 1001);
  assert.equal(json.findings.length, 1001);
  const csv = await downloads[1].blob.text();
  assert.equal(csv.split('\r\n').length, 1002);
  assert.ok(csv.includes('blk_1001'));

  const empty = await setup({...analysis, events: [], groups: [], findings: []});
  for (const key of ['events', 'groups', 'findings']) {
    assert.equal(empty.rows(key).length, 0);
    assert.equal(empty.el(`${key}-previous`).disabled, true);
    assert.equal(empty.el(`${key}-next`).disabled, true);
  }
  const onlyRules = await setup({...analysis, findings: analysis.findings.filter(item => item.source === 'rules')});
  onlyRules.change('finding-source', 'ml');
  assert.equal(onlyRules.rows('findings').length, 0);
  assert.match(onlyRules.el('findings-range').textContent, /Pasuje do filtrów: 0\./);
  assert.equal(onlyRules.rows('events').length, 50);
  const partial = await setup({...analysis, unscored_items: Array.from({length: 51}, (_, i) => ({
    item_id: `linia ${i + 1}`, scope: 'line', source_lines: [i + 1], reason: 'Brak wyniku',
  }))});
  assert.equal(partial.rows('unscored').length, 50);
  partial.change('unscored-page', 2);
  assert.equal(partial.rows('unscored').length, 1);
  assert.match(partial.rows('unscored')[0].textContent, /linia 51/);
  console.log('Results pagination: all checks passed');
}
main().catch(error => { console.error(error); process.exitCode = 1; });
