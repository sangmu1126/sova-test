import { readFile } from 'node:fs/promises';
import vm from 'node:vm';
import { test } from 'node:test';
import assert from 'node:assert/strict';

async function browser(fetch = async () => { throw Error("Unexpected request"); }) {
  const source = await readFile(new URL('./app.js', import.meta.url), 'utf8');
  const sockets = [], timers = [], elements = new Map();
  class Socket {
    close() { this.closed = true; this.onclose?.(); }
    constructor() { sockets.push(this); }
  }
  const element = () => ({
    children: [],
    replaceChildren() { this.children = []; },
    append(...children) {
      this.children.push(...children);
      for (const child of children) child.remove = () => {
        this.children = this.children.filter(value => value !== child);
      };
    },
  });
  const context = vm.createContext({
    WebSocket: Socket, URL, TextEncoder, fetch, AbortSignal,
    crypto: {randomUUID: (() => { let next = 0; return () => 'attachment-' + ++next; })()},
    location: { href: 'http://127.0.0.1:8794/', protocol: 'http:', hash: '' },
    history: { replaceState() {} },
    sessionStorage: { getItem() { return null; } },
    document: { createElement: element, getElementById(id) { if (!elements.has(id)) elements.set(id, element()); return elements.get(id); } },
    setTimeout(callback) { timers.push(callback); },
  });
  vm.runInContext(source, context);
  vm.runInContext('room="test-room";proof="synthetic-proof";', context);
  return { context, sockets, timers, elements, stream: () => vm.runInContext('stream()', context) };
}

test('late error/close from an old socket cannot close a replacement connection', async () => {
  const b = await browser();
  b.stream();
  const oldError = b.sockets[0].onerror, oldClose = b.sockets[0].onclose;
  b.stream();
  oldError(); oldClose();
  assert.equal(b.sockets.length, 2);
  assert.equal(b.sockets[1].closed, undefined);
  assert.equal(b.timers.length, 0);
});

test('a pending reconnect cannot replace an already restored connection', async () => {
  const b = await browser();
  b.stream(); b.sockets[0].close();
  assert.equal(b.timers.length, 1);
  b.stream(); b.timers[0]();
  assert.equal(b.sockets.length, 2);
  assert.equal(b.sockets[1].closed, undefined);
});


test('adjacent PostgreSQL BIGINT values remain distinct and sort exactly', async () => {
  const b = await browser();
  const rows = ['9007199254740993','9007199254740992'].map(sequence => ({ id: sequence, sequence, content: sequence, environment: 'test', writer_epoch: '1', created_at: '2026-11-02T00:00:00Z' }));
  vm.runInContext('add('+JSON.stringify(rows)+')', b.context);
  const ordered = vm.runInContext("document.getElementById('messages').children.map(li => li.children[0].textContent)",b.context);
  assert.deepEqual(Array.from(ordered),['9007199254740992','9007199254740993']);
});


async function attach(browser) {
  browser.elements.get("file").files = [{
    name: "statement.txt", size: 9, arrayBuffer: async () => new Uint8Array(9).buffer,
  }];
  return browser.elements.get("file").onchange();
}

const turn = () => new Promise(resolve => setImmediate(resolve));

test("attachment transport retry preserves content and ID", async () => {
  const calls = [];
  const b = await browser(async (path, options) => {
    calls.push({path, options});
    return calls.length === 1
      ? {ok: false, status: 503, json: async () => ({error: "object_store_unavailable"})}
      : {ok: true};
  });
  const pending = attach(b);
  await turn();
  assert.equal(b.timers.length, 1);
  b.timers.shift()();
  await pending;
  assert.equal(calls.length, 2);
  assert.equal(calls[0].path, calls[1].path);
  assert.equal(calls[0].options.body, calls[1].options.body);
  assert.equal(b.elements.get("attachment").children[0].textContent, "statement.txt 다운로드");
});

test("after bounded retries the confirmation button reuses the same request", async () => {
  const paths = [];
  const b = await browser(async path => {
    paths.push(path);
    if (paths.length <= 5) throw TypeError("connection closed");
    return {ok: true};
  });
  const pending = attach(b);
  for (let attempt = 0; attempt < 4; attempt++) {
    await turn();
    b.timers.shift()();
  }
  await pending;
  assert.equal(b.elements.get("attachment").children[0].textContent, "statement.txt 저장 다시 확인");
  b.elements.get("attachment").children[0].onclick();
  await turn();
  assert.equal(paths.length, 6);
  assert.equal(new Set(paths).size, 1);
  assert.equal(b.elements.get("attachment").children[0].textContent, "statement.txt 다운로드");
});

test("attachment from an old room never appears in a new room", async () => {
  let complete;
  const b = await browser(() => new Promise(resolve => { complete = resolve; }));
  const pending = attach(b);
  await turn();
  await vm.runInContext('choose("another-room")', b.context);
  complete({ok: true});
  await pending;
  assert.equal(b.elements.get("attachment").children.length, 0);
});
