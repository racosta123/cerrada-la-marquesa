// Límite de "Ahora no" del aviso grande. Worker REAL + emulador de Firestore + Auth SIMULADO.
//   firebase emulators:exec --only firestore --project demo-marquesa "node test/votaciones-aplazar.test.mjs"
import assert from 'node:assert/strict';
import { AsyncLocalStorage } from 'node:async_hooks';
import { execSync } from 'node:child_process';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createSign } from 'node:crypto';
import worker from '../worker.js';

const EMU = process.env.FIRESTORE_EMULATOR_HOST;
if (!EMU) { console.log('Falta el emulador de Firestore: ver el comando al inicio de este archivo.'); process.exit(1); }

const dir = mkdtempSync(join(tmpdir(), 'mqvc-')); const sh = c => execSync(c, { cwd: dir, stdio: 'pipe' });
sh('openssl genrsa -out k.pem 2048'); sh('openssl pkcs8 -topk8 -nocrypt -in k.pem -out k8.pem'); sh('openssl req -new -x509 -key k.pem -out cert.pem -days 2 -subj "/CN=t"');
const KEY8 = readFileSync(join(dir, 'k8.pem'), 'utf8'), CERT = readFileSync(join(dir, 'cert.pem'), 'utf8');
const PROJ = 'demo-marquesa';
const b64u = b => Buffer.from(b).toString('base64url');
const idToken = uid => {
  const h = b64u(JSON.stringify({ alg: 'RS256', kid: 'k1', typ: 'JWT' }));
  const p = b64u(JSON.stringify({ aud: PROJ, iss: `https://securetoken.google.com/${PROJ}`, sub: uid, user_id: uid, exp: Math.floor(Date.now() / 1000) + 3600 }));
  return `${h}.${p}.${createSign('RSA-SHA256').update(`${h}.${p}`).sign(KEY8, 'base64url')}`;
};

// ---------- red: Firestore -> emulador; lo demás simulado. Las "pausas" detienen una petición en un
// punto exacto para meter el cierre (o un voto) justo ahí. ----------
const redReal = globalThis.fetch;
const quien = new AsyncLocalStorage();
let pausas = [];
let latencia = 0;                 // ms extra por petición (simula la distancia real a Firestore)
let fallar = () => null;          // 'rechazar' = choque (no se guarda) · 'perder' = se guarda pero la respuesta se pierde
const espera = ms => new Promise(r => setTimeout(r, ms));
const pausar = (actor, coincide, despues = false) => {
  let llego, soltar;
  const p = { actor, coincide, despues, llegada: new Promise(r => llego = r), suelta: new Promise(r => soltar = r) };
  p.llego = llego; p.soltar = soltar; pausas.push(p); return p;
};
globalThis.fetch = async (url, opts = {}) => {
  const ctx = quien.getStore(); if (ctx) ctx.n++;
  const u = new URL(String(url)); const R = b => new Response(JSON.stringify(b), { status: 200, headers: { 'cache-control': 'max-age=3600' } });
  if (u.hostname === 'oauth2.googleapis.com') return R({ access_token: 'tok' });
  if (u.hostname === 'www.googleapis.com') return R({ k1: CERT });
  if (u.hostname !== 'firestore.googleapis.com') throw new Error('red inesperada: ' + u.hostname);
  const actor = ctx?.actor, met = opts.method || 'GET', ruta = decodeURIComponent(u.pathname);
  const i = pausas.findIndex(p => p.actor === actor && p.coincide(met, ruta));
  const p = i >= 0 ? pausas.splice(i, 1)[0] : null;
  if (p && !p.despues) { p.llego(); await p.suelta; }
  if (latencia) await espera(latencia * (0.5 + Math.random()));
  const modo = fallar(actor, met, ruta);
  if (modo === 'rechazar') return new Response('{}', { status: 409 });
  const r = await alEmulador(u, opts);
  if (modo === 'perder') return new Response('{}', { status: 503 });
  if (p && p.despues) { p.llego(); await p.suelta; }
  return r;
};
// El emulador no entiende la lectura GET ?transaction= (la de producción): se le pide igual, por :batchGet.
async function alEmulador(u, opts) {
  const headers = { ...opts.headers, Authorization: 'Bearer owner' }, signal = AbortSignal.timeout(60000);
  const tx = u.searchParams.get('transaction');
  if (!tx) return redReal(`http://${EMU}${u.pathname}${u.search}`, { ...opts, headers, signal });
  const [docs, ruta] = decodeURIComponent(u.pathname).slice('/v1/'.length).split('/documents/');
  const r = await redReal(`http://${EMU}/v1/${docs}/documents:batchGet`, { method: 'POST', signal,
    headers: { ...headers, 'Content-Type': 'application/json' }, body: JSON.stringify({ documents: [`${docs}/documents/${ruta}`], transaction: tx }) });
  if (!r.ok) return r;
  const found = (await r.json())[0]?.found;
  return new Response(JSON.stringify(found || {}), { status: found ? 200 : 404 });
}
console.error = () => {};
const env = { FIREBASE_PROJECT: PROJ, SA_EMAIL: 'sa@test', SA_PRIVATE_KEY: KEY8, ALLOWED_ORIGIN: 'https://x' };
const call = (ruta, uid, body = {}, actor) => { const ctx = { actor, n: 0 }; return quien.run(ctx, async () => {
  const r = await worker.fetch(new Request('https://w' + ruta, { method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + idToken(uid) }, body: JSON.stringify(body) }), env);
  return { status: r.status, body: await r.json().catch(() => ({})), peticiones: ctx.n };
}); };

// ---------- datos de prueba ----------
const raiz = `http://${EMU}/v1/projects/${PROJ}/databases/(default)/documents`;
const dueño = { Authorization: 'Bearer owner', 'Content-Type': 'application/json' };
const fv = v => typeof v === 'string' ? { stringValue: v } : typeof v === 'boolean' ? { booleanValue: v } : { timestampValue: v.toISOString() };
const put = async (path, o, mask) => {
  const qs = mask ? '?' + Object.keys(o).map(k => `updateMask.fieldPaths=${k}`).join('&') : '';
  const r = await redReal(`${raiz}/${path}${qs}`, { method: 'PATCH', headers: dueño, body: JSON.stringify({ fields: Object.fromEntries(Object.entries(o).map(([k, v]) => [k, fv(v)])) }) });
  assert.ok(r.ok, 'sembrar ' + path);
};
const val = f => 'integerValue' in f ? +f.integerValue : 'mapValue' in f ? Object.fromEntries(Object.entries(f.mapValue.fields || {}).map(([k, v]) => [k, val(v)])) : Object.values(f)[0];
const obj = d => Object.fromEntries(Object.entries(d.fields || {}).map(([k, v]) => [k, val(v)]));
const leer = async path => obj(await (await redReal(`${raiz}/${path}`, { headers: dueño })).json());
const listar = async col => ((await (await redReal(`${raiz}/${col}?pageSize=300`, { headers: dueño })).json()).documents || []);
const VOTANTES = 30;
const nueva = async () => {
  pausas = []; fallar = () => null; latencia = 0;
  await redReal(`http://${EMU}/emulator/v1/projects/${PROJ}/databases/(default)/documents`, { method: 'DELETE' });
  await put('usuarios/uM', { nombre: 'Master de prueba', rol: 'master', estado: 'activo' });
  for (let n = 1; n <= VOTANTES; n++) {
    await put(`personas/p${n}`, { nombre: `Vecino ${n}`, rol: 'residente', estado: 'activo', domicilio: `Casa ${n}`, jefeId: '' });
    await put(`usuarios/u${n}`, { nombre: `Vecino ${n}`, rol: 'residente', estado: 'activo', casa: `Casa ${n}`, personaId: `p${n}`, jefeId: '' });
  }
  const r = await call('/votaciones/crear', 'uM', { titulo: 'Prueba', opciones: ['Sí', 'No'], cierraAt: new Date(Date.now() + 48 * 3600e3).toISOString() });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  return r.body.votacionId;
};
const votar = (n, opcion = 'op1', actor) => call('/votaciones/votar', `u${n}`, { opcion }, actor);
const cerrar = (id, actor) => call('/votaciones/cerrar', 'uM', { votacionId: id }, actor);


let ok = 0, mal = 0;
const t = async (n, fn) => { try { await fn(); ok++; console.log('  ok -', n); } catch (e) { mal++; console.log('  FALLA -', n, '\n      ', e.message.split('\n').slice(0,4).join(' | ')); } };
const estado = async n => (await call('/votaciones/estado', `u${n}`)).body;
const aplazar = (n, votacionId, previos) => call('/votaciones/aplazar', `u${n}`, { votacionId, previos });
const cuenta = async n => { const { yo } = await estado(n); return [yo.aplazos, yo.obligatorio]; };

await t('tres "Ahora no" y al cuarto aviso es obligatorio; doble toque cuenta una vez; no pasa de 3', async () => {
  const id = await nueva();
  assert.deepEqual(await cuenta(1), [0, false]);
  assert.deepEqual(await cuenta(1), [0, false], 'mostrarlo no cuenta');
  const doble = await Promise.all([aplazar(1, id, 0), aplazar(1, id, 0), aplazar(1, id, 0)]);
  assert.deepEqual(doble.map(r => r.body.veces), [1, 1, 1], JSON.stringify(doble.map(r => r.body)));
  assert.deepEqual(await cuenta(1), [1, false]);
  await aplazar(1, id, 1); assert.deepEqual(await cuenta(1), [2, false]);
  await aplazar(1, id, 2); assert.deepEqual(await cuenta(1), [3, true], 'al reinstalar o cambiar de teléfono sigue igual: la cuenta es del usuario');
  assert.equal((await aplazar(1, id, 3)).body.veces, 3);
  assert.deepEqual(await cuenta(2), [0, false], 'la de otra casa no cambia');
  assert.deepEqual(await leer(`votaciones/${id}/aplazos/u1`), { veces: 3 }, 'no guarda nada más');
  const v = await leer(`votaciones/${id}`); assert.equal(v.participaronCount, 0);
  assert.equal((await listar(`votaciones/${id}/participacion`)).length, 0);
});

await t('sobrevive al congelamiento y al cierre; votación nueva empieza en cero', async () => {
  const id = await nueva();
  for (const p of [0, 1, 2]) await aplazar(1, id, p);
  await put(`votaciones/${id}`, { congelaAt: new Date(Date.now() - 1000) }, true);
  assert.deepEqual(await cuenta(1), [3, true]);
  assert.equal((await cerrar(id)).status, 200);
  assert.equal((await estado(1)).activa, null);
  assert.equal((await leer(`votaciones/${id}/aplazos/u1`)).veces, 3);
  assert.equal((await aplazar(1, id, 0)).status, 409);
  const r = await call('/votaciones/crear', 'uM', { titulo: 'Segunda', opciones: ['A', 'B'], cierraAt: new Date(Date.now() + 48 * 3600e3).toISOString() });
  assert.equal(r.status, 200);
  assert.deepEqual(await cuenta(1), [0, false]);
});

await t('votar cualquier opción libera (también «No me interesa»)', async () => {
  const id = await nueva();
  for (const [n, op] of [[1, 'op1'], [2, 'op2'], [3, 'nointeresa']]) {
    for (const p of [0, 1, 2]) await aplazar(n, id, p);
    assert.equal((await votar(n, op)).status, 200);
    const { yo } = await estado(n);
    assert.equal(yo.avisar, false); assert.equal(yo.obligatorio, undefined);
  }
});

await t('quien no puede votar nunca queda obligado', async () => {
  const id = await nueva();
  for (const n of [1, 2]) for (const p of [0, 1, 2]) await aplazar(n, id, p);
  await put('usuarios/u1', { suspendido: true }, true);
  await put('personas/p2', { casaPrueba: true }, true);
  for (const n of [1, 2]) { const { yo } = await estado(n); assert.equal(yo.avisar, false); assert.equal(yo.obligatorio, undefined); }
  assert.equal((await call('/votaciones/estado', 'uM')).body.yo.obligatorio, undefined);
  assert.equal((await call('/votaciones/aplazar', 'uM', { votacionId: id, previos: 0 })).status, 403);
  await put('usuarios/u3', { jefeId: 'p1' }, true);   // familiar
  assert.equal((await estado(3)).yo.obligatorio, undefined);
  assert.equal((await aplazar(3, id, 0)).status, 403);
});

await t('si la cuenta no se puede leer, no se manda (la app no bloquea)', async () => {
  const id = await nueva();
  for (const p of [0, 1, 2]) await aplazar(1, id, p);
  fallar = (actor, met, ruta) => ruta.includes('/aplazos/') ? 'rechazar' : null;
  const r = await call('/votaciones/estado', 'u1'); fallar = () => null;
  assert.equal(r.status, 200); assert.equal(r.body.yo.avisar, true);
  assert.equal(r.body.yo.obligatorio, undefined); assert.equal(r.body.yo.aplazos, undefined);
});

await t('la cuenta está cerrada a la app (reglas)', async () => {
  const id = await nueva(); await aplazar(1, id, 0);
  const tok = `${b64u('{"alg":"none"}')}.${b64u(JSON.stringify({ sub: 'u1', user_id: 'u1', aud: PROJ, iss: `https://securetoken.google.com/${PROJ}` }))}.`;
  const h = { Authorization: 'Bearer ' + tok, 'Content-Type': 'application/json' };
  assert.equal((await redReal(`${raiz}/votaciones/${id}`, { headers: h })).status, 200, 'la sesión simulada sí lee la votación');
  for (const p of [`votaciones/${id}/aplazos/u1`, `votaciones/${id}/aplazos`]) assert.equal((await redReal(`${raiz}/${p}`, { headers: h })).status, 403, p);
  const w = await redReal(`${raiz}/votaciones/${id}/aplazos/u1`, { method: 'PATCH', headers: h, body: JSON.stringify({ fields: { veces: { integerValue: '0' } } }) });
  assert.equal(w.status, 403);
});

console.log(`${ok} ok, ${mal} fallas`); process.exit(mal ? 1 : 0);
