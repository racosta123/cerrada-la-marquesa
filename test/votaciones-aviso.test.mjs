// Aviso de voto pendiente y opción "No me interesa". Worker REAL + emulador de Firestore + Auth SIMULADO.
//   firebase emulators:exec --only firestore --project demo-marquesa "node test/votaciones-aviso.test.mjs"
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

await t('toda votación nueva termina en «No me interesa», sin duplicarla', async () => {
  await nueva();
  assert.deepEqual((await estado(1)).activa.opciones, [{ id: 'op1', texto: 'Sí' }, { id: 'op2', texto: 'No' }, { id: 'nointeresa', texto: 'No me interesa' }]);
  await redReal(`http://${EMU}/emulator/v1/projects/${PROJ}/databases/(default)/documents/control/votaciones`, { method: 'DELETE' });
  const r = await call('/votaciones/crear', 'uM', { titulo: 'Otra', opciones: ['A', ' no ME  interesa ', 'B'], cierraAt: new Date(Date.now() + 48 * 3600e3).toISOString() });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.deepEqual((await estado(1)).activa.opciones.map(o => o.texto), ['A', 'B', 'No me interesa']);
  const solo = await call('/votaciones/crear', 'uM', { titulo: 'Una sola', opciones: ['A', 'No me interesa'], cierraAt: new Date(Date.now() + 48 * 3600e3).toISOString() });
  assert.equal(solo.status, 400);
});

await t('aviso: solo a quien puede votar y no ha votado; «No me interesa» se puede votar', async () => {
  await nueva();
  assert.equal((await estado(1)).yo.avisar, true);
  assert.equal((await votar(1, 'nointeresa')).status, 200);
  assert.equal((await estado(1)).yo.avisar, false);
  await put('usuarios/u2', { suspendido: true }, true);
  assert.equal((await estado(2)).yo.avisar, false);
  await put('personas/p3', { casaPrueba: true }, true);
  assert.equal((await estado(3)).yo.avisar, false, 'casa de prueba');
  assert.equal((await call('/votaciones/estado', 'uM')).body.yo.avisar, undefined);
});

console.log(`${ok} ok, ${mal} fallas`); process.exit(mal ? 1 : 0);
