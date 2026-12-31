// Cierre de votaciones: un voto que llega mientras se cierra cuenta COMPLETO (total, resultado y
// lista) o se rechaza COMPLETO con mensaje claro. Worker REAL + emulador de Firestore (transacciones
// de verdad) + Auth SIMULADO. Proyecto demo-*: imposible tocar datos reales. Ejecutar:
//   firebase emulators:exec --only firestore --project demo-marquesa "node test/votaciones-cierre.test.mjs"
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
const pausar = (actor, coincide, despues = false) => {
  let llego, soltar;
  const p = { actor, coincide, despues, llegada: new Promise(r => llego = r), suelta: new Promise(r => soltar = r) };
  p.llego = llego; p.soltar = soltar; pausas.push(p); return p;
};
globalThis.fetch = async (url, opts = {}) => {
  const u = new URL(String(url)); const R = b => new Response(JSON.stringify(b), { status: 200, headers: { 'cache-control': 'max-age=3600' } });
  if (u.hostname === 'oauth2.googleapis.com') return R({ access_token: 'tok' });
  if (u.hostname === 'www.googleapis.com') return R({ k1: CERT });
  if (u.hostname !== 'firestore.googleapis.com') throw new Error('red inesperada: ' + u.hostname);
  const actor = quien.getStore(), met = opts.method || 'GET', ruta = decodeURIComponent(u.pathname);
  const i = pausas.findIndex(p => p.actor === actor && p.coincide(met, ruta));
  const p = i >= 0 ? pausas.splice(i, 1)[0] : null;
  if (p && !p.despues) { p.llego(); await p.suelta; }
  const r = await alEmulador(u, opts);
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
const call = (ruta, uid, body = {}, actor) => quien.run(actor, async () => {
  const r = await worker.fetch(new Request('https://w' + ruta, { method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + idToken(uid) }, body: JSON.stringify(body) }), env);
  return { status: r.status, body: await r.json().catch(() => ({})) };
});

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
const VOTANTES = 8;
const nueva = async () => {
  pausas = [];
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

// El acta cuadra: cerrada, total = lista = suma del resultado, y sin liga casa->opción.
const acta = async id => {
  const v = await leer(`votaciones/${id}`);
  const casas = (await listar(`votaciones/${id}/participacion`)).map(d => obj(d).casa).sort();
  const suma = Object.values(v.conteo || {}).reduce((a, b) => a + b, 0);
  assert.equal(v.estado, 'cerrada', 'quedó sin cerrar');
  assert.equal(v.participaronCount, casas.length, `total ${v.participaronCount} vs lista ${casas.length}`);
  assert.equal(suma, casas.length, `resultado ${suma} vs lista ${casas.length}`);
  assert.equal((await listar(`votaciones/${id}/_privado`)).length, 0, 'quedó liga privada');
  return { conteo: v.conteo || {}, casas };
};
const RECHAZO = /ya se cerró/;
const esTx = (m, r) => r.endsWith(':beginTransaction');
const esCommit = (m, r) => r.endsWith(':commit');

let ok = 0, mal = 0;
const t = async (n, fn) => {
  try { await fn(); ok++; console.log('  ok -', n); }
  catch (e) { mal++; console.log('  FALLA -', n, '\n      ', e.message.split('\n')[0]); }
  finally { pausas.forEach(p => p.soltar()); }
};

await t('voto que llega cuando el cierre ya terminó de guardar: rechazado completo', async () => {
  const id = await nueva(); assert.equal((await votar(1)).status, 200);
  const p = pausar('voto', esTx); const voto = votar(2, 'op2', 'voto'); await p.llegada;
  assert.equal((await cerrar(id)).status, 200); p.soltar();
  const r = await voto; assert.equal(r.status, 409, `voto respondió ${r.status}`); assert.match(r.body.error, RECHAZO);
  assert.deepEqual((await acta(id)).casas, ['Casa 1']);
});

await t('cambio de voto que llega tarde: rechazado, cuenta el voto anterior', async () => {
  const id = await nueva(); assert.equal((await votar(1, 'op1')).status, 200);
  const p = pausar('voto', esTx); const cambio = votar(1, 'op2', 'voto'); await p.llegada;
  assert.equal((await cerrar(id)).status, 200); p.soltar();
  const r = await cambio; assert.equal(r.status, 409, `cambio respondió ${r.status}`); assert.match(r.body.error, RECHAZO);
  assert.deepEqual((await acta(id)).conteo, { op1: 1 });
});

await t('voto que entra a la mitad del cierre: cuenta en total, resultado y lista', async () => {
  const id = await nueva(); assert.equal((await votar(1)).status, 200);
  const p = pausar('cierre', (m, r) => m === 'GET' && r.endsWith('/_privado'), true);
  const cierre = cerrar(id, 'cierre'); await p.llegada;
  assert.equal((await votar(2, 'op2')).status, 200); p.soltar();
  assert.equal((await cierre).status, 200);
  const a = await acta(id); assert.deepEqual(a.casas, ['Casa 1', 'Casa 2']); assert.deepEqual(a.conteo, { op1: 1, op2: 1 });
});

await t('voto a punto de guardarse cuando se pulsa Cerrar: nunca a medias', async () => {
  const id = await nueva(); assert.equal((await votar(1)).status, 200);
  const p = pausar('voto', esCommit); const voto = votar(2, 'op2', 'voto'); await p.llegada;
  const cierre = cerrar(id); setTimeout(p.soltar, 500);
  const [r, c] = await Promise.all([voto, cierre]);
  assert.equal(c.status, 200, JSON.stringify(c.body));
  const a = await acta(id);
  assert.equal(a.casas.includes('Casa 2'), r.status === 200, `voto ${r.status}, lista ${a.casas}`);
  if (r.status !== 200) assert.match(r.body.error, RECHAZO);
});

await t('congelamiento atrasado no reabre una votación recién cerrada', async () => {
  const id = await nueva(); assert.equal((await votar(1)).status, 200);
  await put(`votaciones/${id}`, { congelaAt: new Date(Date.now() - 1000) }, true);
  const p = pausar('voto', (m, r) => m === 'PATCH' || r.endsWith(':beginTransaction')); const voto = votar(2, 'op2', 'voto'); await p.llegada;
  assert.equal((await cerrar(id)).status, 200); p.soltar();
  const r = await voto; assert.equal(r.status, 409, `voto respondió ${r.status}`); assert.match(r.body.error, RECHAZO);
  assert.deepEqual((await acta(id)).casas, ['Casa 1']);
});

await t('congelar sigue funcionando: marca congelada, borra la liga y no deja cambiar', async () => {
  const id = await nueva(); assert.equal((await votar(1)).status, 200);
  await put(`votaciones/${id}`, { congelaAt: new Date(Date.now() - 1000) }, true);
  assert.equal((await votar(1, 'op2')).status, 409);
  assert.equal((await leer(`votaciones/${id}`)).estado, 'congelada');
  assert.deepEqual((await listar(`votaciones/${id}/_privado`)).map(d => d.name.split('/').pop()), ['tally']);
  assert.equal((await votar(2)).status, 200);
});

await t(`20 rondas de ${VOTANTES} votos al mismo tiempo que el cierre`, async () => {
  const resumen = { contados: 0, rechazados: 0, reintentosDeCierre: 0 }, mensajes = {};
  for (let ronda = 0; ronda < 20; ronda++) {
    const id = await nueva();
    const espera = ms => new Promise(r => setTimeout(r, ms));
    const votos = Array.from({ length: VOTANTES }, (_, i) => espera(Math.random() * 300).then(() => votar(i + 1, i % 2 ? 'op2' : 'op1')));
    const cierre = (async () => {
      await espera(Math.random() * 300);
      let c = await cerrar(id);
      for (let i = 0; i < 5 && c.status !== 200; i++) { resumen.reintentosDeCierre++; c = await cerrar(id); }
      return c;
    })();
    const [c, ...rs] = await Promise.all([cierre, ...votos]);
    assert.equal(c.status, 200, 'cierre: ' + JSON.stringify(c.body));
    const a = await acta(id);
    rs.forEach((r, i) => {
      assert.equal(a.casas.includes(`Casa ${i + 1}`), r.status === 200, `ronda ${ronda}: Casa ${i + 1} respondió ${r.status} y lista=${a.casas}`);
      if (r.status === 200) resumen.contados++; else { resumen.rechazados++; const m = `${r.status} ${r.body.error}`; mensajes[m] = (mensajes[m] || 0) + 1; }
    });
  }
  console.log('      ', JSON.stringify(resumen), JSON.stringify(mensajes, null, 1));
});

console.log(`\n${ok} ok, ${mal} fallas`);
process.exit(mal ? 1 : 0);
