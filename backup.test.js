'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const zlib = require('node:zlib');
const { cifrar, decifrar, escreverTar, lerTar, quaisManter, sha256Arquivo } = require('./backup-lib');

const pasta = () => fs.mkdtempSync(path.join(os.tmpdir(), 'bak-'));

test('cifra e decifra devolvendo o mesmo conteúdo', async () => {
  const d = pasta(), chave = crypto.randomBytes(32);
  fs.writeFileSync(path.join(d, 'a.txt'), 'dados importantes');
  await cifrar(path.join(d, 'a.txt'), path.join(d, 'a.enc'), chave);
  assert.notEqual(fs.readFileSync(path.join(d, 'a.enc'), 'utf8'), 'dados importantes');
  await decifrar(path.join(d, 'a.enc'), path.join(d, 'b.txt'), chave);
  assert.equal(fs.readFileSync(path.join(d, 'b.txt'), 'utf8'), 'dados importantes');
});

test('chave errada não abre o arquivo', async () => {
  const d = pasta();
  fs.writeFileSync(path.join(d, 'a.txt'), 'segredo');
  await cifrar(path.join(d, 'a.txt'), path.join(d, 'a.enc'), crypto.randomBytes(32));
  await assert.rejects(decifrar(path.join(d, 'a.enc'), path.join(d, 'b.txt'), crypto.randomBytes(32)));
});

test('arquivo adulterado é recusado (GCM autentica)', async () => {
  const d = pasta(), chave = crypto.randomBytes(32);
  fs.writeFileSync(path.join(d, 'a.txt'), 'x'.repeat(5000));
  await cifrar(path.join(d, 'a.txt'), path.join(d, 'a.enc'), chave);
  const b = fs.readFileSync(path.join(d, 'a.enc')); b[100] ^= 1; fs.writeFileSync(path.join(d, 'a.enc'), b);
  await assert.rejects(decifrar(path.join(d, 'a.enc'), path.join(d, 'b.txt'), chave));
});

test('tar: empacota, extrai e confere o hash', async () => {
  const d = pasta();
  fs.writeFileSync(path.join(d, 'um.txt'), 'primeiro'); fs.writeFileSync(path.join(d, 'dois.txt'), 'segundo');
  await escreverTar(path.join(d, 'p.tar'), [{ nome: 'um.txt', caminho: path.join(d, 'um.txt') }, { nome: 'dois.txt', caminho: path.join(d, 'dois.txt') }]);
  lerTar(path.join(d, 'p.tar'), path.join(d, 'out'));
  assert.equal(fs.readFileSync(path.join(d, 'out', 'um.txt'), 'utf8'), 'primeiro');
  assert.equal(await sha256Arquivo(path.join(d, 'out', 'dois.txt')), await sha256Arquivo(path.join(d, 'dois.txt')));
});

test('tar: nome com ".." não escapa da pasta de destino', async () => {
  const d = pasta();
  fs.writeFileSync(path.join(d, 'x.txt'), 'x');
  await escreverTar(path.join(d, 'p.tar'), [{ nome: '../fora.txt', caminho: path.join(d, 'x.txt') }]);
  try { lerTar(path.join(d, 'p.tar'), path.join(d, 'out')); } catch {}
  assert.equal(fs.existsSync(path.join(d, 'fora.txt')), false);
});

test('retenção: guarda 7 diários e sempre o mais recente', () => {
  const nomes = [];
  for (let i = 1; i <= 20; i++) nomes.push(`arcane-backup-202610${String(i).padStart(2, '0')}-030000.arcanebak`);
  const { manter, apagar } = quaisManter(nomes, new Date('2026-10-20T12:00:00Z'));
  assert.ok(manter.includes('arcane-backup-20261020-030000.arcanebak'));
  assert.ok(manter.length >= 7 && apagar.length > 0 && manter.length + apagar.length === 20);
});
