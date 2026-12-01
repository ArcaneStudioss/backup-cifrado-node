# backup-cifrado-node

Biblioteca de backup em **Node.js puro, sem dependências**, extraída do Arcane CRM (código privado). Faz o que um backup sério precisa: cifra, confere, guarda cópias por prazo e envia para fora do servidor.

## O que tem
- **Cifragem AES-256-GCM** de ponta a ponta. O modo GCM autentica o arquivo: chave errada ou arquivo adulterado é recusado, não vira lixo silencioso.
- **Empacotamento tar + gzip** feito à mão (`escreverTar`/`lerTar`), com proteção contra nomes com `..` que tentam escrever fora da pasta.
- **Retenção** 7 diários, 4 semanais e 6 mensais (`quaisManter`). O backup mais recente nunca é apagado.
- **Envio para S3 compatível** (Cloudflare R2, Backblaze B2, MinIO) com assinatura AWS SigV4 própria e exigência de HTTPS.
- **Backup consistente de SQLite** com `VACUUM INTO` e `PRAGMA integrity_check` (`criarBackup`, usado no CRM).

## Testes
```
npm test
```
6 testes automáticos: cifra e decifra, chave errada, arquivo adulterado, tar, caminho malicioso no tar e retenção. Requer Node 22 ou superior.

## Uso
```js
const { cifrar, decifrar, quaisManter } = require('./backup-lib');
await cifrar('banco.db', 'banco.db.enc', chave32bytes);
await decifrar('banco.db.enc', 'banco.restaurado.db', chave32bytes);
```

## Por que existe
Um backup que nunca foi restaurado não é backup. A rotina completa do CRM faz o backup, restaura e compara o resultado em teste automático. Aqui ficam as peças reutilizáveis.

Autor: Gabriel · [Arcane Studios](https://arcanestudios.io)
