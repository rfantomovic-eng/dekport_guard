/**
 * Запускает все тестовые файлы по очереди и падает, если хоть один упал.
 * Использование: node test/run-all.mjs
 */
import { spawnSync } from 'node:child_process';
import { readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const files = readdirSync(here)
  .filter((name) => name.endsWith('.test.mjs'))
  .sort();

let failed = 0;
for (const file of files) {
  const path = join(here, file);
  process.stdout.write(`\n=== ${file}\n`);
  const result = spawnSync(process.execPath, [path], { stdio: 'inherit' });
  if (result.status !== 0) {
    failed += 1;
    console.error(`FAILED: ${file}`);
  }
}

console.log(`\n${files.length - failed}/${files.length} test files passed`);
if (failed > 0) process.exit(1);
