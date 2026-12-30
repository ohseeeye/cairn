import * as esbuild from 'esbuild';
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { gzipSync } from 'node:zlib';
import { resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = dirname(fileURLToPath(import.meta.url));
const outDir = resolve(root, '../internal/ui/static');
mkdirSync(outDir, { recursive: true });

// Curated language set for Shiki syntax highlighting to keep the embedded
// static bundle compact while covering everyday forge repositories.
const INCLUDED_LANGS = [
  'go',
  'typescript',
  'tsx',
  'javascript',
  'jsx',
  'json',
  'jsonc',
  'yaml',
  'toml',
  'markdown',
  'html',
  'css',
  'scss',
  'sql',
  'bash',
  'shellscript',
  'dockerfile',
  'python',
  'rust',
  'c',
  'java',
  'ruby',
  'php',
  'xml',
  'diff',
  'makefile',
  'protobuf',
  'hcl',
  'graphql',
  'ini',
  'dotenv',
  'nginx',
  'csharp',
  'kotlin',
  'swift',
  'zig',
];

const LANG_ALIASES = {
  sh: 'shellscript',
  shell: 'shellscript',
  zsh: 'shellscript',
  yml: 'yaml',
  md: 'markdown',
  ts: 'typescript',
  js: 'javascript',
  py: 'python',
  rs: 'rust',
  rb: 'ruby',
  cs: 'csharp',
  tf: 'hcl',
  terraform: 'hcl',
  docker: 'dockerfile',
  proto: 'protobuf',
  make: 'makefile',
};

const slimShikiPlugin = {
  name: 'slim-shiki',
  setup(build) {
    build.onResolve({ filter: /^shiki\/langs$/ }, () => ({
      path: 'shiki/langs',
      namespace: 'slim-shiki-langs',
    }));
    build.onLoad({ filter: /.*/, namespace: 'slim-shiki-langs' }, () => {
      const imports = INCLUDED_LANGS.map(
        (l, i) => `import lang_${i} from '@shikijs/langs/${l}';`,
      ).join('\n');
      const entries = INCLUDED_LANGS.map(
        (l, i) => `  ${JSON.stringify(l)}: async () => ({ default: lang_${i} }),`,
      );
      for (const [alias, target] of Object.entries(LANG_ALIASES)) {
        const idx = INCLUDED_LANGS.indexOf(target);
        if (idx >= 0) {
          entries.push(`  ${JSON.stringify(alias)}: async () => ({ default: lang_${idx} }),`);
        }
      }
      return {
        contents: `${imports}\nexport const bundledLanguages = {\n${entries.join('\n')}\n};\n`,
        resolveDir: root,
      };
    });

    build.onResolve({ filter: /^shiki\/themes$/ }, () => ({
      path: 'shiki/themes',
      namespace: 'slim-shiki-themes',
    }));
    build.onLoad({ filter: /.*/, namespace: 'slim-shiki-themes' }, () => ({
      contents: `export const bundledThemes = {};\n`,
      resolveDir: root,
    }));

    build.onResolve({ filter: /^shiki\/wasm$/ }, () => ({
      path: 'shiki/wasm',
      namespace: 'slim-stub',
    }));
    build.onResolve({ filter: /^@shikijs\/engine-oniguruma/ }, () => ({
      path: 'onig-stub',
      namespace: 'slim-stub',
    }));
    build.onResolve({ filter: /^@pierre\/highlights$/ }, () => ({
      path: 'highlights-stub',
      namespace: 'slim-stub',
    }));
    build.onLoad({ filter: /.*/, namespace: 'slim-stub' }, () => ({
      contents: `
        export default {};
        export function createOnigurumaEngine() { throw new Error('use shiki-js'); }
        export function createHighlighter() { throw new Error('use shiki-js'); }
        export class LiveTokenizer {}
        export function codeToTokens() { throw new Error('use shiki-js'); }
        export function isSupportedLanguage() { return false; }
        export function registerLanguages() {}
      `,
      resolveDir: root,
    }));
  },
};

const result = await esbuild.build({
  entryPoints: [resolve(root, 'src/diffs.ts')],
  bundle: true,
  format: 'esm',
  target: ['es2022'],
  minify: true,
  sourcemap: false,
  write: false,
  plugins: [slimShikiPlugin],
  define: {
    'process.env.NODE_ENV': '"production"',
  },
});

const mainGz = gzipSync(result.outputFiles[0].contents, { level: 9 });
writeFileSync(resolve(outDir, 'cairn-diffs.js.gz'), mainGz);

const workerRaw = readFileSync(
  resolve(root, 'node_modules/@pierre/diffs/dist/worker/worker-portable.js'),
);
const workerGz = gzipSync(workerRaw, { level: 9 });
writeFileSync(resolve(outDir, 'cairn-diffs-worker.js.gz'), workerGz);

// Clean up any old uncompressed outputs.
for (const old of ['cairn-diffs.js', 'cairn-diffs-worker.js']) {
  rmSync(resolve(outDir, old), { force: true });
}

console.log(`cairn-diffs.js.gz: ${(mainGz.length / 1024).toFixed(1)} KiB`);
console.log(`cairn-diffs-worker.js.gz: ${(workerGz.length / 1024).toFixed(1)} KiB`);
