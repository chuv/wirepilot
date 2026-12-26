// Produce a self-contained, offline preview. Tauri uses the original dist assets.
import { readFile, mkdir, writeFile } from 'node:fs/promises'
import path from 'node:path'

const read = (file) => readFile(file, 'utf8')
const html = await read('dist/index.html')
const src = /<script [^>]*src="\.\/(assets\/[^"]+\.js)"[^>]*><\/script>/
const link = /<link [^>]*href="\.\/(assets\/[^"]+\.css)"[^>]*>/
const script = await read('dist/' + html.match(src)[1])
const css = await read('dist/' + html.match(link)[1])
if (/url\((?!["']?data:)/.test(css)) throw Error('External asset in preview')
const licenses = ['@tauri-apps/api\n' + (await read('node_modules/@tauri-apps/api/LICENSE_MIT'))]
for (const name of [
  'react',
  'react-dom',
  'scheduler',
  'lucide-react',
  'world-atlas',
  'country-flag-icons',
  '@fontsource-variable/inter',
]) {
  licenses.push(name + '\n' + (await read(path.join('node_modules', name, 'LICENSE'))))
}
const notice = licenses.join('\n\n')
await writeFile('dist/notices.txt', notice)
const portable = html
  .replace(src, () => '<script type="module">' + script.replaceAll('</script', '<\\/script') + '</script>')
  .replace(link, () => '<style>' + css + '</style>')
  .replace('</body>', () => '<!--\n' + notice.replaceAll('--', '- -') + '\n--></body>')
await mkdir('dist-preview', { recursive: true })
await writeFile('dist-preview/WirePilot.html', portable)
