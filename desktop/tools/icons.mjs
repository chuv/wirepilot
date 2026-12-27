// Run node desktop/tools/icons.mjs after changing mark.svg. Review the rendered
// icons before updating their checksums in tools/check-public.mjs.
import { readFile, writeFile } from 'node:fs/promises'
import { chromium } from 'playwright-core'

const source = await readFile(new URL('../src/mark.svg', import.meta.url), 'utf8')
const icons = new URL('../src-tauri/icons/', import.meta.url)
// Tauri picks the first ICO entry on Windows and the first configured PNG on macOS
// for the tray. Both should use the more legible small artwork.
const sizes = [32, 16, 20, 24, 40, 48, 64, 96, 128, 256]
const browser = await chromium.launch({
  channel: process.env.WIREPILOT_BROWSER || 'msedge',
  args: ['--disable-background-networking', '--disable-sync', '--no-first-run'],
})
const frames = []
try {
  const page = await browser.newPage({ offline: true })
  for (const size of [...sizes, 512]) {
    const url = await page.evaluate(
      async ({ source, size }) => {
        const svg = new DOMParser().parseFromString(source, 'image/svg+xml').documentElement
        // Keep the plane and cable visible when the tray scales 32 px down to 16.
        if (size <= 32) {
          const [plane, latch] = svg.querySelectorAll('path[stroke]')
          plane.setAttribute('stroke-width', size <= 20 ? '12' : '10')
          latch.setAttribute('stroke-width', '5')
        }
        const image = new Image()
        image.src = 'data:image/svg+xml,' + encodeURIComponent(svg.outerHTML)
        await image.decode()
        const canvas = document.createElement('canvas')
        canvas.width = canvas.height = size * 4
        const ctx = canvas.getContext('2d')
        ctx.scale(canvas.width / 128, canvas.height / 128)
        ctx.fillStyle = '#10181e'
        ctx.roundRect(2, 2, 124, 124, 30)
        ctx.fill()
        const inset = size <= 32 ? 7 : 10
        ctx.drawImage(image, inset, inset, 128 - 2 * inset, 128 - 2 * inset)
        const output = document.createElement('canvas')
        output.width = output.height = size
        const downsample = output.getContext('2d')
        downsample.imageSmoothingQuality = 'high'
        downsample.drawImage(canvas, 0, 0, size, size)
        return output.toDataURL()
      },
      { source, size },
    )
    frames.push(Buffer.from(url.split(',')[1], 'base64'))
  }
} finally {
  await browser.close()
}

await writeFile(new URL('icon.png', icons), frames.pop())
await writeFile(new URL('small.png', icons), frames[0])

// ICONDIR followed by one ICONDIRENTRY per PNG frame.
const header = Buffer.alloc(6 + sizes.length * 16)
header.writeUInt16LE(1, 2)
header.writeUInt16LE(sizes.length, 4)
let offset = header.length
for (const [i, frame] of frames.entries()) {
  const entry = 6 + i * 16
  header[entry] = header[entry + 1] = sizes[i] === 256 ? 0 : sizes[i]
  header.writeUInt16LE(1, entry + 4)
  header.writeUInt16LE(32, entry + 6)
  header.writeUInt32LE(frame.length, entry + 8)
  header.writeUInt32LE(offset, entry + 12)
  offset += frame.length
}
await writeFile(new URL('icon.ico', icons), Buffer.concat([header, ...frames]))
