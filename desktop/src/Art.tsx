import { useEffect, useRef } from 'react'
import { AppWindow, Server } from 'lucide-react'
import world from 'world-atlas/land-110m.json'
import { countries, type Country } from './model'

// Decode land outlines once. No map tiles, IP geolocation or remote requests.
function landMask() {
  const mask = document.createElement('canvas')
  mask.width = 1320
  mask.height = 440
  const ctx = mask.getContext('2d')!
  ctx.scale(2, 2)
  const { scale, translate } = world.transform
  const arcs = world.arcs.map((arc) => {
    let x = 0,
      y = 0
    return arc.map(([dx, dy]) => {
      x += dx
      y += dy
      const lon = x * scale[0] + translate[0],
        lat = y * scale[1] + translate[1]
      return [332 + lon * 1.94, 164 - lat * 1.91] as const
    })
  })
  ctx.fillStyle = 'white'
  for (const polygon of world.objects.land.geometries[0].arcs) {
    ctx.beginPath()
    for (const ring of polygon) {
      let first = true
      for (const i of ring) {
        const points = i < 0 ? [...arcs[~i]].reverse() : arcs[i]
        for (const [x, y] of points) {
          if (first) ctx.moveTo(x, y)
          else ctx.lineTo(x, y)
          first = false
        }
      }
      ctx.closePath()
    }
    ctx.fill('evenodd')
  }
  return ctx.getImageData(0, 0, 1320, 440).data
}

let mask: Uint8ClampedArray | undefined
export function NetworkMap({ active }: { active: boolean }) {
  const ref = useRef<HTMLCanvasElement>(null)
  useEffect(() => {
    const canvas = ref.current!
    const ctx = canvas.getContext('2d')!
    mask ??= landMask()
    const ink = mask
    const render = () => {
      const k = Math.max(2, devicePixelRatio)
      canvas.width = 660 * k
      canvas.height = 220 * k
      ctx.scale(k, k)
      const glow = ctx.createRadialGradient(364, 90, 8, 364, 90, 255)
      glow.addColorStop(0, '#0069585c')
      glow.addColorStop(1, '#0e766300')
      ctx.fillStyle = glow
      ctx.fillRect(0, 0, 660, 220)
      for (let x = 0; x < 660; x += 4)
        for (let y = 0; y < 220; y += 4) {
          const onLand = ink[(y * 2 * 1320 + x * 2) * 4 + 3] > 100
          const hue = Math.sin(x * 0.024 + y * 0.016)
          ctx.beginPath()
          ctx.arc(x, y, onLand ? 1.27 : 0.68, 0, Math.PI * 2)
          ctx.fillStyle = onLand
            ? 'rgba(66,198,181,' + (0.35 + 0.08 * hue + 0.12 * Math.cos((x - 330) / 130)) + ')'
            : 'rgba(117,205,206,.055)'
          ctx.fill()
        }
      const points = [
        [126, 91],
        [219, 164],
        [336, 80],
        [400, 53],
        [474, 122],
        [550, 100],
        [628, 177],
      ]
      for (const [i, j, height, strong] of [
        [0, 2, 111, 1],
        [1, 2, 69, 0],
        [2, 3, 33, 1],
        [2, 4, 91, 1],
        [2, 5, 121, 0],
        [3, 5, 52, 1],
        [4, 5, 48, 0],
        [4, 6, 81, 1],
        [0, 1, 55, 0],
      ]) {
        const [x, y] = points[i],
          [u, v] = points[j]
        ctx.beginPath()
        ctx.moveTo(x, y)
        ctx.quadraticCurveTo((x + u) / 2, (y + v) / 2 - height, u, v)
        ctx.strokeStyle = strong ? '#58f9dcde' : '#3be5ce66'
        ctx.setLineDash(strong ? [] : [3, 4])
        ctx.lineWidth = strong ? 1.45 : 1
        ctx.shadowColor = '#1ce7cc'
        ctx.shadowBlur = strong ? 9 : 0
        ctx.stroke()
        ctx.shadowBlur = 0
      }
      ctx.setLineDash([])
      points.forEach(([x, y], i) => {
        const r = i === 2 ? 6 : 4
        const bloom = ctx.createRadialGradient(x, y, 1, x, y, 24)
        bloom.addColorStop(0, '#2bf6cb85')
        bloom.addColorStop(1, '#2bf6cb00')
        ctx.fillStyle = bloom
        ctx.fillRect(x - 25, y - 25, 50, 50)
        ctx.beginPath()
        ctx.arc(x, y, r + 5, 0, Math.PI * 2)
        ctx.strokeStyle = '#4bf5d774'
        ctx.lineWidth = 1
        ctx.stroke()
        ctx.beginPath()
        ctx.arc(x, y, r, 0, Math.PI * 2)
        ctx.fillStyle = '#befff1'
        ctx.fill()
        ctx.strokeStyle = '#39f8ca'
        ctx.lineWidth = 2
        ctx.stroke()
      })
    }
    render()
  }, [])
  return <canvas aria-hidden className={'map' + (active ? '' : ' inactive')} ref={ref} />
}

export function Wordmark() {
  return (
    <svg viewBox="0 0 52 50" fill="none" aria-hidden className="brand-icon">
      <path d="M1 22 50 1 22 27 11 25Z" fill="#38E0C1" />
      <path d="M22 27 50 1 24 36 19 45Z" fill="#179F97" />
      <path d="M50 1 37 50 24 33Z" fill="#62F6D7" />
    </svg>
  )
}

export function CiscoMark() {
  return (
    <svg viewBox="0 0 48 32" width="43" height="32" aria-hidden>
      {[6, 14, 24, 14, 6, 14, 24, 14, 6].map((h, i) => (
        <rect key={i} x={2 + i * 5.1} y={16 - h / 2} width={3.25} height={h} rx={1.6} fill="currentColor" />
      ))}
    </svg>
  )
}

// Offline assets work in Windows WebView2 even when flags render as two letters.
const flags = import.meta.glob('../node_modules/country-flag-icons/1x1/*.svg', {
  eager: true,
  query: '?inline',
  import: 'default',
}) as Record<string, string>

export function Flag({ code }: { code: Country }) {
  const flag = flags[`../node_modules/country-flag-icons/1x1/${code.toUpperCase()}.svg`]
  if (flag)
    return (
      <span aria-hidden className="flag">
        <img className="flag-image" alt="" src={flag} />
      </span>
    )
  return (
    <span aria-hidden className={'flag ' + code}>
      {!Object.hasOwn(countries, code) && <span className="iso-code">{code.toUpperCase()}</span>}
      {code === 'local' && <Server size="75%" />}
      {code === 'gb' && (
        <svg viewBox="0 0 30 30">
          <path stroke="white" strokeWidth="6" d="M0 5 30 25M0 25 30 5" />
          <path stroke="#de3146" strokeWidth="2" d="M0 5 30 25M0 25 30 5" />
          <path stroke="white" strokeWidth="10" d="M0 15h30M15 0v30" />
          <path stroke="#de3146" strokeWidth="5.5" d="M0 15h30M15 0v30" />
        </svg>
      )}
      {code === 'tr' && (
        <svg viewBox="0 0 30 30">
          <circle fill="white" cx="12" cy="15" r="7" />
          <circle fill="#e33345" cx="14" cy="15" r="5.6" />
          <path fill="white" d="m17 15 7-2-4 6v-8l4 6Z" />
        </svg>
      )}
    </span>
  )
}

export function AppIcon({ kind }: { kind: string }) {
  const artwork: Record<string, React.ReactNode> = {
    webstorm64: (
      <>
        <path d="M1 7 11 1 32 5 35 25 24 35 3 30Z" fill="#13c9f1" />
        <path d="M1 7 16 15 32 5 20 29 3 30Z" fill="#127cff" />
        <path d="M32 5 35 25 20 29Z" fill="#d9fb35" />
        <rect x="7" y="7" width="22" height="22" fill="#111317" />
        <text x="9" y="19" fontSize="11" fontWeight="760" fill="white">
          WS
        </text>
        <path d="M10 25h8" stroke="white" strokeWidth="1.7" />
      </>
    ),
    discord: (
      <>
        <rect fill="#5865f2" width="36" height="36" rx="10" />
        <path
          fill="white"
          d="M12.6 9.5c-2 .4-3.6 1-5.2 1.8-2.6 4.2-3.5 8.6-3 12.9 2.2 1.6 4.4 2.5 6.5 3.2l1.5-2.3-2.1-1 .6-.5c4.5 2 9.7 2 14.2 0l.6.5-2.1 1 1.5 2.3c2.1-.7 4.3-1.6 6.5-3.2.5-4.3-.4-8.7-3-12.9-1.6-.8-3.2-1.4-5.2-1.8l-.9 1.8c-3-.5-6-.5-9 0Z"
        />
        <g fill="#5865f2">
          <ellipse cx="13.4" cy="19" rx="2.34" ry="2.75" />
          <ellipse cx="22.6" cy="19" rx="2.34" ry="2.75" />
        </g>
      </>
    ),
    telegram: (
      <>
        <circle cx="18" cy="18" r="18" fill="#27A8E8" />
        <path
          d="M6 17.4 27.1 9c1.3-.5 2 .3 1.6 2l-3.4 16.2c-.2 1.1-1 1.5-2 .8l-7.5-5.6c-1.2-.8-.8-1.5-.1-2.1l8.4-7.7c.5-.5-.1-.7-.5-.4L12 19.8l-5.7-1.6q-1-.3-.3-.8"
          fill="white"
        />
      </>
    ),
    code: (
      <>
        <path
          d="M2 12 7 8 15 14 26 2 34 6 34 30 26 34 15 22 7 28 2 24 10 18ZM19 18 26 24 26 12Z"
          fill="#159ceb"
          fillRule="evenodd"
        />
        <path d="M26 2 34 6V30L26 34Z" fill="#1283ce" />
        <path d="M2 12 7 8 26 24V34Z" fill="#38aff6" />
      </>
    ),
    chrome: (
      <>
        <circle cx="18" cy="18" r="17" fill="#30ae63" />
        <path d="M3.3 9.5A17 17 0 0 1 32.7 9.5H18L10 22Z" fill="#f45346" />
        <path d="M32.7 9.5A17 17 0 0 1 18 35L25.3 22 18 9.5Z" fill="#facc3a" />
        <circle cx="18" cy="18" r="8" fill="#4191f5" stroke="white" strokeWidth="2" />
      </>
    ),
    firefox: (
      <>
        <defs>
          <linearGradient id="fire" x2=".3" y2="1">
            <stop stopColor="#fff257" />
            <stop offset=".5" stopColor="#ff8b20" />
            <stop offset="1" stopColor="#ff3066" />
          </linearGradient>
        </defs>
        <circle cx="18" cy="19" r="16" fill="#7229e9" />
        <path
          fill="url(#fire)"
          d="M18 1q14 6 15 15c3-3 0-5 0-5 6 13-3 24-15 24C5 35-2 23 3 12c.5-2 1-3 4-6q1 4 5 5l4-1-2 4 3 1c-12 2-6 14 4 11 10-4 5-15 1-16q2 2 1 5Q15 9 18 1Z"
        />
        <path d="M8 16q4 6 9 3 6-1 6 4c-10 9-17-1-15-7" fill="#fc5975" />
      </>
    ),
    spotify: (
      <>
        <circle cx="18" cy="18" r="18" fill="#22df70" />
        <path
          d="M7 12Q18 8 29 14M8 18Q18 15 27 20M10 24Q18 21 25 25"
          stroke="#111519"
          strokeWidth="3"
          strokeLinecap="round"
          fill="none"
        />
      </>
    ),
  }
  if (kind === 'webstorm') kind = 'webstorm64'
  return (
    <span aria-hidden className="app-icon">
      {Object.hasOwn(artwork, kind) ? (
        <svg viewBox="0 0 36 36">{artwork[kind]}</svg>
      ) : (
        <AppWindow size={21} />
      )}
    </span>
  )
}
