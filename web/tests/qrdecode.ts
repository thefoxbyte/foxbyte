// SPDX-License-Identifier: AGPL-3.0-or-later
import jsQR from 'jsqr'

// Reads back what the Security page's QR code says, from the SVG it drew: the
// viewBox gives the size in modules and the last path draws the dark modules
// as one-module-high runs ("M3 4h5v1H3z", or "M3,4 h1v1H3z" at a row's end).
// The modules are painted into a bitmap, four pixels each, and decoded with
// jsQR, so a test checks what a phone camera would read, not what the page
// meant to draw. Used by the component test and the UI suite alike.
export function decodeQRPath(viewBox: string, d: string): string | null {
  const n = Number(viewBox.trim().split(/[\s,]+/)[2])
  if (!Number.isInteger(n) || n <= 0) return null
  const quiet = 4, scale = 4
  const side = (n + 2 * quiet) * scale
  const px = new Uint8ClampedArray(side * side * 4).fill(255)
  const dark = (x: number, y: number) => {
    for (let dy = 0; dy < scale; dy++) {
      for (let dx = 0; dx < scale; dx++) {
        const i = (((y + quiet) * scale + dy) * side + (x + quiet) * scale + dx) * 4
        px[i] = px[i + 1] = px[i + 2] = 0
      }
    }
  }
  for (const m of d.matchAll(/M(\d+)[ ,](\d+) ?h(\d+)v1H\d+z/g)) {
    const [x, y, w] = [Number(m[1]), Number(m[2]), Number(m[3])]
    for (let k = 0; k < w; k++) dark(x + k, y)
  }
  return jsQR(px, side, side)?.data ?? null
}
