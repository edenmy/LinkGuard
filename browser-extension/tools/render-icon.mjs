// Tiny dependency-free anti-aliased renderer for the LinkGuard shield icon SVG.
import { readFile, writeFile } from 'node:fs/promises';
import { deflateSync } from 'node:zlib';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const svg = await readFile(join(root, 'tools/linkguard-icon.svg'), 'utf8');

function parseColor(hex) {
  const value = hex.replace('#', '');
  return [
    parseInt(value.slice(0, 2), 16),
    parseInt(value.slice(2, 4), 16),
    parseInt(value.slice(4, 6), 16),
  ];
}

// Flatten M/L/C/Z path commands into a closed polygon of [x, y, ...] points.
function flattenPath(d, steps = 24) {
  const tokens = d.match(/[A-Za-z]|-?\d+(?:\.\d+)?/g) || [];
  const points = [];
  let index = 0;
  let cx = 0;
  let cy = 0;
  const push = (x, y) => { points.push(x, y); cx = x; cy = y; };
  while (index < tokens.length) {
    const cmd = tokens[index++];
    if (cmd === 'M' || cmd === 'L') {
      push(Number(tokens[index++]), Number(tokens[index++]));
    } else if (cmd === 'C') {
      const [x1, y1, x2, y2, x3, y3] = tokens.slice(index, index + 6).map(Number);
      index += 6;
      const [x0, y0] = [cx, cy];
      for (let s = 1; s <= steps; s++) {
        const t = s / steps;
        const u = 1 - t;
        const x = u * u * u * x0 + 3 * u * u * t * x1 + 3 * u * t * t * x2 + t * t * t * x3;
        const y = u * u * u * y0 + 3 * u * u * t * y1 + 3 * u * t * t * y2 + t * t * t * y3;
        push(x, y);
      }
    }
  }
  return points;
}

const fillMatch = svg.match(/<path[^>]*fill="(#[0-9a-fA-F]{6})"[^>]*d="([^"]+)"/);
const strokeMatch = svg.match(/<path[^>]*stroke="(#[0-9a-fA-F]{6})"[^>]*stroke-width="([^"]+)"[^>]*d="([^"]+)"/);
const shieldColor = parseColor(fillMatch[1]);
const polygon = flattenPath(fillMatch[2]);
const checkColor = parseColor(strokeMatch[1]);
const strokeRadius = Number(strokeMatch[2]) / 2;
const strokePoints = flattenPath(strokeMatch[3]);

const inside = (x, y, coords) => {
  let hit = false;
  for (let i = 0, j = coords.length - 2; i < coords.length; j = i, i += 2) {
    const [xi, yi, xj, yj] = [coords[i], coords[i + 1], coords[j], coords[j + 1]];
    if ((yi > y) !== (yj > y) && x < (xj - xi) * (y - yi) / (yj - yi) + xi) hit = !hit;
  }
  return hit;
};

const distanceToSegment = (x, y, ax, ay, bx, by) => {
  const dx = bx - ax;
  const dy = by - ay;
  const lenSq = dx * dx + dy * dy;
  const t = lenSq === 0 ? 0 : Math.max(0, Math.min(1, ((x - ax) * dx + (y - ay) * dy) / lenSq));
  return Math.hypot(x - ax - t * dx, y - ay - t * dy);
};

function chunk(type, data) {
  const name = Buffer.from(type);
  const body = Buffer.concat([name, data]);
  let crc = 0xffffffff;
  for (const byte of body) {
    crc ^= byte;
    for (let bit = 0; bit < 8; bit++) crc = crc & 1 ? (crc >>> 1) ^ 0xedb88320 : crc >>> 1;
  }
  const out = Buffer.alloc(4);
  out.writeUInt32BE((crc ^ 0xffffffff) >>> 0);
  const length = Buffer.alloc(4);
  length.writeUInt32BE(data.length);
  return Buffer.concat([length, body, out]);
}

const SAMPLES = 8;
const TOTAL_SAMPLES = SAMPLES * SAMPLES;

for (const size of [16, 32, 48, 128]) {
  const raw = Buffer.alloc((size * 4 + 1) * size);
  const scale = size / 108;
  for (let y = 0; y < size; y++) {
    raw[y * (size * 4 + 1)] = 0;
    for (let x = 0; x < size; x++) {
      let r = 0;
      let g = 0;
      let b = 0;
      let a = 0;
      for (let sy = 0; sy < SAMPLES; sy++) {
        for (let sx = 0; sx < SAMPLES; sx++) {
          const px = (x + (sx + 0.5) / SAMPLES) / scale;
          const py = (y + (sy + 0.5) / SAMPLES) / scale;
          let onStroke = false;
          for (let i = 0; i < strokePoints.length - 2; i += 2) {
            if (distanceToSegment(px, py, strokePoints[i], strokePoints[i + 1], strokePoints[i + 2], strokePoints[i + 3]) <= strokeRadius) {
              onStroke = true;
              break;
            }
          }
          if (onStroke) {
            r += checkColor[0];
            g += checkColor[1];
            b += checkColor[2];
            a += 1;
          } else if (inside(px, py, polygon)) {
            r += shieldColor[0];
            g += shieldColor[1];
            b += shieldColor[2];
            a += 1;
          }
        }
      }
      if (a > 0) {
        const pixel = y * (size * 4 + 1) + 1 + x * 4;
        raw[pixel] = Math.round(r / a);
        raw[pixel + 1] = Math.round(g / a);
        raw[pixel + 2] = Math.round(b / a);
        raw[pixel + 3] = Math.round((a / TOTAL_SAMPLES) * 255);
      }
    }
  }
  const header = Buffer.alloc(13);
  header.writeUInt32BE(size, 0);
  header.writeUInt32BE(size, 4);
  header[8] = 8;
  header[9] = 6;
  const png = Buffer.concat([
    Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]),
    chunk('IHDR', header),
    chunk('IDAT', deflateSync(raw)),
    chunk('IEND', Buffer.alloc(0)),
  ]);
  await writeFile(join(root, `icons/${size}.png`), png);
}
