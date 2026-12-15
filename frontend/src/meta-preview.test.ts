// @ts-expect-error Vitest runs on Node; the frontend app omits Node type definitions.
import { readFileSync, statSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

const frontendRoot = (globalThis as typeof globalThis & { process: { cwd(): string } }).process.cwd();

describe('social preview metadata and image', () => {
  it('ships a valid 1200x630 PNG below 600 KB', () => {
    const imagePath = `${frontendRoot}/public/og-image.png`;
    const image = readFileSync(imagePath);
    expect(Array.from(image.subarray(0, 8))).toEqual([137, 80, 78, 71, 13, 10, 26, 10]);
    expect(image.readUInt32BE(16)).toBe(1200);
    expect(image.readUInt32BE(20)).toBe(630);
    expect(statSync(imagePath).size).toBeLessThan(600 * 1024);
  });

  it('uses absolute HTTPS image URLs for Open Graph and Twitter', () => {
    const html = readFileSync(`${frontendRoot}/index.html`, 'utf8');
    for (const name of ['og:image', 'twitter:image']) {
      const tag = html.match(new RegExp(`<meta[^>]+(?:property|name)="${name}"[^>]+>`))?.[0];
      const url = tag?.match(/content="([^"]+)"/)?.[1];
      expect(url).toMatch(/^https:\/\//);
      expect(url).toBe('https://chinescan.net/og-image.png?v=2');
    }
  });
});
