import { createRequire } from 'node:module';
import { copyFile, stat, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const require = createRequire(import.meta.url);
const { chromium } = require('../frontend/node_modules/@playwright/test');
const root = resolve(import.meta.dirname, '..');
const html = pathToFileURL(resolve(root, 'assets/cover/cover.html')).href;
const browser = await chromium.launch({ headless: true });
try {
  const page = await browser.newPage({ viewport: { width: 1280, height: 640 }, deviceScaleFactor: 1 });
  await page.goto(html);
  await page.evaluate(async () => {
    await document.fonts.ready;
    const images = [...document.images];
    await Promise.all(images.map(image => image.decode()));
    const broken = images.filter(image => image.naturalWidth === 0);
    if (broken.length) {
      throw new Error(`Cover image failed to load: ${broken.map(image => image.currentSrc || image.src).join(', ')}`);
    }
  });
  for (const [file, width, height] of [['social-preview.png', 1280, 640], ['og-image.png', 1200, 630]]) {
    await page.goto(html);
    await page.setViewportSize({ width, height });
    const outputPath = resolve(root, 'assets', file);
    await page.screenshot({ path: outputPath, animations: 'disabled' });
    await page.goto(pathToFileURL(outputPath).href);
    const compactPng = await page.evaluate(async () => {
      const image = document.querySelector('img');
      if (!image || image.naturalWidth === 0) throw new Error('Generated preview could not be decoded.');
      const canvas = document.createElement('canvas');
      canvas.width = image.naturalWidth;
      canvas.height = image.naturalHeight;
      const context = canvas.getContext('2d');
      if (!context) throw new Error('Canvas context is unavailable.');
      context.drawImage(image, 0, 0);
      const pixels = context.getImageData(0, 0, canvas.width, canvas.height);
      for (let index = 0; index < pixels.data.length; index += 4) {
        pixels.data[index] &= 248;
        pixels.data[index + 1] &= 248;
        pixels.data[index + 2] &= 248;
      }
      context.putImageData(pixels, 0, 0);
      return canvas.toDataURL('image/png').split(',')[1];
    });
    await writeFile(outputPath, Buffer.from(compactPng, 'base64'));
    const output = await stat(outputPath);
    if (output.size >= 600 * 1024) throw new Error(`${file} exceeds the 600 KB size limit.`);
    console.log(`${file}: ${width}x${height}, ${output.size} bytes`);
  }
  await copyFile(resolve(root, 'assets', 'og-image.png'), resolve(root, 'frontend', 'public', 'og-image.png'));
} finally {
  await browser.close();
}
