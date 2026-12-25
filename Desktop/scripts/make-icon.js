// Turn the logo (Source/reconspace/assets/logo.svg) into build/icon.png and build/icon.ico.
// Run: npm run icon
'use strict';
const { app, BrowserWindow } = require('electron');
const fs = require('node:fs');
const path = require('node:path');

const SIZES = [16, 24, 32, 48, 64, 128, 256];
const svg = fs.readFileSync(path.resolve(__dirname, '../../Source/reconspace/assets/logo.svg'), 'utf8');

app.whenReady().then(async () => {
  const win = new BrowserWindow({ show: false });
  await win.loadURL('data:text/html,<meta charset=utf-8>');
  const draw = async (size) => Buffer.from(await win.webContents.executeJavaScript(`(async () => {
    const image = new Image(${size}, ${size});
    image.src = 'data:image/svg+xml,' + encodeURIComponent(${JSON.stringify(svg)}.replace('<svg ', '<svg width="${size}" height="${size}" '));
    await image.decode();
    const canvas = document.createElement('canvas');
    canvas.width = canvas.height = ${size};
    canvas.getContext('2d').drawImage(image, 0, 0, ${size}, ${size});
    return canvas.toDataURL('image/png').split(',')[1];
  })()`), 'base64');

  const images = [];
  for (const size of SIZES) images.push(await draw(size));
  // An .ico file is a small table followed by the PNG images themselves.
  const head = Buffer.alloc(6 + 16 * images.length);
  head.writeUInt16LE(1, 2);
  head.writeUInt16LE(images.length, 4);
  let offset = head.length;
  images.forEach((png, i) => {
    const at = 6 + 16 * i;
    head.writeUInt8(SIZES[i] % 256, at);
    head.writeUInt8(SIZES[i] % 256, at + 1);
    head.writeUInt16LE(1, at + 4);
    head.writeUInt16LE(32, at + 6);
    head.writeUInt32LE(png.length, at + 8);
    head.writeUInt32LE(offset, at + 12);
    offset += png.length;
  });
  const out = path.resolve(__dirname, '../build');
  fs.writeFileSync(path.join(out, 'icon.ico'), Buffer.concat([head, ...images]));
  fs.writeFileSync(path.join(out, 'icon.png'), await draw(512));
  app.quit();
}).catch((error) => { console.error(error); app.exit(1); });
