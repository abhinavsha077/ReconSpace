// Runs in an isolated context. It only tells the page that it is inside the
// desktop shell, so the page can switch to its native glass layout.
'use strict';
const { contextBridge } = require('electron');

const arg = ((process && process.argv) || []).find((a) => a.startsWith('--reconspace-material='));
const material = arg ? arg.split('=')[1] : 'none';

contextBridge.exposeInMainWorld('reconspaceDesktop', Object.freeze({ desktop: true, material, platform: process.platform }));

window.addEventListener('DOMContentLoaded', () => {
  const root = document.documentElement;
  root.classList.add('desktop-shell');
  root.classList.add(material === 'none' ? 'glass-css' : 'glass-native');
  root.dataset.platform = process.platform;
  const bar = document.createElement('div');
  bar.className = 'desktop-titlebar';
  bar.setAttribute('aria-hidden', 'true');
  bar.innerHTML = '<i></i><b>ReconSpace</b>';
  document.body.prepend(bar);
});
