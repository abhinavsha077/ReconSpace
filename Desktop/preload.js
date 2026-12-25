// Runs in an isolated context. It only tells the page that it is inside the
// desktop shell, so the page can leave room for the title bar.
'use strict';
const { contextBridge } = require('electron');

contextBridge.exposeInMainWorld('reconspaceDesktop', Object.freeze({ desktop: true, platform: process.platform }));

window.addEventListener('DOMContentLoaded', () => {
  const root = document.documentElement;
  root.classList.add('desktop-shell');
  root.dataset.platform = process.platform;
  const bar = document.createElement('div');
  bar.className = 'desktop-titlebar';
  bar.setAttribute('aria-hidden', 'true');
  bar.innerHTML = '<b>ReconSpace</b>';
  document.body.prepend(bar);
});
