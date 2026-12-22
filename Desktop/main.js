// ReconSpace desktop shell for Windows.
//
// The app is one native window. The Python engine (the same one the web
// dashboard uses) runs as a hidden child process bound to 127.0.0.1 with a
// random port and a per-launch token; the window loads its UI and nothing
// else. On Windows 11 the window uses the system acrylic material, so the
// glass you see is real Windows glass, not a browser page.
'use strict';

const { app, BrowserWindow, Menu, shell, nativeTheme, screen } = require('electron');
const { spawn } = require('node:child_process');
const path = require('node:path');
const fs = require('node:fs');
const os = require('node:os');

const APP_NAME = 'ReconSpace';
let mainWindow = null;
let engine = null;
let engineOrigin = '';
let quitting = false;

// An administrator window runs beside the normal one, so it needs its own profile and lock.
if (process.argv.includes('--elevated')) app.setPath('userData', `${app.getPath('userData')}-admin`);
const firstInstance = app.requestSingleInstanceLock();
if (!firstInstance) app.quit();
app.setAppUserModelId('com.reconspace.desktop');
nativeTheme.themeSource = 'dark';

function windowsBuild() {
  if (process.platform !== 'win32') return 0;
  const parts = os.release().split('.');
  return Number(parts[2] || 0);
}

// Acrylic needs Windows 11 22H2 (build 22621) or later. Older systems get a
// solid dark window with CSS glass panels instead.
function material() {
  if (process.env.RECONSPACE_MATERIAL) return process.env.RECONSPACE_MATERIAL;
  return windowsBuild() >= 22621 ? 'acrylic' : 'none';
}

function engineCommand() {
  if (app.isPackaged) {
    const base = path.join(process.resourcesPath, 'engine');
    // The engine starts this program again when the user asks for administrator rights.
    return { cmd: path.join(base, 'python', 'python.exe'), args: [], cwd: base, env: { RECONSPACE_DESKTOP_EXE: process.execPath } };
  }
  // Development: use the Source tree and a local Python 3.11+.
  const source = path.resolve(__dirname, '..', 'Source');
  const cmd = process.env.RECONSPACE_PYTHON || (process.platform === 'win32' ? 'py' : 'python3');
  const args = process.platform === 'win32' && !process.env.RECONSPACE_PYTHON ? ['-3'] : [];
  return { cmd, args, cwd: source, env: { PYTHONPATH: source } };
}

function startEngine() {
  return new Promise((resolve, reject) => {
    const { cmd, args, cwd, env } = engineCommand();
    const child = spawn(cmd, [...args, '-m', 'reconspace', 'serve', '--no-browser', '--port', '0'], {
      cwd,
      env: { ...process.env, ...env, PYTHONUNBUFFERED: '1', PYTHONDONTWRITEBYTECODE: '1' },
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    engine = child;
    let buffer = '';
    let errors = '';
    const timer = setTimeout(() => reject(new Error('The ReconSpace engine did not start within 30 seconds.')), 30000);
    child.stdout.setEncoding('utf8');
    child.stdout.on('data', (chunk) => {
      buffer += chunk;
      const match = buffer.match(/http:\/\/127\.0\.0\.1:(\d+)\/\?token=([A-Za-z0-9_\-]+)/);
      if (match) {
        clearTimeout(timer);
        resolve({ url: match[0], origin: `http://127.0.0.1:${match[1]}` });
      }
    });
    child.stderr.setEncoding('utf8');
    child.stderr.on('data', (chunk) => { errors = (errors + chunk).slice(-4000); });
    child.on('error', (err) => { clearTimeout(timer); reject(err); });
    child.on('exit', (code) => {
      engine = null;
      if (!quitting) {
        clearTimeout(timer);
        reject(new Error(`The ReconSpace engine stopped (exit code ${code}). ${errors.trim().split('\n').slice(-3).join(' ')}`));
        if (mainWindow && engineOrigin) showSplash('The ReconSpace engine stopped. Close and reopen the app.');
      }
    });
  });
}

function stopEngine() {
  if (!engine) return;
  // Only the engine. Uninstallers and updates it opened belong to the user and keep running.
  engine.kill();
  engine = null;
}

function showSplash(errorText) {
  const query = errorText ? { error: errorText } : {};
  return mainWindow.loadFile(path.join(__dirname, 'splash.html'), { query });
}

function createWindow() {
  const mat = material();
  const { width: sw, height: sh } = screen.getPrimaryDisplay().workAreaSize;
  mainWindow = new BrowserWindow({
    title: APP_NAME,
    width: Math.min(1320, Math.round(sw * 0.9)),
    height: Math.min(860, Math.round(sh * 0.9)),
    minWidth: 980,
    minHeight: 640,
    show: false,
    icon: path.join(__dirname, 'build', process.platform === 'win32' ? 'icon.ico' : 'icon.png'),
    backgroundColor: mat === 'none' ? '#16252b' : '#00000000',
    backgroundMaterial: mat === 'none' ? undefined : mat,
    titleBarStyle: 'hidden',
    titleBarOverlay: { color: '#00000000', symbolColor: '#e6f3f5', height: 44 },
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      spellcheck: false,
      additionalArguments: [`--reconspace-material=${mat}`],
    },
  });
  mainWindow.webContents.setUserAgent(`${mainWindow.webContents.getUserAgent()} ReconSpaceDesktop/${app.getVersion()}`);
  mainWindow.once('ready-to-show', () => mainWindow.show());

  // Stay inside the app: only the splash screen and the local engine may load.
  mainWindow.webContents.on('will-navigate', (event, url) => {
    if (url.startsWith('file://') || (engineOrigin && url.startsWith(engineOrigin + '/'))) return;
    event.preventDefault();
    if (/^https:\/\//.test(url)) shell.openExternal(url);
  });
  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    if (/^https:\/\//.test(url)) shell.openExternal(url);
    return { action: 'deny' };
  });
  mainWindow.on('closed', () => { mainWindow = null; });
  return mainWindow;
}

async function boot() {
  Menu.setApplicationMenu(null);
  createWindow();
  await showSplash();
  const started = Date.now();
  try {
    const { url, origin } = await startEngine();
    engineOrigin = origin;
    // Let the splash animation finish one loop so the hand-off feels smooth.
    const wait = Math.max(0, 900 - (Date.now() - started));
    await new Promise((r) => setTimeout(r, wait));
    await mainWindow.loadURL(url);
    maybeCapture();
  } catch (err) {
    showSplash(err && err.message ? err.message : String(err));
  }
}

// Developer aid: RECONSPACE_CAPTURE=<png path> saves a screenshot and quits.
function maybeCapture() {
  const target = process.env.RECONSPACE_CAPTURE;
  if (!target) return;
  const delay = Number(process.env.RECONSPACE_CAPTURE_DELAY || 2500);
  setTimeout(async () => {
    const script = process.env.RECONSPACE_CAPTURE_SCRIPT;
    if (script) {
      try { await mainWindow.webContents.executeJavaScript(fs.readFileSync(script, 'utf8')); } catch (e) { console.error('capture script failed', e); }
      await new Promise((r) => setTimeout(r, Number(process.env.RECONSPACE_CAPTURE_AFTER || 2500)));
    }
    const image = await mainWindow.webContents.capturePage();
    fs.writeFileSync(target, image.toPNG());
    app.quit();
  }, delay);
}

app.on('second-instance', () => {
  if (mainWindow) {
    if (mainWindow.isMinimized()) mainWindow.restore();
    mainWindow.focus();
  }
});
if (firstInstance) app.whenReady().then(boot);
app.on('before-quit', () => { quitting = true; stopEngine(); });
app.on('window-all-closed', () => { quitting = true; stopEngine(); app.quit(); });
