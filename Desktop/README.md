# ReconSpace for Windows (desktop app)

A native Windows window for ReconSpace with the same Smart Care UI, its own title bar and an installer.

## How it works

- `main.js` opens one window and shows `splash.html` while the engine starts.
- The engine is the same Python code as the web dashboard (`../Source/reconspace`). It runs hidden, bound to `127.0.0.1` on a random port with a per-launch token, and the window only loads that address. Links to other sites open in your browser.
- The installer bundles the official embeddable Python, so users do not need Python installed. Installs per user (no admin needed); cleaning Windows' own folders needs ReconSpace restarted as administrator.
- Closing the window stops the engine. Uninstallers and app updates it opened keep running.

## Build the installer (on Windows)

Needs Node.js 20+.

```bat
cd Desktop
build-windows.bat
```

Output: `Desktop\dist\ReconSpace-Setup-1.9.0.exe`.

Or run the **Windows desktop installer** GitHub Actions workflow by hand (Actions tab > Run workflow) and download the installer from the run's artifacts.

## Change the icon

Edit `../Source/reconspace/assets/logo.svg`, then run `npm run icon`. It writes `build/icon.ico` and `build/icon.png`.

## Run without installing (development)

```bat
cd Desktop
npm install
npm start
```

This uses `py -3` and the `Source` folder directly.

## Not yet done

- The installer is not code-signed, so Windows SmartScreen shows "Windows protected your PC" on first run (More info > Run anyway). Signing needs a code-signing certificate.
- No auto-update; install a newer Setup over the old one.
