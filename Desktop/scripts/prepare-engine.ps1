# Downloads the official embeddable Python for Windows into build/python and
# lets it import the ReconSpace engine that electron-builder copies next to it
# (resources/engine/reconspace). Run on Windows before "npm run dist:win".
param(
  [string]$Version = "3.12.8"
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$target = Join-Path $root "build\python"
$zip = Join-Path $env:TEMP "python-$Version-embed-amd64.zip"
$url = "https://www.python.org/ftp/python/$Version/python-$Version-embed-amd64.zip"

if (Test-Path $target) { Remove-Item -Recurse -Force $target }
New-Item -ItemType Directory -Force -Path $target | Out-Null
Write-Host "Downloading $url"
Invoke-WebRequest -Uri $url -OutFile $zip -UseBasicParsing
Write-Host ("SHA256 " + (Get-FileHash $zip -Algorithm SHA256).Hash)
Expand-Archive -Path $zip -DestinationPath $target -Force

# The ._pth file fixes sys.path for embedded Python. ".." is resources\engine,
# where the reconspace package is installed.
$pth = Get-ChildItem $target -Filter "python*._pth" | Select-Object -First 1
if (-not $pth) { throw "python._pth not found in the embeddable package" }
$lines = Get-Content $pth.FullName
if ($lines -notcontains "..") { $lines = @("..") + $lines }
Set-Content -Path $pth.FullName -Value $lines -Encoding ascii
& (Join-Path $target "python.exe") -c "import sys; print('Embedded Python', sys.version.split()[0], 'ready')"
