# Descarga el toolchain MinGW-w64 (WinLibs) que aporta `dlltool`, necesario para
# compilar con el target GNU de Rust en un equipo sin Visual Studio.
#
# Uso:
#   .\setup-toolchain.ps1

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

$version = "16.2.0posix-23.1.3-14.0.0-ucrt-r3"
$url = "https://github.com/brechtsanders/winlibs_mingw/releases/download/$version/winlibs-x86_64-posix-seh-gcc-16.2.0-mingw-w64ucrt-14.0.0-r3.zip"
$tools = Join-Path $PSScriptRoot ".tools"
$zip = Join-Path $env:TEMP "winlibs.zip"

if (Get-ChildItem $tools -Filter dlltool.exe -Recurse -ErrorAction SilentlyContinue) {
    Write-Host "dlltool ya está instalado en .tools. Nada que hacer."
    exit 0
}

Write-Host "Descargando MinGW-w64 (~260 MB)…"
New-Item -ItemType Directory -Force -Path $tools | Out-Null
curl.exe -L --retry 3 --show-error -o $zip $url
if ($LASTEXITCODE -ne 0) { throw "Falló la descarga de $url" }

Write-Host "Descomprimiendo en .tools…"
Expand-Archive -Path $zip -DestinationPath $tools -Force

$found = Get-ChildItem $tools -Filter dlltool.exe -Recurse | Select-Object -First 1
if (-not $found) { throw "No se encontró dlltool.exe después de descomprimir." }

Write-Host "Listo: $($found.FullName)"
Write-Host "Ahora podés compilar con .\build.ps1 -Release"
