# Compila pcbench con el toolchain GNU.
#
# El toolchain GNU de Rust necesita `dlltool` (parte de binutils) para generar
# las librerías de importación de las crates `windows-*`. En este equipo vive en
# `.tools\mingw64\bin`, descargado con `setup-toolchain.ps1`.
#
# Uso:
#   .\build.ps1              # debug
#   .\build.ps1 -Release     # release

param(
    [switch]$Release,
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$CargoArgs
)

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

$dlltool = Get-ChildItem "$PSScriptRoot\.tools" -Filter dlltool.exe -Recurse -ErrorAction SilentlyContinue |
    Select-Object -First 1
if ($dlltool) {
    $env:Path = "$($dlltool.DirectoryName);$env:Path"
} else {
    Write-Warning "No se encontró dlltool en .tools. Corré .\setup-toolchain.ps1"
}

$machine = [System.Environment]::GetEnvironmentVariable("Path", "Machine")
$user = [System.Environment]::GetEnvironmentVariable("Path", "User")
$env:Path = "$machine;$user;$env:Path"

$argsList = @()
if ($Release) { $argsList += "--release" }
$argsList += $CargoArgs

& cargo build @argsList
exit $LASTEXITCODE
