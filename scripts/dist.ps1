# Build the Windows trial package: logveer.exe (x64, static CRT) + quick start.
#   powershell -File scripts\dist.ps1   -> dist\logveer-<version>-windows-x64.zip
$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')
$env:RUSTFLAGS = '-C target-feature=+crt-static'   # no VC++ runtime needed on the tester's PC
cargo build --release -q -p logveer-cli --target x86_64-pc-windows-msvc
if ($LASTEXITCODE -ne 0) { throw "build failed" }
$ver = ((cargo pkgid -p logveer-cli) -split '[#@]')[-1]
$out = "dist\logveer-$ver-windows-x64"
if (Test-Path $out) { Remove-Item -Recurse -Force $out }
New-Item -ItemType Directory -Force -Path $out | Out-Null
$target = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { 'target' }
Copy-Item "$target\x86_64-pc-windows-msvc\release\logveer.exe" $out
Copy-Item docs\QUICKSTART.md, LICENSE, NOTICE $out
Compress-Archive -Path $out -DestinationPath "$out.zip" -Force
(Get-FileHash "$out.zip" -Algorithm SHA256).Hash.ToLower() + "  $out.zip"
