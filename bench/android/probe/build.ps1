# Builds probe.apk with the Android SDK on this machine (no Gradle, no network).
#   powershell -File build.ps1
$ErrorActionPreference = "Stop"
$sdk = "$env:LOCALAPPDATA\Android\sdk"
$bt = Get-ChildItem "$sdk\build-tools" | Sort-Object Name | Select-Object -Last 1 -ExpandProperty FullName
$jar = Get-ChildItem "$sdk\platforms" -Filter "android-35" | Select-Object -First 1 -ExpandProperty FullName
$jar = "$jar\android.jar"
$env:JAVA_HOME = "C:\Program Files\Android\Android Studio\jbr"
$jbin = "$env:JAVA_HOME\bin"
Set-Location $PSScriptRoot
Remove-Item -Recurse -Force out -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force out\classes, out\dex | Out-Null
& "$bt\aapt2.exe" link -o out\base.apk -I $jar --manifest AndroidManifest.xml --min-sdk-version 30 --target-sdk-version 35
if ($LASTEXITCODE) { throw "aapt2" }
& "$jbin\javac.exe" -source 11 -target 11 -nowarn -classpath $jar -d out\classes (Get-ChildItem -Recurse src -Filter *.java).FullName
if ($LASTEXITCODE) { throw "javac" }
& "$bt\d8.bat" --lib $jar --min-api 30 --output out\dex (Get-ChildItem -Recurse out\classes -Filter *.class).FullName
if ($LASTEXITCODE) { throw "d8" }
Push-Location out\dex; & "$jbin\jar.exe" uf ..\base.apk classes.dex; Pop-Location
& "$bt\zipalign.exe" -f -p 4 out\base.apk out\aligned.apk
if (-not (Test-Path probe.keystore)) {
  # throwaway debug key for this test app only; keytool reports on stderr
  cmd /c "`"$jbin\keytool.exe`" -genkeypair -keystore probe.keystore -storepass android -keypass android -alias probe -keyalg RSA -keysize 2048 -validity 3650 -dname `"CN=Logveer probe`" 2>nul"
}
& "$bt\apksigner.bat" sign --ks probe.keystore --ks-pass pass:android --out out\probe.apk out\aligned.apk
if ($LASTEXITCODE) { throw "apksigner" }
"built $((Get-Item out\probe.apk).Length) bytes"
