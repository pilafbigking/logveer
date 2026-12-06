# Records one run of a test-app scenario (bench/android/probe) for bench/run_android.py.
#   powershell -File lf_probe.ps1 -Set perm  -Name good0            # location permission granted
#   powershell -File lf_probe.ps1 -Set perm  -Name bad0 -Mode bad   # revoked (test app only)
#   powershell -File lf_probe.ps1 -Set store -Name bad0 -Mode bad   # asks for more space than allocatable
#   powershell -File lf_probe.ps1 -Set anr   -Name bad0 -Mode bad   # main thread stalls 15 s while a tap arrives
# Install first: adb install -r probe\out\probe.apk ; remove afterwards: adb uninstall dev.logfork.probe
param([string]$Name, [string]$Set, [string]$Mode = "good")
$adb = "$env:LOCALAPPDATA\Android\sdk\platform-tools\adb.exe"
$pkg = "dev.logfork.probe"
$out = "$env:USERPROFILE\lfrec\$Set"
New-Item -ItemType Directory -Force -Path $out | Out-Null
$bad = $Mode -eq "bad"
& $adb shell input keyevent KEYCODE_WAKEUP
& $adb shell am force-stop $pkg
if ($Set -eq "perm") {
  foreach ($p in "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION") {
    if ($bad) { & $adb shell pm revoke $pkg android.permission.$p } else { & $adb shell pm grant $pkg android.permission.$p }
  }
}
$extra = @("--es", "mode", $Set)
if ($Set -eq "store") { $extra += @("--ez", "full", "$bad".ToLower()) }
if ($Set -eq "anr") { $extra += @("--ez", "hang", "$bad".ToLower()) }
Start-Sleep 1
& $adb logcat -c
& $adb shell am start -n "$pkg/.Main" @extra | Out-Null
$tapped = 0
if ($Set -eq "anr") {
  Start-Sleep 2
  foreach ($i in 1..2) {
    # tap only when the test app is the resumed activity, never another app
    $top = & $adb shell dumpsys activity activities | Select-String "topResumedActivity"
    if ("$top" -match [regex]::Escape("$pkg/.Main")) { & $adb shell input tap 450 1100; $tapped++ }
    Start-Sleep 1
  }
  Start-Sleep 16  # this phone reports an ANR after 10 s; the stall lasts 15 s
} else { Start-Sleep 12 }
& $adb logcat -d -v threadtime | Out-File -Encoding utf8 "$out\$Name.log"
& $adb shell am force-stop $pkg
"$Set/$Name mode=$Mode taps=$tapped lines=$((Get-Content "$out\$Name.log").Count)"
