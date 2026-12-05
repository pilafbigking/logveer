# Records one run of the paired-log scenario used by bench/run_android.py.
#   powershell -File lf_run.ps1 -Name good0            # network on
#   powershell -File lf_run.ps1 -Name bad0 -Mode bad   # Wi-Fi + data off, restored afterwards
param([string]$Name, [string]$Mode = "good", [string]$Url = "https://en.wikipedia.org/wiki/Special:Random")
$adb = "$env:LOCALAPPDATA\Android\sdk\platform-tools\adb.exe"
$out = "$env:USERPROFILE\lfrec"
New-Item -ItemType Directory -Force -Path $out | Out-Null
& $adb start-server 2>$null | Out-Null
& $adb shell input keyevent KEYCODE_WAKEUP
& $adb shell am force-stop com.android.chrome
if ($Mode -eq "bad") { & $adb shell svc wifi disable; & $adb shell svc data disable; Start-Sleep 5 }
& $adb logcat -c
$t0 = & $adb shell date +%m-%d_%H:%M:%S.%N
& $adb shell am start -a android.intent.action.VIEW -d $Url -p com.android.chrome | Out-Null
Start-Sleep 15
& $adb logcat -d -v threadtime | Out-File -Encoding utf8 "$out\$Name.log"
& $adb shell am force-stop com.android.chrome
if ($Mode -eq "bad") { & $adb shell svc wifi enable; & $adb shell svc data enable; Start-Sleep 8 }
$net = & $adb shell dumpsys connectivity | Select-String "Active default network"
"$Name mode=$Mode t0=$t0 lines=$((Get-Content "$out\$Name.log").Count) $net"
