# Records the dual-phone silent-fault benchmark on one phone (bench/run_region_eval.py
# --datasets dualphone). Same app script on both sides; bad runs set "fault"=true.
#   powershell -File lf_dual.ps1 -Serial <adb serial>                   # all scenarios
#   powershell -File lf_dual.ps1 -Serial <adb serial> -Scenarios retry,slow -Runs 1
#   powershell -File lf_dual.ps1 -Serial <adb serial> -Restore          # put settings back, uninstall
# Before the first run the phone's Wi-Fi / Bluetooth / airplane / mobile-data /
# stay-awake settings are saved to <out>\<serial>\state.txt (kept across reruns),
# mobile data is turned off and checked before every run; the app talks only to
# lf_server.py on this PC through `adb reverse` (USB), so no Wi-Fi or mobile data
# is used. Output: <out>\<serial>\<scenario>\{good,bad}N.log (logcat -b all) and
# bugreport.zip (one per scenario, right after the last bad run). Before labelling
# (bench/label_dualphone.py stores folder names), rename each <serial> folder to a
# vendor alias (qcom, mtk): serial numbers stay out of the repository.
param(
  [Parameter(Mandatory = $true)][string]$Serial,
  [string]$Scenarios = "missing,order,slow,retry,noise,degrade,crash,same",
  [int]$Runs = 3,
  [int]$Seconds = 75,
  [string]$Out = "$env:USERPROFILE\lfdual",
  [int]$Port = 18080,  # PC-side port of lf_server.py; use one per phone when recording in parallel
  [switch]$NoBugreport,
  [switch]$Restore
)
$ErrorActionPreference = "Continue"  # adb writes progress to stderr
$adbExe = "$env:LOCALAPPDATA\Android\sdk\platform-tools\adb.exe"
$pkg = "dev.logveer.probe"
$dev = "$Out\$Serial"
New-Item -ItemType Directory -Force -Path $dev | Out-Null
function A { & $adbExe -s $Serial @args }
function Sh([string]$cmd) { ((& $adbExe -s $Serial shell $cmd) -join "`n").Trim() }
function G([string]$k) { Sh "settings get global $k" }
$keys = "mobile_data", "wifi_on", "bluetooth_on", "airplane_mode_on", "stay_on_while_plugged_in"

if ($Restore) {
  A reverse --remove tcp:18080 2>$null | Out-Null
  A shell am force-stop $pkg | Out-Null
  A uninstall $pkg
  $st = @{}
  Get-Content "$dev\state.txt" | ForEach-Object { $k, $v = $_ -split "=", 2; $st[$k] = $v }
  if ($st.airplane_mode_on -ne (G airplane_mode_on)) {
    if ($st.airplane_mode_on -eq "1") { Sh "cmd connectivity airplane-mode enable" } else { Sh "cmd connectivity airplane-mode disable" }
  }
  if ($st.wifi_on -ne "0") { Sh "svc wifi enable" } else { Sh "svc wifi disable" }
  if ($st.bluetooth_on -eq "1") { Sh "svc bluetooth enable" } elseif ($st.bluetooth_on -eq "0") { Sh "svc bluetooth disable" }
  Sh "settings put global stay_on_while_plugged_in $($st.stay_on_while_plugged_in)"
  if ($st.mobile_data -eq "1") { Sh "svc data enable" }  # back to what the owner had
  Start-Sleep 5
  "restored $Serial; now: " + (($keys | ForEach-Object { "$_=$(G $_)" }) -join " ")
  "saved:   " + ((Get-Content "$dev\state.txt") -join " ")
  "package left: " + (Sh "pm list packages --user 0 $pkg")
  exit
}

function Assert-NoData {
  Sh "svc data disable" | Out-Null
  $md = "mobile_data", "mobile_data1", "mobile_data2" | ForEach-Object { G $_ } | Where-Object { $_ -ne "null" }
  $conn = Sh "dumpsys telephony.registry | grep mDataConnectionState="
  if (($md | Where-Object { $_ -ne "0" }) -or $conn -match "mDataConnectionState=2") { throw "mobile data still on ($md / $conn); stopping" }
}

if (-not (Test-Path "$dev\state.txt")) {
  $keys | ForEach-Object { "$_=$(G $_)" } | Set-Content "$dev\state.txt"
}
"saved state: " + ((Get-Content "$dev\state.txt") -join " ")
Assert-NoData
Sh "svc power stayon usb" | Out-Null
"model=$(Sh 'getprop ro.product.model') platform=$(Sh 'getprop ro.board.platform') soc=$(Sh 'getprop ro.soc.manufacturer') android=$(Sh 'getprop ro.build.version.release')" | Set-Content "$dev\device.txt"
Get-Content "$dev\device.txt"
A install -r "$PSScriptRoot\probe\out\probe.apk"
if ($LASTEXITCODE) { throw "install refused: allow USB install on the phone" }

$server = Start-Process python -ArgumentList "`"$PSScriptRoot\lf_server.py`"", "--status", "200", "--port", $Port -PassThru -WindowStyle Hidden
Start-Sleep 1
A reverse tcp:18080 tcp:$Port | Out-Null
try {
  foreach ($sc in $Scenarios -split ",") {
    $dir = "$dev\$sc"
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    for ($i = 0; $i -lt $Runs; $i++) {
      foreach ($mode in "good", "bad") {
        Assert-NoData
        $fault = ($mode -eq "bad") -and ($sc -ne "same")
        A shell input keyevent KEYCODE_WAKEUP | Out-Null
        A shell am force-stop $pkg | Out-Null
        Start-Sleep 2
        A logcat -b all -c 2>$null | Out-Null
        A shell am start -n "$pkg/.Main" --es mode flow --es scenario $sc --ez fault "$fault".ToLower() | Out-Null
        Start-Sleep $Seconds
        $f = "$dir\$mode$i.log"
        cmd /c "`"$adbExe`" -s $Serial logcat -b all -d -v threadtime > `"$f`""
        $n = (Get-Content $f | Measure-Object -Line).Lines
        $app = (Select-String -Path $f -Pattern " Pr(Session|Sync|Auth|Cache|Render|Upload|Net|Config)" | Measure-Object).Count
        "$Serial $sc/$mode$i fault=$fault lines=$n app_lines=$app"
        if ($mode -eq "bad" -and $i -eq $Runs - 1 -and -not $NoBugreport) {
          A bugreport "$dir\bugreport.zip" | Out-Null
          "$Serial $sc bugreport $((Get-Item "$dir\bugreport.zip").Length) bytes"
        }
        A shell am force-stop $pkg | Out-Null
      }
    }
  }
} finally {
  A reverse --remove tcp:18080 2>$null | Out-Null
  Stop-Process -Id $server.Id -Force -ErrorAction SilentlyContinue
}
"done $Serial; run with -Restore to put settings back and uninstall the app"
