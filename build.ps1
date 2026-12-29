# 重新编译 HesRoot debug APK
# 用法: powershell -ExecutionPolicy Bypass -File E:\解锁\src\HesRoot\build.ps1
$ErrorActionPreference = 'Stop'
$env:JAVA_HOME = 'D:\android-tools\jdk\jdk-17.0.20.1+1'
$env:Path = "$env:JAVA_HOME\bin;$env:Path"
$env:ANDROID_HOME = 'D:\android-tools\sdk'

& 'D:\android-tools\gradle-8.7\bin\gradle.bat' -p 'E:\解锁\src\HesRoot' :app:assembleDebug --no-daemon --console=plain
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$apk = 'E:\解锁\src\HesRoot\app\build\outputs\apk\debug\app-debug.apk'
New-Item -ItemType Directory -Force -Path 'E:\解锁\dist' | Out-Null
Copy-Item $apk 'E:\解锁\dist\HesRoot-v1.0.0.apk' -Force
Write-Host "OK -> E:\解锁\dist\HesRoot-v1.0.0.apk ($((Get-Item $apk).Length) bytes)"
