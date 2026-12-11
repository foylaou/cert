# 安裝 Windows 右鍵選單「用 Cert 加密/解密」(僅目前使用者，不需系統管理員)
# 用法: powershell -ExecutionPolicy Bypass -File install_windows.ps1 [-Exe C:\path\cert.exe]
# 解除安裝: ... -Uninstall
param([string]$Exe = (Join-Path $PSScriptRoot "..\target\release\cert.exe"), [switch]$Uninstall)
$keys = @("HKCU:\Software\Classes\*\shell\CertCrypt", "HKCU:\Software\Classes\Directory\shell\CertCrypt")
if ($Uninstall) { $keys | ForEach-Object { Remove-Item $_ -Recurse -Force -ErrorAction SilentlyContinue }; "已移除"; exit }
if (-not (Test-Path $Exe)) { throw "找不到 $Exe" }
$Exe = (Resolve-Path $Exe).Path
foreach ($k in $keys) {
  New-Item -Path "$k\command" -Force | Out-Null
  Set-ItemProperty -Path $k -Name "(default)" -Value "用 Cert 加密/解密"
  Set-ItemProperty -Path $k -Name "Icon" -Value "`"$Exe`""
  Set-ItemProperty -Path $k -Name "MultiSelectModel" -Value "Player"
  Set-ItemProperty -Path "$k\command" -Name "(default)" -Value "`"$Exe`" `"%1`""
}
"已安裝。右鍵檔案或資料夾 (Win11 在「顯示更多選項」) 即可看到。"
