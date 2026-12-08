#Requires -RunAsAdministrator
<#
Removes what install.ps1 wrote. It deletes the managed settings file only when
that file still calls the Canaille guard. It keeps policy.json and the ledger
folder unless -Purge.
#>
param([switch]$Purge)
$ErrorActionPreference = 'Stop'

$guardDir = Join-Path $env:ProgramFiles 'Canaille'
$managed  = Join-Path $env:ProgramFiles 'ClaudeCode\managed-settings.json'

if (Test-Path $managed) {
  if ((Get-Content $managed -Raw) -notmatch 'canaille-guard\.(mjs|cmd)') { throw "$managed does not call the Canaille guard. Nothing was changed." }
  Remove-Item $managed
  Write-Host "Removed $managed"
}
if (Get-ScheduledTask -TaskName 'Canaille' -ErrorAction SilentlyContinue) {
  Stop-ScheduledTask -TaskName 'Canaille'
  Unregister-ScheduledTask -TaskName 'Canaille' -Confirm:$false
  Write-Host "Removed the scheduled task 'Canaille'"
}
foreach ($name in 'canaille-guard.mjs', 'canaille-guard.cmd', 'config.json', 'guard', 'service') {
  $file = Join-Path $guardDir $name
  if (Test-Path $file) { Remove-Item $file -Recurse; Write-Host "Removed $file" }
}
if ($Purge) {
  foreach ($dir in $guardDir, (Join-Path $env:ProgramData 'Canaille')) {
    if (Test-Path $dir) { Remove-Item $dir -Recurse; Write-Host "Removed $dir" }
  }
}
