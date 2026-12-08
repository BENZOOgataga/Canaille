#Requires -RunAsAdministrator
<#
Installs the Canaille guard and approval service on this machine.

What it writes (and nothing else):
  %ProgramFiles%\Canaille\guard\, service\       the scripts
  %ProgramFiles%\Canaille\canaille-guard.cmd     the wrapper the hook starts
  %ProgramFiles%\Canaille\policy.json            the policy (test marker only, unless one is already there)
  %ProgramFiles%\Canaille\config.json            where the ledger is, which port, how to ask
  %ProgramData%\Canaille\                        the ledger: the service writes, users read
  %ProgramData%\Canaille\secrets\                for the service only (this script puts nothing there)
  %ProgramFiles%\ClaudeCode\managed-settings.json   one PreToolUse hook that calls the guard
  a scheduled task "Canaille" that runs the service at startup as LOCAL SERVICE

It refuses to run if managed settings already exist: it never overwrites them.
Undo with uninstall.ps1.
#>
$ErrorActionPreference = 'Stop'

$repo     = Split-Path $PSScriptRoot -Parent
$dataDir  = Join-Path $env:ProgramData 'Canaille'
$port     = 47615
$guardDir = Join-Path $env:ProgramFiles 'Canaille'
$ccDir    = Join-Path $env:ProgramFiles 'ClaudeCode'
$managed  = Join-Path $ccDir 'managed-settings.json'

if (Test-Path $managed) { throw "Managed settings already exist at $managed. Nothing was changed." }
if (Test-Path 'HKLM:\SOFTWARE\Policies\ClaudeCode') { throw 'A ClaudeCode policy registry key already exists. Nothing was changed.' }

$node = (Get-Command node -ErrorAction Stop).Source
if (-not $node.StartsWith($env:ProgramFiles, [StringComparison]::OrdinalIgnoreCase)) {
  throw "node is at $node, outside $env:ProgramFiles: a user could replace it. Nothing was changed."
}

New-Item -ItemType Directory -Force $guardDir, $ccDir | Out-Null
foreach ($part in 'guard', 'service') {
  $to = Join-Path $guardDir $part
  if (Test-Path $to) { Remove-Item $to -Recurse }
  New-Item -ItemType Directory $to | Out-Null
  Get-ChildItem (Join-Path $repo $part) -Filter *.mjs | Where-Object Name -NotLike '*.test.mjs' | Copy-Item -Destination $to
}
$old = Join-Path $guardDir 'canaille-guard.mjs'
if (Test-Path $old) { Remove-Item $old }
$policy = Join-Path $guardDir 'policy.json'
if (-not (Test-Path $policy)) { Copy-Item (Join-Path $repo 'guard\policy.default.json') $policy }

# The ledger folder: the service account writes, users only read. The secrets
# folder: the service account reads, users get nothing. SIDs, so this works on
# a Windows in any language: 544 Administrators, 18 SYSTEM, 19 LOCAL SERVICE,
# 545 Users.
#
# Any user may create a folder under %ProgramData%. A folder made in advance by
# a user stays that user's: its owner can give itself write access again. So an
# existing folder is accepted only when an administrator account owns it, and
# what is inside gets its permissions reset.
#
# A new folder is created without -Force: if a user creates it first in that
# instant, this script stops. Then the whole permission list is replaced by a
# new one (nothing a user added can survive), and the owner is checked again.
$admins = 'S-1-5-32-544', 'S-1-5-18'
$ownerOf = { param($dir) (Get-Acl $dir).GetOwner([Security.Principal.SecurityIdentifier]).Value }
$close = {
  param($dir, $rules)
  $sd = [Security.AccessControl.DirectorySecurity]::new()
  $sd.SetOwner([Security.Principal.SecurityIdentifier]'S-1-5-32-544')
  $sd.SetAccessRuleProtection($true, $false)
  foreach ($sid in $rules.Keys) {
    $sd.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
      [Security.Principal.SecurityIdentifier]$sid, $rules[$sid], 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
  }
  # Not Set-Acl: it also tries to write the audit list, which fails without a
  # privilege. This writes the owner and the permission list only.
  $item = [IO.DirectoryInfo]::new($dir)
  if ('System.IO.FileSystemAclExtensions' -as [type]) { [IO.FileSystemAclExtensions]::SetAccessControl($item, $sd) } else { $item.SetAccessControl($sd) }
  if ((& $ownerOf $dir) -notin $admins) { throw "$dir is not owned by an administrator account after setup. Remove it and run this again." }
}
$secrets = Join-Path $dataDir 'secrets'
$plain = {
  param($path, $owners, [switch]$Folder)
  $item = Get-Item -LiteralPath $path -Force
  if ($item.PSIsContainer -ne [bool]$Folder -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw "$path is not what it should be (a link, or a file in place of a folder). Remove it and run this again." }
  $owner = & $ownerOf $path
  if ($owner -notin $owners) { throw "$path belongs to $owner, not to an administrator or service account. Look at it, remove it, then run this again. Nothing was changed there." }
}
$isNew = -not (Test-Path -LiteralPath $dataDir)
if ($isNew) { New-Item -ItemType Directory -Path $dataDir | Out-Null } else { & $plain $dataDir $admins -Folder }
& $close $dataDir @{ 'S-1-5-32-544' = 'FullControl'; 'S-1-5-18' = 'FullControl'; 'S-1-5-19' = 'Modify'; 'S-1-5-32-545' = 'ReadAndExecute' }
# From here on a user can add nothing. A new folder is still open to users for
# an instant after it is made, so anything already in it was put there by
# someone else. In a folder kept from an earlier install, only a secrets folder
# owned by an administrator and a ledger owned by an administrator or by the
# service are accepted.
foreach ($found in Get-ChildItem -LiteralPath $dataDir -Force) {
  if ($isNew) { throw "$($found.FullName) appeared in a folder this script had just created. Remove $dataDir and run this again." }
  if ($found.Name -eq 'secrets') { & $plain $found.FullName $admins -Folder }
  elseif ($found.Name -in 'ledger.jsonl', 'service.log') { & $plain $found.FullName ($admins + 'S-1-5-19') }
  else { throw "$($found.FullName) is not a Canaille file. Look at it, remove it, then run this again." }
}
if (-not (Test-Path -LiteralPath $secrets)) { New-Item -ItemType Directory -Path $secrets | Out-Null }
& $close $secrets @{ 'S-1-5-32-544' = 'FullControl'; 'S-1-5-18' = 'FullControl'; 'S-1-5-19' = 'Read' }
# A ledger kept from an earlier install: back to the folder's permissions.
$ledger = Join-Path $dataDir 'ledger.jsonl'
if (Test-Path -LiteralPath $ledger) {
  & icacls $ledger /reset /L | Out-Null
  if ($LASTEXITCODE) { throw "icacls failed on $ledger" }
}

$slash = { param($p) $p.Replace([char]92, [char]47) }
$config = [ordered]@{
  ledger = Join-Path $dataDir 'ledger.jsonl'
  secrets = $secrets
  port   = $port
  ask    = '"{0}" "{1}"' -f (& $slash $node), (& $slash (Join-Path $guardDir 'service\canaille-ask.mjs'))
}
[IO.File]::WriteAllText((Join-Path $guardDir 'config.json'), ($config | ConvertTo-Json), [Text.UTF8Encoding]::new($false))

# The hook must not pass through a POSIX shell or start node with the session's
# environment: a variable such as BASH_ENV or NODE_OPTIONS would run code before
# the guard and switch it off. So the hook is exec form (args, no shell) and
# calls a wrapper that clears those variables, through cmd.exe with AutoRun off.
$wrapper = Join-Path $guardDir 'canaille-guard.cmd'
$lines = '@echo off', 'set NODE_OPTIONS=', 'set NODE_PATH=', ('"{0}" "%~dp0guard\canaille-guard.mjs"' -f $node)
[IO.File]::WriteAllText($wrapper, (($lines -join "`r`n") + "`r`n"), [Text.Encoding]::ASCII)

$cmdExe = Join-Path $env:SystemRoot 'System32\cmd.exe'
$settings = [ordered]@{
  hooks = [ordered]@{
    PreToolUse = @(
      [ordered]@{ matcher = '*'; hooks = @([ordered]@{ type = 'command'; command = $cmdExe; args = @('/d', '/c', $wrapper); timeout = 10 }) }
    )
  }
}
$json = $settings | ConvertTo-Json -Depth 8
[IO.File]::WriteAllText($managed, $json, [Text.UTF8Encoding]::new($false))

# The service runs as LOCAL SERVICE: not the user, and less than SYSTEM.
$action    = New-ScheduledTaskAction -Execute $node -Argument ('"{0}"' -f (Join-Path $guardDir 'service\canaille-service.mjs'))
$trigger   = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-19' -LogonType ServiceAccount
$taskSet   = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName 'Canaille' -Action $action -Trigger $trigger -Principal $principal -Settings $taskSet -Force | Out-Null
Start-ScheduledTask -TaskName 'Canaille'

Write-Host "Installed."
Write-Host "  ledger:  $dataDir"
Write-Host "  service: scheduled task 'Canaille', port $port"
Write-Host "  guard:   $guardDir"
Write-Host "  managed: $managed"
Write-Host "New sessions load it at start. Undo: install\uninstall.ps1"
