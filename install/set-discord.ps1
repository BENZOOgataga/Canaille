#Requires -RunAsAdministrator
<#
Stores the Discord bot token and the owner's Discord user id for the Canaille
service, then restarts the service.

The token is typed at a hidden prompt. It is never an argument, never an
environment variable and never shown. It goes into one file that only the
service account and administrators can read:
  %ProgramData%\Canaille\secrets\discord.json
#>
$ErrorActionPreference = 'Stop'

$secrets = Join-Path $env:ProgramData 'Canaille\secrets'
if (-not (Test-Path -LiteralPath $secrets)) { throw "$secrets does not exist. Run install.ps1 first." }

$ownerId = (Read-Host 'Your Discord user id (numbers only)').Trim()
if ($ownerId -notmatch '^[0-9]{5,25}$') { throw 'A Discord user id is 5 to 25 digits. Nothing was written.' }

$secure = Read-Host 'Bot token (hidden)' -AsSecureString
$token = [Net.NetworkCredential]::new('', $secure).Password.Trim()
if ($token.Length -lt 30) { throw 'That does not look like a bot token. Nothing was written.' }

$json = [ordered]@{ token = $token; ownerId = $ownerId } | ConvertTo-Json
[IO.File]::WriteAllText((Join-Path $secrets 'discord.json'), $json, [Text.UTF8Encoding]::new($false))
$token = $null

if (Get-ScheduledTask -TaskName 'Canaille' -ErrorAction SilentlyContinue) {
  Stop-ScheduledTask -TaskName 'Canaille'
  Start-ScheduledTask -TaskName 'Canaille'
}
Write-Host 'Stored. The service was restarted.'
Write-Host ("Check: the last lines of {0} should say 'discord: connected'." -f (Join-Path $env:ProgramData 'Canaille\service.log'))
