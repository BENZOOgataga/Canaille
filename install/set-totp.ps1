#Requires -RunAsAdministrator
<#
Creates the authenticator secret for the Canaille service, then restarts the
service.

Rules marked "code": true in the policy then need a six-digit code from an
authenticator app with every yes. Add the secret to the app on your phone:
scan nothing, type the key shown below, or open the otpauth link on the phone.

The secret goes into one file that only the service account and
administrators can read:
  %ProgramData%\Canaille\secrets\totp.json
Running this again replaces the secret: the old entry in the app stops working.
#>
$ErrorActionPreference = 'Stop'

$secrets = Join-Path $env:ProgramData 'Canaille\secrets'
if (-not (Test-Path -LiteralPath $secrets)) { throw "$secrets does not exist. Run install.ps1 first." }

$bytes = [byte[]]::new(20)
# Create().GetBytes() works in Windows PowerShell 5.1 and in PowerShell 7.
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
$alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
$bits = 0; $value = 0; $secret = ''
foreach ($b in $bytes) {
  $value = (($value -shl 8) -bor $b) -band 0xFFFF
  $bits += 8
  while ($bits -ge 5) {
    $secret += $alphabet[($value -shr ($bits - 5)) -band 31]
    $bits -= 5
  }
}

$json = [ordered]@{ secret = $secret } | ConvertTo-Json
[IO.File]::WriteAllText((Join-Path $secrets 'totp.json'), $json, [Text.UTF8Encoding]::new($false))

if (Get-ScheduledTask -TaskName 'Canaille' -ErrorAction SilentlyContinue) {
  Stop-ScheduledTask -TaskName 'Canaille'
  Start-ScheduledTask -TaskName 'Canaille'
}
$grouped = ($secret -split '(.{4})' | Where-Object { $_ }) -join ' '
Write-Host ''
Write-Host 'Add this key to your authenticator app (time based, 6 digits, 30 seconds):'
Write-Host "  $grouped"
Write-Host "Or open on the phone: otpauth://totp/Canaille?secret=$secret&issuer=Canaille"
Write-Host ''
Write-Host 'Clear this window once the app shows Canaille codes.'
Write-Host ("Check: the last lines of {0} should not say 'no authenticator'." -f (Join-Path $env:ProgramData 'Canaille\service.log'))
