# Export the network logs for network.windows step 9 (amendment 3: one export on 23 December 2026).
# Run once in PowerShell opened with "Run as administrator". It only copies logs into a new folder outside the
# repository: it changes no setting, deletes nothing and sends nothing. The exports are personal data.
param([string]$Destination = ('C:\exports\network-' + (Get-Date -Format 'yyyy-MM-dd')))
$ErrorActionPreference = 'Stop'
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
  [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { throw 'Open PowerShell with "Run as administrator" and run this again.' }
if (Test-Path -LiteralPath $Destination) { throw "The folder $Destination already exists. Nothing was exported." }
New-Item -ItemType Directory -Path $Destination | Out-Null

$dns = Join-Path $Destination 'DNS-Client.evtx'
wevtutil epl Microsoft-Windows-DNS-Client/Operational $dns
if ($LASTEXITCODE -ne 0) { throw 'The DNS Client log could not be exported.' }

$logs = Get-NetFirewallProfile | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.LogFileName) } | Sort-Object -Unique
foreach ($log in $logs) {
  foreach ($file in @($log, "$log.old")) {
    if (Test-Path -LiteralPath $file) { Copy-Item -LiteralPath $file -Destination $Destination }
  }
}
Get-ChildItem -LiteralPath $Destination | Select-Object Name, Length
"Next, in the project folder:  python evaluation/network_step9_preflight.py --logs `"$Destination`""
