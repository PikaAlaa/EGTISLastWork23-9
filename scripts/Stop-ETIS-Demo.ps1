# Stop only the processes Start-ETIS-Demo.ps1 recorded in var/demo/processes.json (and the Python interpreter
# the virtual-environment launcher started for the recorded backend). Nothing else is stopped.
$ErrorActionPreference='Stop'
$projectRoot=Split-Path -Parent $PSScriptRoot
$pidFile=Join-Path $projectRoot 'var\demo\processes.json'
if(!(Test-Path -LiteralPath $pidFile)){Write-Host 'No ETIS demo processes recorded.';exit}
$records=Get-Content -LiteralPath $pidFile -Raw | ConvertFrom-Json
foreach($record in $records){
 $process=Get-Process -Id $record.id -ErrorAction SilentlyContinue
 # Guard against stopping an unrelated process after Windows has reused an id.
 if($process -and $process.Path -eq $record.exe){
  $children=Get-CimInstance Win32_Process -Filter "ParentProcessId = $($record.id)"
  foreach($child in $children){if($child.Name -eq 'python.exe'){Stop-Process -Id $child.ProcessId -ErrorAction SilentlyContinue}}
  Stop-Process -Id $record.id -ErrorAction SilentlyContinue
  Write-Host "Stopped $($record.kind) (PID $($record.id))."
 }
}
Remove-Item -LiteralPath $pidFile
Write-Host 'ETIS demo stopped. The demo database stays in var\demo\ (rebuild it with -Reset).'
