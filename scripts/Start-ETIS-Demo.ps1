# Start the ETIS demo: the invented demo database, its own backend and the built console, on 127.0.0.1 only.
#
#   powershell -ExecutionPolicy Bypass -File scripts\Start-ETIS-Demo.ps1 [-Reset] [-NoBrowser] [-HideDraftActions]
#
# EVERY RECORD IN THE DEMO DATABASE IS INVENTED (scripts/demo_seed.py). It never opens or changes the real
# database: the seed refuses the configured DATABASE_URL, and the demo variables below are set only for the
# processes started here and restored afterwards. Process ids go to the ignored var/demo/processes.json;
# Stop-ETIS-Demo.ps1 stops only those.
param([switch]$Reset,[switch]$NoBrowser,[switch]$HideDraftActions,[int]$BackendPort=8000,[int]$WebPort=5180)
$ErrorActionPreference='Stop'
$projectRoot=Split-Path -Parent $PSScriptRoot
$pythonExe=Join-Path $projectRoot '.venv\Scripts\python.exe'
if(!(Test-Path -LiteralPath $pythonExe)){throw 'Run the installation steps in SETUP.md first (.venv is missing).'}
if(!(Test-Path -LiteralPath (Join-Path $projectRoot 'etis-frontend\dist\index.html'))){throw 'Build the console first: cd etis-frontend; npm run build'}
$demoDir=Join-Path $projectRoot 'var\demo'
New-Item -ItemType Directory -Force -Path $demoDir | Out-Null
$pidFile=Join-Path $demoDir 'processes.json'
$dbPath=Join-Path $demoDir 'etis-demo.db'
$keysFile=Join-Path $demoDir 'demo.env'
if(Test-Path -LiteralPath $pidFile){throw 'The demo is already running. Use scripts\Stop-ETIS-Demo.ps1 first.'}
if(Get-NetTCPConnection -State Listen -LocalPort $BackendPort,$WebPort -ErrorAction SilentlyContinue){throw "Port $BackendPort or $WebPort is already in use."}

$saved=@{}
function Set-DemoVariable([string]$name,[string]$value){
 if(!$saved.ContainsKey($name)){$saved[$name]=[Environment]::GetEnvironmentVariable($name,'Process')}
 [Environment]::SetEnvironmentVariable($name,$value,'Process')
}
Push-Location $projectRoot
try {
 $env:PYTHONUTF8='1'
 if($Reset -or !(Test-Path -LiteralPath $dbPath)){
  $seedArgs=@('scripts/demo_seed.py','--db',$dbPath,'--keys',$keysFile)
  if($Reset -and (Test-Path -LiteralPath $dbPath)){$seedArgs+='--reset'}
  & $pythonExe @seedArgs | Out-Null
  if($LASTEXITCODE -ne 0){throw 'Building the demo database failed (or was refused). Nothing was started.'}
 }
 # Demo keys from the ignored key file; values are never printed.
 foreach($line in Get-Content -LiteralPath $keysFile){
  if($line -match '^(ETIS_[A-Z_]+)=(.+)$'){Set-DemoVariable $Matches[1] $Matches[2]}
 }
 Set-DemoVariable 'DATABASE_URL' ('sqlite:///'+($dbPath -replace '\\','/'))
 Set-DemoVariable 'ETIS_FINDINGS_ENABLED' '1'
 Set-DemoVariable 'ETIS_REQUIRED_FEEDS' 'manual'
 Set-DemoVariable 'ETIS_SHOW_DRAFT_ACTIONS' $(if($HideDraftActions){'0'}else{'1'})
 Set-DemoVariable 'ETIS_RATE_LIMIT' '120/minute'
 Set-DemoVariable 'ETIS_WEB_RATE_LIMIT' '600'
 Set-DemoVariable 'ETIS_BACKEND_URL' "http://127.0.0.1:$BackendPort"
 Set-DemoVariable 'ETIS_WEB_HOST' '127.0.0.1'
 Set-DemoVariable 'PORT' "$WebPort"

 $backend=Start-Process -FilePath $pythonExe -ArgumentList "-m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port $BackendPort --no-access-log" -WorkingDirectory $projectRoot -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $demoDir 'backend.out.log') -RedirectStandardError (Join-Path $demoDir 'backend.err.log')
 $nodeExe=(Get-Command node.exe).Source
 $web=Start-Process -FilePath $nodeExe -ArgumentList 'server.mjs' -WorkingDirectory (Join-Path $projectRoot 'etis-frontend') -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $demoDir 'web.out.log') -RedirectStandardError (Join-Path $demoDir 'web.err.log')
 @(@{id=$backend.Id;kind='backend';exe=$pythonExe},@{id=$web.Id;kind='web';exe=$nodeExe}) | ConvertTo-Json | Set-Content -LiteralPath $pidFile -Encoding utf8
 $started=$false
 for($attempt=0;$attempt -lt 120;$attempt++){
  try {
   $live=Invoke-WebRequest "http://127.0.0.1:$BackendPort/health/live" -UseBasicParsing -TimeoutSec 1
   $page=Invoke-WebRequest "http://127.0.0.1:$WebPort/scan" -UseBasicParsing -TimeoutSec 1
   if($live.StatusCode -eq 200 -and $page.StatusCode -eq 200){$started=$true;break}
  } catch {Start-Sleep -Milliseconds 250}
 }
 if(!$started){& (Join-Path $PSScriptRoot 'Stop-ETIS-Demo.ps1');throw 'The demo did not start. See the logs in var\demo\.'}
 $url="http://127.0.0.1:$WebPort/scan"
 Write-Host 'ETIS DEMO started (DEMO DATA - INVENTED; not the real database).'
 Write-Host "Console: $url"
 Write-Host "Backend PID $($backend.Id), console PID $($web.Id) (recorded in var\demo\processes.json)"
 Write-Host 'Stop with: powershell -ExecutionPolicy Bypass -File scripts\Stop-ETIS-Demo.ps1'
 if(!$NoBrowser){Start-Process $url}
} finally {
 foreach($name in $saved.Keys){[Environment]::SetEnvironmentVariable($name,$saved[$name],'Process')}
 Pop-Location
}
