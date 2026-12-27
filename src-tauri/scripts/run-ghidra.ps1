param(
  [Parameter(Mandatory = $true)][string]$BatchPath,
  [Parameter(Mandatory = $true)][string]$ProjectLocation,
  [Parameter(Mandatory = $true)][string]$ProjectName,
  [Parameter(Mandatory = $true)][string]$InputPath,
  [Parameter(Mandatory = $true)][string]$ScriptDirectory,
  [Parameter(Mandatory = $true)][string]$OutputPath,
  [Parameter(Mandatory = $true)][string]$LogPath
)

$ErrorActionPreference = 'Stop'
if ($env:JAVA_HOME) {
  $env:Path = (Join-Path $env:JAVA_HOME 'bin') + ';' + $env:Path
}
try {
  & $BatchPath $ProjectLocation $ProjectName `
    '-import' $InputPath `
    '-scriptPath' $ScriptDirectory `
    '-postScript' 'ExportDecompilation.java' $OutputPath `
    '-deleteProject' `
    '-max-cpu' '2' `
    '-analysisTimeoutPerFile' '120' *> $LogPath
  exit $LASTEXITCODE
} catch {
  $_ | Out-File -FilePath $LogPath -Append -Encoding utf8
  exit 1
}
