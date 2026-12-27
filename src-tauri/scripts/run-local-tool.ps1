param(
  [Parameter(Mandatory = $true)][string]$Executable,
  [Parameter(Mandatory = $true)][string]$ArgumentsJson,
  [string]$JavaHome = '',
  [Parameter(Mandatory = $true)][string]$LogPath
)

$ErrorActionPreference = 'Stop'
if ($JavaHome) {
  $env:JAVA_HOME = $JavaHome
  $env:Path = (Join-Path $JavaHome 'bin') + ';' + $env:Path
}
try {
  $toolArguments = @(ConvertFrom-Json -InputObject $ArgumentsJson)
  & $Executable @toolArguments *> $LogPath
  exit $LASTEXITCODE
} catch {
  $_ | Out-File -FilePath $LogPath -Append -Encoding utf8
  exit 1
}
