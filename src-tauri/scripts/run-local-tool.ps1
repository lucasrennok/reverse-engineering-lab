param(
  [Parameter(Mandatory = $true)][string]$Executable,
  [Parameter(Mandatory = $true)][string]$ArgumentsJson,
  [Parameter(Mandatory = $true)][string]$LogPath
)

$ErrorActionPreference = 'Stop'
try {
  $toolArguments = @(ConvertFrom-Json -InputObject $ArgumentsJson)
  & $Executable @toolArguments *> $LogPath
  exit $LASTEXITCODE
} catch {
  $_ | Out-File -FilePath $LogPath -Append -Encoding utf8
  exit 1
}
