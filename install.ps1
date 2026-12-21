# Install kubnid on Windows: the latest release of github.com/kubnid/cli for this machine, checked against the
# release's checksums.txt before anything is installed (spec kubnid-access, ACC-073).
#
#   irm https://cli.kubnid.com/install.ps1 | iex
#
# $env:KUBNID_INSTALL_DIR  where to put kubnid.exe (default: %LOCALAPPDATA%\Programs\kubnid, added to the user PATH)
# $env:KUBNID_VERSION      a version such as 1.2.0 (default: the latest)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$repo = 'kubnid/cli'

function Fail($message) { Write-Error "kubnid install: $message"; exit 1 }

$arch = switch ($env:PROCESSOR_ARCHITECTURE) {
  'AMD64' { 'amd64' }
  'ARM64' { 'arm64' }
  default { Fail "unsupported processor $($env:PROCESSOR_ARCHITECTURE)" }
}

$version = $env:KUBNID_VERSION
if (-not $version) {
  # The redirect of /releases/latest names the tag; unlike the API, it has no rate limit for anonymous callers.
  $req = [System.Net.WebRequest]::Create("https://github.com/$repo/releases/latest")
  $req.Method = 'HEAD'
  $req.AllowAutoRedirect = $false
  $res = $req.GetResponse()
  $location = $res.Headers['Location']
  $res.Close()
  $version = ($location -split '/tag/')[-1]
  if (-not $version) { Fail 'cannot find the latest release' }
}
$version = $version.TrimStart('v')

$archive = "kubnid_${version}_windows_${arch}.zip"
$base = "https://github.com/$repo/releases/download/v$version"
$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("kubnid-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
  Invoke-WebRequest -UseBasicParsing -Uri "$base/$archive" -OutFile (Join-Path $tmp $archive)
  Invoke-WebRequest -UseBasicParsing -Uri "$base/checksums.txt" -OutFile (Join-Path $tmp 'checksums.txt')
  $want = $null
  foreach ($line in Get-Content (Join-Path $tmp 'checksums.txt')) {
    $parts = $line -split '\s+'
    if ($parts.Count -ge 2 -and $parts[1] -eq $archive) { $want = $parts[0].ToLowerInvariant() }
  }
  if (-not $want) { Fail "checksums.txt does not list $archive" }
  $got = (Get-FileHash -Algorithm SHA256 (Join-Path $tmp $archive)).Hash.ToLowerInvariant()
  if ($got -ne $want) { Fail "the checksum of $archive does not match: nothing installed" }
  Expand-Archive -Path (Join-Path $tmp $archive) -DestinationPath (Join-Path $tmp 'x') -Force

  $dir = $env:KUBNID_INSTALL_DIR
  if (-not $dir) { $dir = Join-Path $env:LOCALAPPDATA 'Programs\kubnid' }
  New-Item -ItemType Directory -Force -Path $dir | Out-Null
  $target = Join-Path $dir 'kubnid.exe'
  if (Test-Path $target) { Move-Item -Force $target "$target.old" }   # a running kubnid.exe can be moved, not replaced
  Copy-Item (Join-Path $tmp 'x\kubnid.exe') $target

  $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
  if (-not $env:KUBNID_INSTALL_DIR -and (($userPath -split ';') -notcontains $dir)) {
    [Environment]::SetEnvironmentVariable('Path', ($(if ($userPath) { "$userPath;" } else { '' }) + $dir), 'User')
    Write-Host "$dir added to your PATH (open a new terminal)."
  }
  Write-Host "kubnid $version installed in $dir (checksum verified)."
  Write-Host 'Next: kubnid login'
} finally {
  Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}
