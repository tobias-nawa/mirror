# Copyright the mirror contributors.
# SPDX-License-Identifier: MIT
#
# Installs mirror on Windows (docs/decisions/0080-install-scripts-check-a-signed-sha256sums.md):
#
#   irm https://github.com/tobias-nawa/mirror/releases/latest/download/install.ps1 | iex
#   powershell -ExecutionPolicy Bypass -File install.ps1 [--version vX.Y.Z] [--yes]
#
# It downloads SHA256SUMS, its signature, and the binary of one release into a new temporary folder, checks the
# signature with ssh-keygen against the release key below and the hash of the binary, and stops on any mismatch
# before it runs anything. Then it runs `mirror install` as a dry run and, after the person agrees, with --apply;
# mirror install places the binary and sets up the service. The script writes nothing outside the temporary folder
# and removes it on exit.
$ErrorActionPreference = 'Stop'

# The allowed_signers line of the release key (ssh-keygen(1), ALLOWED SIGNERS). The release process (#46) sets it; a
# script that still holds the placeholder refuses to run.
$releaseSigner = 'mirror-release namespaces="mirror-release" PLACEHOLDER-no-release-key-yet'
$releases = 'https://github.com/tobias-nawa/mirror/releases'

function Stop-Install([string]$Reason) {
    throw "mirror install script: $Reason"
}

# Clean removes control characters, so text from the system cannot steer the terminal.
function Get-Clean([string]$Text) {
    return ($Text -replace '[^\x20-\x7E]', '')
}

# Invoke-Tool runs a program with arguments, standard input from a file, and the output in files, and returns its exit
# code. Start-Process passes the arguments as one line, so each is quoted; none holds a quote.
function Invoke-Tool([string]$Exe, [string[]]$Arguments, [string]$InFile, [string]$Tmp) {
    $line = ($Arguments | ForEach-Object { '"' + $_ + '"' }) -join ' '
    $p = Start-Process -FilePath $Exe -ArgumentList $line -RedirectStandardInput $InFile -NoNewWindow -Wait -PassThru `
        -RedirectStandardOutput (Join-Path $Tmp 'tool.out') -RedirectStandardError (Join-Path $Tmp 'tool.err')
    return $p.ExitCode
}

$version = 'latest'
$yes = $false
$rest = @($args)
for ($i = 0; $i -lt $rest.Length; $i++) {
    switch -CaseSensitive ($rest[$i]) {
        '--version' {
            if ($i + 1 -ge $rest.Length) { Stop-Install '--version needs a value such as v0.3.0' }
            $i++
            $version = [string]$rest[$i]
        }
        '--yes' { $yes = $true }
        default {
            Stop-Install ('unknown argument "' + (Get-Clean ([string]$rest[$i])) + '"; the arguments are --version vX.Y.Z and --yes')
        }
    }
}
if ($version -cne 'latest' -and $version -cnotmatch '\Av[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?\z') {
    Stop-Install ('--version "' + (Get-Clean $version) + '" is not a release such as v0.3.0')
}

if ($releaseSigner.Contains('PLACEHOLDER')) {
    Stop-Install 'this script holds no release key yet, so it cannot check a release. Nothing was written.'
}

if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    Stop-Install 'this script installs on Windows; on Linux and macOS use install.sh. Nothing was written.'
}
$arch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
switch ($arch) {
    'AMD64' { $goarch = 'amd64' }
    'ARM64' { $goarch = 'arm64' }
    default {
        Stop-Install ('unsupported architecture "' + (Get-Clean $arch) + '"; releases have amd64 and arm64. Nothing was written.')
    }
}

$sshKeygen = Get-Command 'ssh-keygen.exe' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $sshKeygen) {
    Stop-Install ('ssh-keygen is missing, which checks the signature of the release; install the OpenSSH client in a ' +
        'PowerShell that runs as administrator: Add-WindowsCapability -Online -Name OpenSSH.Client~~~~0.0.1.0. ' +
        'Nothing was written.')
}
$sshKeygen = $sshKeygen.Path

[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$tmp = Join-Path ([IO.Path]::GetTempPath()) ('mirror-install.' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp | Out-Null
$rc = 0
$prevProgress = $ProgressPreference
$ProgressPreference = 'SilentlyContinue'
try {
    $empty = Join-Path $tmp 'empty'
    [IO.File]::WriteAllText($empty, '')
    # OpenSSH before 8.1 has no -Y and fails in its option parser; a current one complains about the missing arguments.
    Invoke-Tool $sshKeygen @('-Y', 'verify') $empty $tmp | Out-Null
    $probe = [IO.File]::ReadAllText((Join-Path $tmp 'tool.err'))
    if ($probe -match 'option') {
        Stop-Install ('ssh-keygen is older than OpenSSH 8.1 and cannot check signatures; update the OpenSSH client ' +
            '(Windows Update) and run this again. Nothing was written.')
    }

    $base = if ($version -eq 'latest') { "$releases/latest/download" } else { "$releases/download/$version" }
    $sums = Join-Path $tmp 'SHA256SUMS'
    $sig = Join-Path $tmp 'SHA256SUMS.sig'
    foreach ($pair in @(@("$base/SHA256SUMS", $sums), @("$base/SHA256SUMS.sig", $sig))) {
        try {
            Invoke-WebRequest -Uri $pair[0] -OutFile $pair[1] -UseBasicParsing
        } catch {
            Stop-Install "cannot download $($pair[0]). Nothing was installed."
        }
    }
    $signers = Join-Path $tmp 'allowed_signers'
    [IO.File]::WriteAllText($signers, $releaseSigner + "`n", (New-Object Text.UTF8Encoding $false))
    $verify = @('-Y', 'verify', '-f', $signers, '-I', 'mirror-release', '-n', 'mirror-release', '-s', $sig)
    if ((Invoke-Tool $sshKeygen $verify $sums $tmp) -ne 0) {
        Stop-Install ('the signature of SHA256SUMS does not match the release key; this download is not a release ' +
            'of mirror. Nothing was installed.')
    }

    # The signed list names the version, so an older signed SHA256SUMS cannot pass for the requested release.
    # Exactly one line names the binary for this system, in the form mirror_<version>_windows_<arch>.exe.
    $pattern = '\A([0-9a-fA-F]{64}) +(mirror_(v[0-9][0-9A-Za-z.-]*)_windows_' + $goarch + '\.exe)\z'
    $found = @([IO.File]::ReadAllLines($sums) | Where-Object { $_ -cmatch $pattern })
    if ($found.Length -eq 0) { Stop-Install "the signed SHA256SUMS lists no binary for windows $goarch. Nothing was installed." }
    if ($found.Length -gt 1) { Stop-Install "the signed SHA256SUMS lists more than one binary for windows $goarch. Nothing was installed." }
    $null = $found[0] -cmatch $pattern
    $expected = $Matches[1].ToLowerInvariant()
    $asset = $Matches[2]
    $release = $Matches[3]
    if ($version -ne 'latest' -and $release -cne $version) {
        Stop-Install "the signed SHA256SUMS is for $release, not $version. Nothing was installed."
    }

    $bin = Join-Path $tmp 'mirror.exe'
    try {
        Invoke-WebRequest -Uri "$releases/download/$release/$asset" -OutFile $bin -UseBasicParsing
    } catch {
        Stop-Install "cannot download $releases/download/$release/$asset. Nothing was installed."
    }
    $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $bin).Hash.ToLowerInvariant()
    if ($actual -ne $expected) {
        Stop-Install "the SHA-256 of $asset is $actual, but the signed SHA256SUMS says $expected. Nothing was installed."
    }
    [Console]::Error.WriteLine("mirror install script: $asset matches the signed SHA256SUMS of $release.")
    [Console]::Error.WriteLine('')

    & $bin install
    if ($LASTEXITCODE -ne 0) { Stop-Install "mirror install exited with code $LASTEXITCODE. Nothing was installed." }
    if ($yes) {
        $applyArgs = @('--apply', '--yes')
    } else {
        if ([Console]::IsInputRedirected) {
            Stop-Install 'no terminal to ask; run the script again with --yes to apply the changes. Nothing was installed.'
        }
        $reply = Read-Host "`nApply these changes? [y/N]"
        if ($reply -cne 'y' -and $reply -cne 'Y') { Stop-Install 'canceled. Nothing was installed.' }
        $applyArgs = @('--apply')
    }
    & $bin install @applyArgs
    $rc = $LASTEXITCODE
} finally {
    $ProgressPreference = $prevProgress
    Remove-Item -Recurse -Force -LiteralPath $tmp -ErrorAction SilentlyContinue
}
if ($rc -ne 0) {
    if ($PSCommandPath) { exit $rc }
    throw "mirror install script: mirror install --apply exited with code $rc"
}
