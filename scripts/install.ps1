# Copyright the mirror contributors.
# SPDX-License-Identifier: MIT
#
# Installs mirror on Windows (docs/decisions/0080-install-scripts-check-a-signed-sha256sums.md):
#
#   irm https://github.com/tobias-nawa/mirror/releases/latest/download/install.ps1 | iex
#   powershell -ExecutionPolicy Bypass -File install.ps1 [--version vX.Y.Z] [--yes]
#
# It downloads SHA256SUMS, its signature, and the binary of one release into a new temporary folder that only the
# current user may open, checks the signature with ssh-keygen against the release key below and the hash of the
# binary, and stops on any mismatch before it runs anything. Then it runs `mirror install` as a dry run and, after the
# person agrees, with --apply; mirror install places the binary and sets up the service. The script writes nothing
# outside the temporary folder and removes it on exit.
#
# The whole script is one script block: with `irm | iex` it runs in the session of the person, and the block keeps its
# variables and functions out of that session.
& {
    $ErrorActionPreference = 'Stop'

    # The allowed_signers line of the release key (ssh-keygen(1), ALLOWED SIGNERS). The release process (#46) sets it;
    # a script that still holds the placeholder refuses to run.
    $releaseSigner = 'mirror-release namespaces="mirror-release" PLACEHOLDER-no-release-key-yet'
    $releases = 'https://github.com/tobias-nawa/mirror/releases'
    # Every download, after its redirects, must end on this scheme: Windows PowerShell 5.1 may follow a redirect from
    # HTTPS to HTTP.
    $scheme = 'https'

    function Stop-Install([string]$Reason) {
        throw "mirror install script: $Reason"
    }

    # Get-Clean removes control characters, so text from the system cannot steer the terminal.
    function Get-Clean([string]$Text) {
        return ($Text -replace '[^\x20-\x7E]', '')
    }

    # Get-Arch returns the architecture of Windows, not of the PowerShell process, which may run emulated.
    function Get-Arch {
        try {
            return [string][System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture
        } catch {
            $a = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
            switch ($a) { 'AMD64' { return 'X64' } 'ARM64' { return 'Arm64' } default { return [string]$a } }
        }
    }

    # Invoke-Tool runs a program with arguments, standard input from a file, and the output in files, and returns its
    # exit code. Start-Process passes the arguments as one line, so each is quoted; none holds a quote.
    function Invoke-Tool([string]$Exe, [string[]]$Arguments, [string]$InFile, [string]$Tmp) {
        $line = ($Arguments | ForEach-Object { '"' + $_ + '"' }) -join ' '
        $p = Start-Process -FilePath $Exe -ArgumentList $line -RedirectStandardInput $InFile -NoNewWindow -Wait `
            -PassThru -RedirectStandardOutput (Join-Path $Tmp 'tool.out') -RedirectStandardError (Join-Path $Tmp 'tool.err')
        return $p.ExitCode
    }

    # Save-Download downloads Uri to File and stops unless the last response, after redirects, came over $scheme.
    function Save-Download([string]$Uri, [string]$File) {
        try {
            $resp = Invoke-WebRequest -Uri $Uri -OutFile $File -UseBasicParsing -PassThru
        } catch {
            Stop-Install "cannot download $Uri. Nothing was installed."
        }
        $final = $null
        if ($resp.BaseResponse.PSObject.Properties['ResponseUri']) {
            $final = $resp.BaseResponse.ResponseUri
        } elseif ($resp.BaseResponse.PSObject.Properties['RequestMessage']) {
            $final = $resp.BaseResponse.RequestMessage.RequestUri
        }
        if (-not $final -or $final.Scheme -ne $scheme) {
            Stop-Install "the download of $Uri did not end over $scheme. Nothing was installed."
        }
    }

    # Find-SshKeygen returns the first ssh-keygen that knows -Y: the one of Windows, the one that the Microsoft MSI
    # installs, then those on the PATH. The inbox OpenSSH of older Windows 10 releases has no -Y.
    function Find-SshKeygen([string]$Tmp) {
        $found = @()
        foreach ($p in @("$env:SystemRoot\System32\OpenSSH\ssh-keygen.exe", "$env:ProgramFiles\OpenSSH\ssh-keygen.exe")) {
            if (Test-Path -LiteralPath $p -PathType Leaf) { $found += $p }
        }
        $found += @(Get-Command 'ssh-keygen.exe' -CommandType Application -All -ErrorAction SilentlyContinue |
                ForEach-Object { $_.Path })
        if ($found.Length -eq 0) {
            Stop-Install ('ssh-keygen is missing, which checks the signature of the release. Install the OpenSSH ' +
                'client of Windows as an administrator: Add-WindowsCapability -Online -Name ' +
                'OpenSSH.Client~~~~0.0.1.0. Nothing was installed.')
        }
        $empty = Join-Path $Tmp 'empty'
        [IO.File]::WriteAllText($empty, '')
        foreach ($candidate in $found) {
            # OpenSSH before 8.1 fails in its option parser; a current one complains about the missing arguments.
            Invoke-Tool $candidate @('-Y', 'verify') $empty $Tmp | Out-Null
            if ([IO.File]::ReadAllText((Join-Path $Tmp 'tool.err')) -notmatch 'option') { return $candidate }
        }
        Stop-Install ('every ssh-keygen on this system is older than OpenSSH 8.1 and cannot check signatures. ' +
            'Install the current OpenSSH release of Microsoft: winget install Microsoft.OpenSSH.Preview, or the MSI ' +
            'from https://github.com/PowerShell/Win32-OpenSSH/releases. Nothing was installed.')
    }

    # New-PrivateFolder creates a folder that only the current user may open. A folder below C:\Windows\Temp, the
    # temporary folder of SYSTEM, would otherwise inherit rights of other accounts.
    function New-PrivateFolder([string]$Path) {
        New-Item -ItemType Directory -Path $Path | Out-Null
        $acl = Get-Acl -LiteralPath $Path
        # Protect the list and drop the inherited entries, then the explicit ones.
        $acl.SetAccessRuleProtection($true, $false)
        foreach ($rule in @($acl.Access)) { $null = $acl.RemoveAccessRule($rule) }
        $me = [Security.Principal.WindowsIdentity]::GetCurrent().User
        $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($me, 'FullControl',
                    'ContainerInherit, ObjectInherit', 'None', 'Allow')))
        Set-Acl -LiteralPath $Path -AclObject $acl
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
                Stop-Install ('unknown argument "' + (Get-Clean ([string]$rest[$i])) +
                    '"; the arguments are --version vX.Y.Z and --yes')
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
    $arch = Get-Arch
    switch ($arch) {
        'X64' { $goarch = 'amd64' }
        'Arm64' { $goarch = 'arm64' }
        default {
            Stop-Install ('unsupported architecture "' + (Get-Clean $arch) +
                '"; releases have amd64 and arm64. Nothing was written.')
        }
    }

    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor
    [Net.SecurityProtocolType]::Tls12
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ('mirror-install.' + [guid]::NewGuid().ToString('N'))
    New-PrivateFolder $tmp
    $rc = 0
    $prevProgress = $ProgressPreference
    $ProgressPreference = 'SilentlyContinue'
    try {
        $sshKeygen = Find-SshKeygen $tmp
        $base = if ($version -eq 'latest') { "$releases/latest/download" } else { "$releases/download/$version" }
        $sums = Join-Path $tmp 'SHA256SUMS'
        $sig = Join-Path $tmp 'SHA256SUMS.sig'
        Save-Download "$base/SHA256SUMS" $sums
        Save-Download "$base/SHA256SUMS.sig" $sig
        $signers = Join-Path $tmp 'allowed_signers'
        [IO.File]::WriteAllText($signers, $releaseSigner + "`n", (New-Object Text.UTF8Encoding $false))
        $verify = @('-Y', 'verify', '-f', $signers, '-I', 'mirror-release', '-n', 'mirror-release', '-s', $sig)
        if ((Invoke-Tool $sshKeygen $verify $sums $tmp) -ne 0) {
            Stop-Install ('the signature of SHA256SUMS does not match the release key; this download is not a ' +
                'release of mirror. Nothing was installed.')
        }

        # The signed list names the version, so an older signed SHA256SUMS cannot pass for the requested release.
        # Exactly one line names the binary for this system, in the form mirror_<version>_windows_<arch>.exe.
        $pattern = '\A([0-9a-fA-F]{64}) +(mirror_(v[0-9][0-9A-Za-z.-]*)_windows_' + $goarch + '\.exe)\z'
        $found = @([IO.File]::ReadAllLines($sums) | Where-Object { $_ -cmatch $pattern })
        if ($found.Length -eq 0) {
            Stop-Install "the signed SHA256SUMS lists no binary for windows $goarch. Nothing was installed."
        }
        if ($found.Length -gt 1) {
            Stop-Install "the signed SHA256SUMS lists more than one binary for windows $goarch. Nothing was installed."
        }
        $null = $found[0] -cmatch $pattern
        $expected = $Matches[1].ToLowerInvariant()
        $asset = $Matches[2]
        $release = $Matches[3]
        if ($version -ne 'latest' -and $release -cne $version) {
            Stop-Install "the signed SHA256SUMS is for $release, not $version. Nothing was installed."
        }

        $bin = Join-Path $tmp 'mirror.exe'
        Save-Download "$releases/download/$release/$asset" $bin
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
} @args
