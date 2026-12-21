# Copyright the mirror contributors.
# SPDX-License-Identifier: MIT
#
# Installs mirror on Windows (docs/concepts/15-updates.md, docs/decisions/0083-one-signed-manifest-and-an-online-timestamp.md):
#
#   irm https://github.com/tobias-nawa/mirror/releases/latest/download/install.ps1 | iex
#   powershell -ExecutionPolicy Bypass -File install.ps1 [--version vX.Y.Z] [--yes]
#
# It downloads the release manifest and its signature into a new temporary folder that only the current user may
# open, checks the signature with ssh-keygen against the release keys below, reads the manifest by every rule of its
# format, and takes the size and SHA-256 of the binary from it. Without --version it also checks the release
# timestamp, which says that this manifest is the newest one; when it cannot, it says so and asks. Any other failed
# check stops the script before it runs anything. Then it runs `mirror install` as a dry run and, after the person
# agrees, with --apply; mirror install places the binary and sets up the service. The script writes nothing outside
# the temporary folder and removes it on exit.
#
# The whole script is one script block: with `irm | iex` it runs in the session of the person, and the block keeps its
# variables and functions out of that session.
& {
    $ErrorActionPreference = 'Stop'

    # The allowed_signers lines (ssh-keygen(1), ALLOWED SIGNERS) of the main and the spare release key and of the
    # timestamp key. The release process (#46) sets them; a script that still holds a placeholder refuses to run. A
    # release key may be on a security key (key type sk-ssh-ed25519, PROTOCOL.u2f); the line then has no touch-required,
    # because the released ssh-keygen, up to OpenSSH 10.6p2, refuses that option, and the script checks the flag "user
    # present" itself.
    $releaseMain = 'mirror-release namespaces="mirror-release" PLACEHOLDER-main-release-key'
    $releaseSpare = 'mirror-release namespaces="mirror-release" PLACEHOLDER-spare-release-key'
    $releaseTimestamp = 'mirror-release-timestamp namespaces="mirror-release-timestamp" PLACEHOLDER-timestamp-key'
    $releases = 'https://github.com/tobias-nawa/mirror/releases'
    # Every download, after its redirects, must end on this scheme: Windows PowerShell 5.1 may follow a redirect from
    # HTTPS to HTTP.
    $scheme = 'https'
    # The one form of a date in the signed files, so two dates compare as text (docs/concepts/15-updates.md).
    $dateFormat = "yyyy-MM-dd'T'HH:mm:ss'Z'"
    $invariant = [Globalization.CultureInfo]::InvariantCulture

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

    # Save-Download downloads Uri to File and stops unless the last response, after redirects, came over $scheme, and
    # unless the file has at most Limit bytes.
    function Save-Download([string]$Uri, [string]$File, [long]$Limit) {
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
        if ((Get-Item -LiteralPath $File).Length -gt $Limit) {
            Stop-Install "$Uri has more than $Limit bytes. Nothing was installed."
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

    # Test-KeyLine reports whether a key line is an Ed25519 key, or for a release key an Ed25519 security key, of
    # the namespace.
    function Test-KeyLine([string]$Line, [string]$Ns, [bool]$Sk) {
        $f = $Line.Split(' ')
        return ($f.Length -eq 4 -and $f[0] -ceq $Ns -and $f[1] -ceq "namespaces=`"$Ns`"" -and
            $f[3] -cmatch '\A[A-Za-z0-9+/]+=*\z' -and
            ($f[2] -ceq 'ssh-ed25519' -or ($Sk -and $f[2] -cmatch '\Ask-ssh-ed25519@openssh\.com\z')))
    }

    # Get-KeyId returns the SHA-256 fingerprint of the key in a key line, as ssh-keygen -l prints it.
    function Get-KeyId([string]$Line) {
        $hash = [Security.Cryptography.SHA256]::Create().ComputeHash([Convert]::FromBase64String($Line.Split(' ')[3]))
        return 'SHA256:' + [Convert]::ToBase64String($hash).TrimEnd('=')
    }

    # Get-TextBreak returns why a signed text file breaks the rules of concept 15, or nothing: at most Limit bytes,
    # printable ASCII, a line end after the last line.
    function Get-TextBreak([string]$Path, [int]$Limit) {
        $bytes = [IO.File]::ReadAllBytes($Path)
        if ($bytes.Length -gt $Limit) { return "it has more than $Limit bytes" }
        if ($bytes.Length -eq 0 -or $bytes[-1] -ne 10) { return 'it does not end with a line end' }
        foreach ($b in $bytes) {
            if ($b -ne 10 -and ($b -lt 32 -or $b -gt 126)) { return 'it holds a byte that is not printable ASCII' }
        }
    }

    # Get-Lines returns the lines of a file that passed Get-TextBreak, and stops at an empty line or a space too many.
    function Get-Lines([string]$Path) {
        $bytes = [IO.File]::ReadAllBytes($Path)
        $lines = [Text.Encoding]::ASCII.GetString($bytes, 0, $bytes.Length - 1).Split([char]10)
        for ($i = 0; $i -lt $lines.Length; $i++) {
            $l = $lines[$i]
            if ($l -eq '' -or $l.StartsWith(' ') -or $l.EndsWith(' ') -or $l.Contains('  ')) {
                throw "line $($i + 1): the line is empty or has a space too many"
            }
        }
        return , $lines
    }

    # Get-Fields returns the fields of line I, which must have the key and Count values.
    function Get-Fields([string[]]$Lines, [int]$I, [string]$Key, [int]$Count) {
        if ($I -ge $Lines.Length) { throw "line $($I + 1): a line is missing" }
        $f = $Lines[$I].Split(' ')
        if ($f[0] -cne $Key -or $f.Length -ne $Count + 1) {
            throw "line $($I + 1): want the line `"$Key`" with $Count value(s)"
        }
        return , $f
    }

    # Test-Upto reports whether S is a whole number without a leading zero of at most Hi, compared as text.
    function Test-Upto([string]$S, [string]$Hi) {
        if ($S -cnotmatch '\A(0|[1-9][0-9]*)\z') { return $false }
        if ($S.Length -ne $Hi.Length) { return $S.Length -lt $Hi.Length }
        return [string]::CompareOrdinal($S, $Hi) -le 0
    }

    # ConvertTo-Date reads a date of the one form, or returns nothing.
    function ConvertTo-Date([string]$S) {
        $d = [datetime]::MinValue
        $styles = [Globalization.DateTimeStyles]'AdjustToUniversal, AssumeUniversal'
        if ($S -cmatch '\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\z' -and
            [datetime]::TryParseExact($S, $dateFormat, $invariant, $styles, [ref]$d)) {
            return $d
        }
    }

    # Read-Manifest reads a release manifest by every rule of its format (docs/concepts/15-updates.md): each line in
    # its order, numbers without a leading zero and in range, and nothing else. It returns the version, the channel,
    # the sequence, the revocations, and the size and SHA-256 of the binary for this system.
    function Read-Manifest([string[]]$Lines, [string]$Goarch) {
        if ((Get-Fields $Lines 0 'mirror-release-manifest' 1)[1] -cne '1') { throw 'line 1: format version is not 1' }
        $m = @{ Version = (Get-Fields $Lines 1 'version' 1)[1]; Revoke = @(); Binary = $null }
        $part = '(0|[1-9][0-9]{0,8})'
        if ($m.Version -cnotmatch "\Av$part\.$part\.$part(-rc\.[1-9][0-9]{0,8})?\z") { throw 'line 2: bad version' }
        $m.Channel = (Get-Fields $Lines 2 'channel' 1)[1]
        if ($m.Channel -cne $(if ($m.Version.Contains('-rc.')) { 'candidate' } else { 'stable' })) {
            throw 'line 3: the channel does not fit the version'
        }
        $m.Sequence = (Get-Fields $Lines 3 'sequence' 1)[1]
        if ($m.Sequence -ceq '0' -or -not (Test-Upto $m.Sequence '9223372036854775807')) { throw 'line 4: bad sequence' }
        if (-not (ConvertTo-Date (Get-Fields $Lines 4 'published' 1)[1])) { throw 'line 5: bad date' }
        if (-not (Test-Upto (Get-Fields $Lines 5 'schema' 1)[1] '2147483647')) { throw 'line 6: bad schema' }
        $i = 6
        while ($i -lt $Lines.Length -and $Lines[$i].StartsWith('revoke ')) {
            $id = (Get-Fields $Lines $i 'revoke' 1)[1]
            if ($id -cnotmatch '\ASHA256:[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]\z') {
                throw "line $($i + 1): the revoke value is not a key id"
            }
            if ($m.Revoke.Length -ge 2 -or $m.Revoke -ccontains $id) {
                throw "line $($i + 1): more than 2 revoke lines, or one key twice"
            }
            $m.Revoke += $id
            $i++
        }
        if ($i -ge $Lines.Length) { throw "line $($i + 1): a line is missing" }
        $seen = @{}
        $name = 'mirror_' + $m.Version + '_windows_' + $Goarch + '.exe'
        $files = 0
        for (; $i -lt $Lines.Length; $i++) {
            $f = Get-Fields $Lines $i 'file' 3
            $files++
            if ($files -gt 32) { throw "line $($i + 1): more than 32 files" }
            if ($f[1] -cnotmatch '\A[a-z0-9._-]{1,128}\z' -or $f[1] -eq '.' -or $f[1] -eq '..' -or $seen[$f[1]]) {
                throw "line $($i + 1): a bad or repeated file name"
            }
            $seen[$f[1]] = $true
            if ($f[2] -ceq '0' -or -not (Test-Upto $f[2] '268435456')) { throw "line $($i + 1): a file size out of range" }
            if ($f[3] -cnotmatch '\A[0-9a-f]{64}\z') { throw "line $($i + 1): a hash that is not a SHA-256 in lowercase hex" }
            if ($f[1] -ceq $name) { $m.Binary = @{ Name = $name; Size = [long]$f[2]; Hash = $f[3] } }
        }
        return $m
    }

    # Read-Timestamp reads a release timestamp by every rule of its format and returns its sequence, the SHA-256 of
    # the manifest it names, and its expiry.
    function Read-Timestamp([string[]]$Lines) {
        if ((Get-Fields $Lines 0 'mirror-release-timestamp' 1)[1] -cne '1') { throw 'line 1: format version is not 1' }
        $t = @{ Sequence = (Get-Fields $Lines 1 'sequence' 1)[1]; Hash = (Get-Fields $Lines 2 'manifest' 1)[1] }
        if ($t.Sequence -ceq '0' -or -not (Test-Upto $t.Sequence '9223372036854775807')) { throw 'line 2: bad sequence' }
        if ($t.Hash -cnotmatch '\A[0-9a-f]{64}\z') { throw 'line 3: bad hash' }
        $issued = ConvertTo-Date (Get-Fields $Lines 3 'issued' 1)[1]
        if (-not $issued) { throw 'line 4: bad date' }
        $t.Expires = (Get-Fields $Lines 4 'expires' 1)[1]
        $expires = ConvertTo-Date $t.Expires
        if (-not $expires) { throw 'line 5: bad date' }
        $span = ($expires - $issued).TotalSeconds
        if ($span -le 0 -or $span -gt 604800) { throw 'line 5: expires must be after issued and at most 7 days later' }
        if ($Lines.Length -gt 5) { throw 'line 6: an unexpected line' }
        return $t
    }

    # Test-Present reports whether a signature that ssh-keygen accepted comes from an Ed25519 key, or from a security
    # key with the flag "user present" (0x01). It walks the SSHSIG blob (PROTOCOL.sshsig) to the signature, whose
    # flags byte follows the Ed25519 signature for the key type sk-ssh-ed25519 (PROTOCOL.u2f).
    function Test-Present([string]$Path) {
        $b = [Convert]::FromBase64String((@([IO.File]::ReadAllLines($Path) | Where-Object { $_ -notlike '-----*' }) -join ''))
        $u32 = { param($p) ((([long]$b[$p] * 256 + $b[$p + 1]) * 256 + $b[$p + 2]) * 256 + $b[$p + 3]) }
        $p = 10
        for ($f = 0; $f -lt 4; $f++) { $p += 4 + (& $u32 $p) }
        $end = $p + 4 + (& $u32 $p)
        $p += 4
        if ($end -ne $b.Length) { return $false }
        $type = [Text.Encoding]::ASCII.GetString($b, $p + 4, (& $u32 $p))
        if ($type -cnotmatch '\Ask-ssh-ed25519@openssh\.com\z') { return $true }
        $p += 4 + (& $u32 $p)
        $p += 4 + (& $u32 $p)
        return ($p + 5 -eq $end -and ($b[$p] -band 1) -eq 1)
    }

    # Invoke-Verify checks the SSH signature Sig of File with the key lines Signers for the namespace Ns.
    function Invoke-Verify([string]$Signers, [string]$Ns, [string]$Sig, [string]$File) {
        if ((Get-Item -LiteralPath $Sig).Length -gt 4096) { return $false }
        $allowed = Join-Path $tmp 'allowed_signers'
        [IO.File]::WriteAllText($allowed, $Signers + "`n", (New-Object Text.UTF8Encoding $false))
        $verify = @('-Y', 'verify', '-f', $allowed, '-I', $Ns, '-n', $Ns, '-s', $Sig)
        return (Invoke-Tool $sshKeygen $verify $File $tmp) -eq 0
    }

    # Read-CheckedManifest downloads and checks the manifest: size, signature, the flag "user present", parse,
    # revocations, version, and channel. It returns the parsed manifest.
    function Read-CheckedManifest {
        $manifest = Join-Path $tmp 'release-manifest'
        $sig = Join-Path $tmp 'release-manifest.sig'
        Save-Download "$base/release-manifest" $manifest 65536
        Save-Download "$base/release-manifest.sig" $sig 4096
        $why = Get-TextBreak $manifest 65536
        if ($why) { Stop-Install "the release manifest breaks its format: $why. Nothing was installed." }
        if (-not (Invoke-Verify "$releaseMain`n$releaseSpare" 'mirror-release' $sig $manifest)) {
            Stop-Install ('the signature of the release manifest does not match the release keys; this download is ' +
                'not a release of mirror. Nothing was installed.')
        }
        if (-not (Test-Present $sig)) {
            Stop-Install ('the release manifest was signed on a security key without the flag "user present". ' +
                'Nothing was installed.')
        }
        try {
            $m = Read-Manifest (Get-Lines $manifest) $goarch
        } catch {
            Stop-Install "the release manifest breaks its format: $($_.Exception.Message). Nothing was installed."
        }
        # A revoke line that names a key of this script is allowed only as the spare key revoking the main key
        # (docs/concepts/15-updates.md, Keys). A line that names another key has no effect.
        foreach ($id in $m.Revoke) {
            if ($id -ceq (Get-KeyId $releaseMain)) {
                if (-not (Invoke-Verify $releaseSpare 'mirror-release' $sig $manifest)) {
                    Stop-Install ('the release manifest revokes the main key, but the spare key did not sign it. ' +
                        'Nothing was installed.')
                }
            } elseif ($id -ceq (Get-KeyId $releaseSpare) -or $id -ceq (Get-KeyId $releaseTimestamp)) {
                Stop-Install ('the release manifest revokes a key that only the spare key may revoke, and only the ' +
                    'main key. Nothing was installed.')
            }
        }
        if ($version -ne 'latest' -and $m.Version -cne $version) {
            Stop-Install "the release manifest is for $($m.Version), not $version. Nothing was installed."
        }
        if ($version -eq 'latest' -and $m.Channel -cne 'stable') {
            Stop-Install "the newest release names the release candidate $($m.Version). Nothing was installed."
        }
        if (-not $m.Binary) {
            Stop-Install "the release manifest of $($m.Version) lists no binary for windows $goarch. Nothing was installed."
        }
        $m.Hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $manifest).Hash.ToLowerInvariant()
        return $m
    }

    # Get-FreshnessBreak returns why the timestamp does not confirm the manifest m as the newest one, or nothing.
    function Get-FreshnessBreak($m) {
        $stamp = Join-Path $tmp 'release-timestamp'
        $sig = Join-Path $tmp 'release-timestamp.sig'
        try {
            Save-Download "$base/release-timestamp" $stamp 4096
            Save-Download "$base/release-timestamp.sig" $sig 4096
        } catch {
            return 'there is no release timestamp'
        }
        $why = Get-TextBreak $stamp 4096
        if ($why) { return "the release timestamp breaks its format: $why" }
        if (-not (Invoke-Verify $releaseTimestamp 'mirror-release-timestamp' $sig $stamp)) {
            return 'the signature of the release timestamp does not match the timestamp key'
        }
        try {
            $t = Read-Timestamp (Get-Lines $stamp)
        } catch {
            return "the release timestamp fails a check: $($_.Exception.Message)"
        }
        $now = [datetime]::UtcNow.ToString($dateFormat, $invariant)
        if ([string]::CompareOrdinal($now, $t.Expires) -ge 0) {
            return "the release timestamp fails a check: it expired on $($t.Expires)"
        }
        if ($t.Sequence -cne $m.Sequence) {
            return "the release timestamp names the manifest with sequence $($t.Sequence), not this one with $($m.Sequence)"
        }
        if ($t.Hash -cne $m.Hash) { return "the release timestamp names another manifest of sequence $($t.Sequence)" }
    }

    # Confirm-Newest asks before it installs a release that the timestamp does not confirm as the newest one. --yes
    # does not answer this question; a pinned --version skips the check.
    function Confirm-Newest($m) {
        if ($version -ne 'latest') { return }
        $why = Get-FreshnessBreak $m
        if (-not $why) { return }
        [Console]::Error.WriteLine("mirror install script: the newest release is unknown: $why. The manifest of " +
            "$($m.Version) is signed, but nothing confirms that it is the newest release; whoever serves the " +
            'download could hold back a newer one.')
        if ([Console]::IsInputRedirected) {
            Stop-Install ("no terminal to ask; name the version to install with --version $($m.Version). " +
                'Nothing was installed.')
        }
        $reply = Read-Host "Install $($m.Version) anyway? [y/N]"
        if ($reply -cne 'y' -and $reply -cne 'Y') { Stop-Install 'canceled. Nothing was installed.' }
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
    $num = '(0|[1-9][0-9]*)'
    if ($version -cne 'latest' -and $version -cnotmatch "\Av$num\.$num\.$num(-rc\.[1-9][0-9]*)?\z") {
        Stop-Install ('--version "' + (Get-Clean $version) + '" is not a release such as v0.3.0 or v0.3.0-rc.1')
    }

    if (($releaseMain + $releaseSpare + $releaseTimestamp).Contains('PLACEHOLDER')) {
        Stop-Install 'this script holds no release key yet, so it cannot check a release. Nothing was written.'
    }
    if (-not ((Test-KeyLine $releaseMain 'mirror-release' $true) -and (Test-KeyLine $releaseSpare 'mirror-release' $true) -and
            (Test-KeyLine $releaseTimestamp 'mirror-release-timestamp' $false))) {
        Stop-Install 'a key line of this script is not an Ed25519 key of its namespace. Nothing was written.'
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
        $m = Read-CheckedManifest
        Confirm-Newest $m
        $asset = $m.Binary.Name
        $bin = Join-Path $tmp 'mirror.exe'
        Save-Download "$releases/download/$($m.Version)/$asset" $bin $m.Binary.Size
        $size = (Get-Item -LiteralPath $bin).Length
        if ($size -ne $m.Binary.Size) {
            Stop-Install "$asset has $size bytes, but the release manifest says $($m.Binary.Size). Nothing was installed."
        }
        $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $bin).Hash.ToLowerInvariant()
        if ($actual -ne $m.Binary.Hash) {
            Stop-Install ("the SHA-256 of $asset is $actual, but the release manifest says $($m.Binary.Hash). " +
                'Nothing was installed.')
        }
        [Console]::Error.WriteLine("mirror install script: $asset matches the release manifest of $($m.Version).")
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
