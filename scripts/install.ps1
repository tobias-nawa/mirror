# Copyright the mirror contributors.
# SPDX-License-Identifier: MIT
#
# Installs mirror on Windows (docs/concepts/15-updates.md, docs/decisions/0083-one-signed-manifest-and-an-online-timestamp.md):
#
#   irm https://github.com/tobias-nawa/mirror/releases/latest/download/install.ps1 | iex
#   powershell -ExecutionPolicy Bypass -File install.ps1 [--version vX.Y.Z] [--yes]
#
# It checks the signed release manifest and takes the size and SHA-256 of the binary from it; without --version it
# also checks the release timestamp and asks when that cannot confirm the newest release. Any other failed check stops
# it before it runs anything. Then it runs `mirror install` as a dry run, asks, and runs it with --apply. It writes
# only into a temporary folder that only the current user may open, and removes it.
#
# The whole script is one script block: with `irm | iex` it runs in the session of the person, and the block keeps its
# variables and functions out of that session.
& {
    $ErrorActionPreference = 'Stop'

    # The allowed_signers lines (ssh-keygen(1), ALLOWED SIGNERS) of the release keys and the timestamp key; the release
    # process (#46) sets them, and a placeholder refuses to run. A release key on a security key has no touch-required:
    # ssh-keygen up to OpenSSH 10.6p2 refuses that option, so the script checks the flag "user present" itself.
    $releaseMain = 'mirror-release namespaces="mirror-release" PLACEHOLDER-main-release-key'
    $releaseSpare = 'mirror-release namespaces="mirror-release" PLACEHOLDER-spare-release-key'
    $releaseTimestamp = 'mirror-release-timestamp namespaces="mirror-release-timestamp" PLACEHOLDER-timestamp-key'
    $releases = 'https://github.com/tobias-nawa/mirror/releases'
    # Every download, after its redirects, must end on this scheme: .NET Framework may follow HTTPS to HTTP.
    $scheme = 'https'
    # The one form of a date in the signed files, so two dates compare as text (docs/concepts/15-updates.md).
    $dateFormat = "yyyy-MM-dd'T'HH:mm:ss'Z'"
    $invariant = [Globalization.CultureInfo]::InvariantCulture

    function Stop-Install([string]$Reason) {
        throw "mirror install script: $Reason"
    }

    # Get-Clean removes control characters, so text from the system cannot steer the terminal.
    function Get-Clean([string]$Text) { return ($Text -replace '[^\x20-\x7E]', '') }

    # Test-Same compares byte for byte. The operators -ceq and -cne compare by culture, where some characters weigh
    # nothing, so a string with them could pass for another.
    function Test-Same([string]$A, [string]$B) { return [string]::Equals($A, $B, [StringComparison]::Ordinal) }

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

    # Get-Download downloads Uri to File, or returns why it cannot: a failed download, a last response after redirects
    # not over $scheme or not from the release host or release-assets.githubusercontent.com (docs/concepts/15-updates.md,
    # The daily check), or more than Limit bytes, counted as they come, also when the server sends no size.
    function Get-Download([string]$Uri, [string]$File, [long]$Limit) {
        $req = [Net.WebRequest]::Create($Uri)
        $req.MaximumAutomaticRedirections, $req.UserAgent = 10, 'mirror-install'
        try { $resp = $req.GetResponse() } catch { return "cannot download $Uri" }
        try {
            $final = $resp.ResponseUri
            if (-not (Test-Same $final.Scheme $scheme)) { return "the download of $Uri did not end over $scheme" }
            if (-not (Test-Same $final.Authority ([Uri]$releases).Authority) -and
                -not (Test-Same $final.Authority 'release-assets.githubusercontent.com')) {
                return "the download of $Uri ended on the host $(Get-Clean $final.Authority), not on the release host"
            }
            $in, $out, $buf, $total = $resp.GetResponseStream(), [IO.File]::Create($File), (New-Object byte[] 65536), [long]0
            try {
                while (($n = $in.Read($buf, 0, $buf.Length)) -gt 0) {
                    $total += $n
                    if ($total -gt $Limit) { $req.Abort(); return "$Uri has more than $Limit bytes" }
                    $out.Write($buf, 0, $n)
                }
            } catch { return "cannot download $Uri" } finally { $out.Dispose() }
        } finally { $resp.Dispose() }
    }

    function Save-Download { $why = Get-Download @args; if ($why) { Stop-Install "$why. Nothing was installed." } }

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
        [IO.File]::WriteAllText(($empty = Join-Path $Tmp 'empty'), '')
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
        return ($f.Length -eq 4 -and (Test-Same $f[0] $Ns) -and (Test-Same $f[1] "namespaces=`"$Ns`"") -and
            $f[3] -cmatch '\A[A-Za-z0-9+/]+=*\z' -and
            ((Test-Same $f[2] 'ssh-ed25519') -or ($Sk -and $f[2] -cmatch '\Ask-ssh-ed25519@openssh\.com\z')))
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
            if ($l.Length -eq 0 -or $l.StartsWith(' ', [StringComparison]::Ordinal) -or $l.EndsWith(' ', [StringComparison]::Ordinal) -or $l.Contains('  ')) {
                throw "line $($i + 1): the line is empty or has a space too many"
            }
        }
        return , $lines
    }

    # Get-Fields returns the fields of line I, which must have the key and Count values.
    function Get-Fields([string[]]$Lines, [int]$I, [string]$Key, [int]$Count) {
        if ($I -ge $Lines.Length) { throw "line $($I + 1): a line is missing" }
        $f = $Lines[$I].Split(' ')
        if (-not (Test-Same $f[0] $Key) -or $f.Length -ne $Count + 1) {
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
        $d, $styles = [datetime]::MinValue, [Globalization.DateTimeStyles]'AdjustToUniversal, AssumeUniversal'
        if ($S -cmatch '\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\z' -and
            [datetime]::TryParseExact($S, $dateFormat, $invariant, $styles, [ref]$d)) { return $d }
    }

    # Read-Manifest reads a release manifest by every rule of its format (docs/concepts/15-updates.md): each line in
    # its order, numbers without a leading zero and in range, and nothing else. It returns the version, the channel,
    # the sequence, the revocations, and the size and SHA-256 of the binary for this system.
    function Read-Manifest([string[]]$Lines, [string]$Goarch) {
        if (-not (Test-Same (Get-Fields $Lines 0 'mirror-release-manifest' 1)[1] '1')) { throw 'line 1: format version is not 1' }
        $m = @{ Version = (Get-Fields $Lines 1 'version' 1)[1]; Revoke = @(); Binary = $null }
        $part = '(0|[1-9][0-9]{0,8})'
        if ($m.Version -cnotmatch "\Av$part\.$part\.$part(-rc\.[1-9][0-9]{0,8})?\z") { throw 'line 2: bad version' }
        $m.Channel = (Get-Fields $Lines 2 'channel' 1)[1]
        if (-not (Test-Same $m.Channel $(if ($m.Version.Contains('-rc.')) { 'candidate' } else { 'stable' }))) {
            throw 'line 3: the channel does not fit the version'
        }
        $m.Sequence = (Get-Fields $Lines 3 'sequence' 1)[1]
        if ((Test-Same $m.Sequence '0') -or -not (Test-Upto $m.Sequence '9223372036854775807')) { throw 'line 4: bad sequence' }
        if (-not (ConvertTo-Date (Get-Fields $Lines 4 'published' 1)[1])) { throw 'line 5: bad date' }
        if (-not (Test-Upto (Get-Fields $Lines 5 'schema' 1)[1] '2147483647')) { throw 'line 6: bad schema' }
        $i = 6
        while ($i -lt $Lines.Length -and $Lines[$i].StartsWith('revoke ', [StringComparison]::Ordinal)) {
            $id = (Get-Fields $Lines $i 'revoke' 1)[1]
            if ($id -cnotmatch '\ASHA256:[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]\z') {
                throw "line $($i + 1): the revoke value is not a key id"
            }
            if ($m.Revoke.Length -ge 2 -or @($m.Revoke | Where-Object { Test-Same $_ $id }).Length) {
                throw "line $($i + 1): more than 2 revoke lines, or one key twice"
            }
            $m.Revoke += $id
            $i++
        }
        if ($i -ge $Lines.Length) { throw "line $($i + 1): a line is missing" }
        $seen = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
        $name = 'mirror_' + $m.Version + '_windows_' + $Goarch + '.exe'
        $files = 0
        for (; $i -lt $Lines.Length; $i++) {
            $f = Get-Fields $Lines $i 'file' 3
            $files++
            if ($files -gt 32) { throw "line $($i + 1): more than 32 files" }
            if ($f[1] -cnotmatch '\A[a-z0-9._-]{1,128}\z' -or (Test-Same $f[1] '.') -or (Test-Same $f[1] '..') -or
                -not $seen.Add($f[1])) {
                throw "line $($i + 1): a bad or repeated file name"
            }
            if ((Test-Same $f[2] '0') -or -not (Test-Upto $f[2] '268435456')) { throw "line $($i + 1): a file size out of range" }
            if ($f[3] -cnotmatch '\A[0-9a-f]{64}\z') { throw "line $($i + 1): a hash that is not a SHA-256 in lowercase hex" }
            if (Test-Same $f[1] $name) { $m.Binary = @{ Name = $name; Size = [long]$f[2]; Hash = $f[3] } }
        }
        return $m
    }

    # Read-Timestamp reads a release timestamp by every rule of its format and returns its sequence, the SHA-256 of
    # the manifest it names, and its expiry.
    function Read-Timestamp([string[]]$Lines) {
        if (-not (Test-Same (Get-Fields $Lines 0 'mirror-release-timestamp' 1)[1] '1')) { throw 'line 1: format version is not 1' }
        $t = @{ Sequence = (Get-Fields $Lines 1 'sequence' 1)[1]; Hash = (Get-Fields $Lines 2 'manifest' 1)[1] }
        if ((Test-Same $t.Sequence '0') -or -not (Test-Upto $t.Sequence '9223372036854775807')) { throw 'line 2: bad sequence' }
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

    # Get-SigBreak returns why the SSH signature at Path for the namespace Ns breaks the form that mirror reads, or
    # nothing: the rules of sig_form in install.sh, with the flag "user present" (0x01) of a security key. ssh-keygen
    # accepts more, such as spaces in the armor and a reserved field with bytes, so this check comes first.
    function Get-SigBreak([string]$Path, [string]$Ns) {
        $raw = [IO.File]::ReadAllBytes($Path)
        if ($raw.Length -gt 4096) { return 'it has more than 4096 bytes' }
        # ASCII decoding turns every other byte into "?", which no rule below allows.
        $text = [Text.Encoding]::ASCII.GetString($raw)
        if ($text.EndsWith("`n", [StringComparison]::Ordinal)) { $text = $text.Substring(0, $text.Length - 1) }
        $rows = $text.Split([char]10)
        if ($rows.Length -lt 3 -or -not (Test-Same $rows[0] '-----BEGIN SSH SIGNATURE-----') -or
            -not (Test-Same $rows[-1] '-----END SSH SIGNATURE-----')) {
            return 'the begin line, the end line, or the base64 lines are missing, or a line follows the end line'
        }
        $middle = $rows[1..($rows.Length - 2)]
        if (@($middle | Where-Object { $_ -cnotmatch '\A[A-Za-z0-9+/=]{1,76}\z' }).Length) { return 'a line is empty, longer than 76, or not base64' }
        $body = -join $middle
        try { $b = [Convert]::FromBase64String($body) } catch { return 'the base64 is not strict' }
        if (-not (Test-Same ([Convert]::ToBase64String($b)) $body)) { return 'the base64 is not strict' }
        $at = @{ P = 0 }
        # Read-Field reads the SSH string at $at.P that must end by End and returns its start and length.
        function Read-Field([long]$End) {
            $p = $at.P
            if ($p + 4 -gt $End) { throw 'short' }
            $n = (([long]$b[$p] * 256 + $b[$p + 1]) * 256 + $b[$p + 2]) * 256 + $b[$p + 3]
            if ($p + 4 + $n -gt $End) { throw 'short' }
            $at.P = $p + 4 + $n
            return , @(($p + 4), $n)
        }
        function Get-Text($f) { return [Text.Encoding]::ASCII.GetString($b, $f[0], $f[1]) }
        if ($b.Length -lt 10 -or -not (Test-Same ([Text.Encoding]::ASCII.GetString($b, 0, 10)) ('SSHSIG' + [char]0 + [char]0 + [char]0 + [char]1))) {
            return 'the blob does not start with SSHSIG version 1'
        }
        try {
            $at.P = 10
            $key = Read-Field $b.Length
            if (-not (Test-Same (Get-Text (Read-Field $b.Length)) $Ns)) { return "the namespace is not $Ns" }
            if ((Read-Field $b.Length)[1] -ne 0) { return 'the reserved field is not empty' }
            if (-not (Test-Same (Get-Text (Read-Field $b.Length)) 'sha512')) { return 'the hash is not sha512' }
            $sig = Read-Field $b.Length
            if ($at.P -ne $b.Length) { return 'bytes follow the last field' }
            $keyEnd = $key[0] + $key[1]
            $at.P = $key[0]
            $type = Get-Text (Read-Field $keyEnd)
            if ((Read-Field $keyEnd)[1] -ne 32) { return 'the public key is not 32 bytes' }
            $sk = $type -cmatch '\Ask-ssh-ed25519@openssh\.com\z'
            if ($sk) { $null = Read-Field $keyEnd } elseif (-not (Test-Same $type 'ssh-ed25519')) { return 'the key is not an Ed25519 key' }
            if ($at.P -ne $keyEnd) { return 'bytes follow the public key' }
            $sigEnd = $sig[0] + $sig[1]
            $at.P = $sig[0]
            if (-not (Test-Same (Get-Text (Read-Field $sigEnd)) $type)) { return 'the signature and its key have different types' }
            if ((Read-Field $sigEnd)[1] -ne 64) { return 'the signature is not 64 bytes' }
            if ($sk) {
                if ($at.P + 5 -gt $sigEnd) { return 'the flags of the security key are missing' }
                if (($b[$at.P] -band 1) -ne 1) { return 'it was made on a security key without the flag "user present"' }
                $at.P += 5
            }
            if ($at.P -ne $sigEnd) { return 'bytes follow the signature' }
        } catch { return 'a field of the signature is longer than its place' }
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
        $why = Get-SigBreak $sig 'mirror-release'
        if ($why) { Stop-Install "the signature of the release manifest breaks its form: $why. Nothing was installed." }
        if (-not (Invoke-Verify "$releaseMain`n$releaseSpare" 'mirror-release' $sig $manifest)) {
            Stop-Install ('the signature of the release manifest does not match the release keys; this download is ' +
                'not a release of mirror. Nothing was installed.')
        }
        try {
            $m = Read-Manifest (Get-Lines $manifest) $goarch
        } catch {
            Stop-Install "the release manifest breaks its format: $($_.Exception.Message). Nothing was installed."
        }
        # A revoke line that names a key of this script is allowed only as the spare key revoking the main key
        # (docs/concepts/15-updates.md, Keys). A line that names another key has no effect.
        foreach ($id in $m.Revoke) {
            if (Test-Same $id (Get-KeyId $releaseMain)) {
                if (-not (Invoke-Verify $releaseSpare 'mirror-release' $sig $manifest)) {
                    Stop-Install ('the release manifest revokes the main key, but the spare key did not sign it. ' +
                        'Nothing was installed.')
                }
            } elseif ((Test-Same $id (Get-KeyId $releaseSpare)) -or (Test-Same $id (Get-KeyId $releaseTimestamp))) {
                Stop-Install ('the release manifest revokes a key that only the spare key may revoke, and only the ' +
                    'main key. Nothing was installed.')
            }
        }
        if (-not (Test-Same $version 'latest') -and -not (Test-Same $m.Version $version)) {
            Stop-Install "the release manifest is for $($m.Version), not $version. Nothing was installed."
        }
        if ((Test-Same $version 'latest') -and -not (Test-Same $m.Channel 'stable')) {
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
        $why = Get-Download "$base/release-timestamp" $stamp 4096
        if (-not $why) { $why = Get-Download "$base/release-timestamp.sig" $sig 4096 }
        if ($why) { return "there is no release timestamp: $why" }
        $why = Get-TextBreak $stamp 4096
        if ($why) { return "the release timestamp breaks its format: $why" }
        $why = Get-SigBreak $sig 'mirror-release-timestamp'
        if ($why) { return "the signature of the release timestamp breaks its form: $why" }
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
        if (-not (Test-Same $t.Sequence $m.Sequence)) {
            return "the release timestamp names the manifest with sequence $($t.Sequence), not this one with $($m.Sequence)"
        }
        if (-not (Test-Same $t.Hash $m.Hash)) { return "the release timestamp names another manifest of sequence $($t.Sequence)" }
    }

    # Confirm-Newest asks before it installs a release that the timestamp does not confirm as the newest one. --yes
    # does not answer this question; a pinned --version skips the check.
    function Confirm-Newest($m) {
        if (-not (Test-Same $version 'latest')) { return }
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
        if (-not (Test-Same $reply 'y') -and -not (Test-Same $reply 'Y')) { Stop-Install 'canceled. Nothing was installed.' }
    }

    $version = 'latest'
    $yes = $false
    $rest = @($args)
    for ($i = 0; $i -lt $rest.Length; $i++) {
        $word = [string]$rest[$i]
        if (Test-Same $word '--yes') { $yes = $true; continue }
        if (-not (Test-Same $word '--version')) {
            Stop-Install ('unknown argument "' + (Get-Clean $word) + '"; the arguments are --version vX.Y.Z and --yes')
        }
        if (++$i -ge $rest.Length) { Stop-Install '--version needs a value such as v0.3.0' }
        $version = [string]$rest[$i]
    }
    $num = '(0|[1-9][0-9]*)'
    if (-not (Test-Same $version 'latest') -and $version -cnotmatch "\Av$num\.$num\.$num(-rc\.[1-9][0-9]*)?\z") {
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
    if (Test-Same $arch 'X64') { $goarch = 'amd64' } elseif (Test-Same $arch 'Arm64') { $goarch = 'arm64' } else {
        Stop-Install ('unsupported architecture "' + (Get-Clean $arch) + '"; releases have amd64 and arm64. Nothing was written.')
    }

    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor
    [Net.SecurityProtocolType]::Tls12
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ('mirror-install.' + [guid]::NewGuid().ToString('N'))
    New-PrivateFolder $tmp
    $rc = 0
    try {
        $sshKeygen = Find-SshKeygen $tmp
        $base = if (Test-Same $version 'latest') { "$releases/latest/download" } else { "$releases/download/$version" }
        $m = Read-CheckedManifest
        Confirm-Newest $m
        $asset = $m.Binary.Name
        $bin = Join-Path $tmp 'mirror.exe'
        # Save-Download stops past the size; a shorter file fails the SHA-256.
        Save-Download "$releases/download/$($m.Version)/$asset" $bin $m.Binary.Size
        $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $bin).Hash.ToLowerInvariant()
        if (-not (Test-Same $actual $m.Binary.Hash)) {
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
            if (-not (Test-Same $reply 'y') -and -not (Test-Same $reply 'Y')) { Stop-Install 'canceled. Nothing was installed.' }
            $applyArgs = @('--apply')
        }
        & $bin install @applyArgs
        $rc = $LASTEXITCODE
    } finally {
        Remove-Item -Recurse -Force -LiteralPath $tmp -ErrorAction SilentlyContinue
    }
    if ($rc -ne 0) {
        if ($PSCommandPath) { exit $rc }
        throw "mirror install script: mirror install --apply exited with code $rc"
    }
} @args
