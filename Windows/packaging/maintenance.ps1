#requires -Version 5.1
# Windows PowerShell 5.1, always native 64-bit. No external scripts or user modules.
[CmdletBinding(DefaultParameterSetName='Remove')]
param(
    [Parameter(Mandatory,ParameterSetName='Install')][version]$InstallVersion,
    [Parameter(Mandatory,ParameterSetName='Update')][version]$UpdateVersion,
    [Parameter(Mandatory,ParameterSetName='Remove')][switch]$Remove,
    [switch]$Quiet
)
$ErrorActionPreference = 'Stop'
$PSModuleAutoLoadingPreference = 'None'
$pf = [Environment]::GetFolderPath('ProgramFiles')
$root = [IO.Path]::Combine($pf, 'YG VPN')
$app = "$root\YG-VPN.exe"
$desktop = "$root\yg-desktop.exe"
$busyMessage = 'Disconnect YG VPN, choose Quit in the notification area, and run setup again.'
$service = 'YGVPN-TUN'
$binPath = '"{0}" --tun-service' -f $app
$system = [Environment]::SystemDirectory
$psExe = "$system\WindowsPowerShell\v1.0\powershell.exe"
$env:PSModulePath = "$system\WindowsPowerShell\v1.0\Modules"
$machine = [Microsoft.Win32.Registry]::LocalMachine
$arp = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\YG-VPN.Windows'
$handler = 'SOFTWARE\Classes\YG-VPN.Windows.Node'
$openWith = 'SOFTWARE\Classes\.ygnode\OpenWithProgids'
$owner = '{ACF78AD1-E03E-473F-9CD4-B177D59DF27B}'
$journal = 'SOFTWARE\YG VPN\WindowsSetup'
$links = @(
    [IO.Path]::Combine([Environment]::GetFolderPath('CommonPrograms'), 'YG VPN.lnk'),
    [IO.Path]::Combine([Environment]::GetFolderPath('CommonDesktopDirectory'), 'YG VPN.lnk')
)
$registry = [Microsoft.Win32.Registry]
function Value($key, $name) {
    $registry::GetValue("HKEY_LOCAL_MACHINE\$key", $name, $null)
}
function RegExists($key) {
    $k = $machine.OpenSubKey($key)
    if ($null -eq $k) { return $false }
    $k.Dispose()
    return $true
}
function Put($key, $name, $value) {
    $registry::SetValue("HKEY_LOCAL_MACHINE\$key", $name, $value)
}
function Forget($key, $name) {
    $k = $machine.OpenSubKey($key, $true)
    if ($null -ne $k) {
        try { $k.DeleteValue($name, $false) } finally { $k.Dispose() }
    }
}
function IsPresent($path) {
    try { $null = [IO.File]::GetAttributes($path); return $true }
    catch [IO.FileNotFoundException] { return $false }
    catch [IO.DirectoryNotFoundException] { return $false }
}
function PlainDirectory($path) {
    $attr = [IO.File]::GetAttributes($path)
    if (!(($attr -band [IO.FileAttributes]::Directory)) -or ($attr -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Unexpected directory or reparse point: $path"
    }
}
function WorkPath($path) {
    if ([IO.Path]::GetDirectoryName($path) -ne $pf -or [IO.Path]::GetFileName($path) -notmatch '^YG VPN Setup\.(?:[0-9]+\.-?[0-9]+|[0-9a-f]{32})$') {
        throw 'Unexpected machine setup path.'
    }
    PlainDirectory $path
}
function ProtectTree($dir) {
    # The initial staging directory already has an explicit, protected ACL.
    $adminSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
    $info = [IO.DirectoryInfo]::new($dir)
    PlainDirectory $dir
    $acl = $info.GetAccessControl()
    $acl.SetSecurityDescriptorSddlForm('O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;BU)')
    $info.SetAccessControl($acl)
    foreach ($item in $info.GetFileSystemInfos('*', [IO.SearchOption]::AllDirectories)) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected packaged reparse point.' }
        $acl = $item.GetAccessControl()
        $acl.SetOwner($adminSid)
        $item.SetAccessControl($acl)
    }
}
function NativeSC($arguments) {
    $si = [Diagnostics.ProcessStartInfo]::new("$system\sc.exe", $arguments)
    $si.UseShellExecute = $false
    $si.CreateNoWindow = $true
    $si.WorkingDirectory = $system
    $p = [Diagnostics.Process]::Start($si)
    try {
        $p.WaitForExit()
        if ($p.ExitCode) { throw "SCM operation failed ($($p.ExitCode)): $arguments" }
    } finally { $p.Dispose() }
}
function ServiceExists {
    RegExists "SYSTEM\CurrentControlSet\Services\$service"
}
function CheckService {
    $k = "SYSTEM\CurrentControlSet\Services\$service"
    if ((Value $k 'ImagePath') -ne $binPath -or (Value $k 'ObjectName') -ne 'LocalSystem' -or
        (Value $k 'Type') -ne 16 -or (Value $k 'Start') -ne 3) { throw 'YGVPN-TUN belongs to another service configuration.' }
}
function EnsureService {
    if (ServiceExists) { CheckService; return }
    $argsLine = 'create YGVPN-TUN type= own start= demand obj= LocalSystem binPath= "\"{0}\" --tun-service" DisplayName= "YG VPN TUN"' -f $app
    NativeSC $argsLine
    CheckService
}
function StopTunnel {
    if (!(ServiceExists)) { return }
    CheckService
    $null = [Reflection.Assembly]::Load('System.ServiceProcess, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b03f5f7f11d50a3a')
    $sc = [ServiceProcess.ServiceController]::new($service)
    try {
        if ($sc.Status -ne 'Stopped') {
            if ($sc.Status -ne 'StopPending') { $sc.Stop() }
            $sc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(20))
        }
    } finally { $sc.Dispose() }
}
function DropService {
    if (ServiceExists) { StopTunnel; NativeSC 'delete YGVPN-TUN' }
}
function WriteRegistration($version) {
    Put $arp 'YGOwner' $owner
    Put $arp 'DisplayName' 'YG VPN'
    Put $arp 'DisplayVersion' $version
    Put $arp 'Publisher' 'YG VPN'
    Put $arp 'InstallLocation' $root
    Put $arp 'DisplayIcon' ('"{0}",0' -f $app)
    $command = '"{0}" -NoLogo -NoProfile -ExecutionPolicy Bypass -File "{1}\maintenance.ps1" -Remove' -f $psExe,$root
    Put $arp 'UninstallString' $command
    Put $arp 'QuietUninstallString' ($command + ' -Quiet')
    Put $arp 'NoModify' 1
    Put $arp 'NoRepair' 1
    Put $handler 'YGOwner' $owner
    Put $handler '' 'YG VPN node'
    Put "$handler\Application" 'ApplicationName' 'YG VPN'
    Put "$handler\DefaultIcon" '' ('"{0}",0' -f $app)
    Put "$handler\shell\open\command" '' ('"{0}" "%1"' -f $app)
    $k = $machine.CreateSubKey($openWith)
    try { $k.SetValue('YG-VPN.Windows.Node',[byte[]]@(),[Microsoft.Win32.RegistryValueKind]::None) } finally { $k.Dispose() }
}
function ClearRegistration {
    if ((Value $handler 'YGOwner') -eq $owner) {
        Forget $openWith 'YG-VPN.Windows.Node'
        $machine.DeleteSubKeyTree($handler, $false)
    }
    if ((Value $arp 'YGOwner') -eq $owner) { $machine.DeleteSubKeyTree($arp, $false) }
}
function LinkInfo($path) {
    $shell = [Activator]::CreateInstance([type]::GetTypeFromProgID('WScript.Shell'))
    return $shell.CreateShortcut($path)
}
function OwnedLink($path) {
    if (!(IsPresent $path)) { return $false }
    if ([IO.File]::GetAttributes($path) -band [IO.FileAttributes]::ReparsePoint) { return $false }
    $link = LinkInfo $path
    return ($link.TargetPath -eq $app -and !$link.Arguments)
}
function MakeLink($dst, $work) {
    if (IsPresent $dst) { return }
    $tmp = "$work\new.lnk"
    $link = LinkInfo $tmp
    $link.TargetPath = $app
    $link.WorkingDirectory = $root
    $link.IconLocation = "$root\assets\YG-VPN.ico,0"
    $link.Save()
    [IO.File]::Move($tmp, $dst)
}
function DeleteTree($path) {
    if (!(IsPresent $path)) { return }
    PlainDirectory $path
    # Never recurse through a junction, including stale runtime directories.
    foreach ($entry in [IO.DirectoryInfo]::new($path).GetFileSystemInfos()) {
        if (($entry.Attributes -band [IO.FileAttributes]::Directory) -and !($entry.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            DeleteTree $entry.FullName
        } else { $entry.Delete() }
    }
    [IO.Directory]::Delete($path)
}
function CheckInventory {
    $allowed = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($name in [IO.File]::ReadAllLines("$root\installed-files.txt")) {
        $null = $allowed.Add($name.Replace('/', '\'))
    }
    $dirs = [Collections.Generic.Stack[IO.DirectoryInfo]]::new()
    $dirs.Push([IO.DirectoryInfo]::new($root))
    while ($dirs.Count) {
        foreach ($entry in $dirs.Pop().GetFileSystemInfos()) {
            $name = $entry.FullName.Substring($root.Length + 1)
            if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Unexpected reparse point: $name" }
            if ($name -eq 'tun-runtime' -and ($entry.Attributes -band [IO.FileAttributes]::Directory)) { continue }
            if (!$allowed.Contains($name)) { throw "Unrecognized installed item was preserved: $name" }
            if ($entry.Attributes -band [IO.FileAttributes]::Directory) { $dirs.Push($entry) }
        }
    }
}
function Restore($work) {
    WorkPath $work
    $snap = [IO.File]::ReadAllLines("$work\before.txt")
    if ($snap.Length -ne 4) { throw 'Incomplete rollback record.' }
    $old = $snap[0]
    if ($old -and $old -notmatch '^\d+\.\d+\.\d+$') { throw 'Invalid prior version in rollback record.' }
    if (IsPresent "$work\previous") {
        if (IsPresent $root) {
            if (IsPresent "$work\discard") { DeleteTree "$work\discard" }
            [IO.Directory]::Move($root, "$work\discard")
        }
        [IO.Directory]::Move("$work\previous", $root)
    } elseif (!$old -and !(IsPresent "$work\payload") -and (IsPresent $root)) {
        if (IsPresent "$work\discard") { DeleteTree "$work\discard" }
        [IO.Directory]::Move($root, "$work\discard")
    }
    if ($old) { WriteRegistration $old } else { ClearRegistration }
    if ($snap[1] -eq '1') { EnsureService } else { DropService }
    for ($i=0; $i -lt $links.Length; $i++) {
        if (IsPresent "$work\link$i.lnk") {
            if (!(IsPresent $links[$i])) { [IO.File]::Move("$work\link$i.lnk", $links[$i]) }
        } elseif ($snap[2+$i] -eq '0' -and (OwnedLink $links[$i])) { [IO.File]::Delete($links[$i]) }
    }
    Forget $journal 'Pending'
}
function CheckUnlocked($binary) {
    try { [IO.File]::Open($binary,'Open','ReadWrite','None').Dispose() }
    catch { throw $busyMessage }
}
function ApplyChange($work) {
    if ($InstallVersion -and ![IO.File]::Exists("$work\payload\yg-desktop.exe")) {
        throw 'Missing GPUI desktop in the new installation.'
    }
    $old = ''
    if (RegExists $arp) {
        if ((Value $arp 'YGOwner') -ne $owner -or (Value $arp 'InstallLocation') -ne $root) { throw 'Uninstall entry collision.' }
        $old = Value $arp 'DisplayVersion'
        if ($old -notmatch '^\d+\.\d+\.\d+$') { throw 'Invalid installed version.' }
        PlainDirectory $root
        if ($InstallVersion -and $InstallVersion -lt [version]$old) { throw 'A newer YG VPN version is installed.' }
    } elseif ((IsPresent $root) -or $Remove) { throw 'Unregistered or missing installation. Existing files were preserved.' }
    if ((RegExists $handler) -and (!$old -or (Value $handler 'YGOwner') -ne $owner)) { throw 'File handler collision.' }
    if (!$old -and $null -ne (Value $openWith 'YG-VPN.Windows.Node')) { throw 'Open With registration collision.' }
    $hadService = ServiceExists
    if ($hadService) {
        if (!$old) { throw 'YGVPN-TUN service name is in use.' }
        CheckService
    }
    $snapshot = @([string]$old, [string][int]$hadService)
    foreach ($path in $links) {
        $exists = IsPresent $path
        if (!$old -and $exists) { throw "Shortcut already exists: $path" }
        $snapshot += [string][int]$exists
    }
    if ($old) {
        CheckInventory
        # Older installations have no UI executable. Check an active UI before stopping TUN.
        if (IsPresent $desktop) { CheckUnlocked $desktop }
        if ($hadService) {
            # A tray-only user and the session-zero service share YG-VPN.exe.
            foreach ($proc in [Diagnostics.Process]::GetProcessesByName('YG-VPN')) {
                try {
                    if ($proc.SessionId -ne 0 -and $proc.MainModule.FileName -eq $app) { throw $busyMessage }
                } finally { $proc.Dispose() }
            }
            StopTunnel
        }
        foreach ($binary in @($app, "$root\assets\mihomo.exe", "$root\assets\wintun.dll")) {
            CheckUnlocked $binary
        }
    }
    [IO.File]::WriteAllLines("$work\before.txt", [string[]]$snapshot)
    Put $journal 'Pending' $work
    try {
        if ($Remove) { DropService }
        if ($old) { [IO.Directory]::Move($root, "$work\previous") }
        if ($Remove) {
            for ($i=0; $i -lt $links.Length; $i++) {
                if (OwnedLink $links[$i]) { [IO.File]::Move($links[$i], "$work\link$i.lnk") }
            }
            ClearRegistration
        } else {
            [IO.Directory]::Move("$work\payload", $root)
            EnsureService
            WriteRegistration ($InstallVersion.ToString())
            foreach ($path in $links) { MakeLink $path $work }
        }
        Forget $journal 'Pending'
    } catch {
        $original = $_.Exception.Message
        try { Restore $work } catch { throw "Rollback pending in $work. $original / $($_.Exception.Message)" }
        throw "$original The previous installation state was restored."
    }
}
function CopyBounded($source, $dest, [long]$limit) {
    $buffer = [byte[]]::new(65536)
    $clock = [Diagnostics.Stopwatch]::StartNew()
    [long]$total = 0
    while (($n = $source.Read($buffer, 0, $buffer.Length)) -gt 0) {
        $total += $n
        if ($total -gt $limit -or $clock.Elapsed.TotalMinutes -gt 10) { throw 'Release transfer exceeded its size or time limit.' }
        $dest.Write($buffer, 0, $n)
    }
    return $total
}
function DownloadZip([string]$objectName, $dest, [long]$limit) {
    $attempts = @(
        @{ Base = 'https://vpn.zelya.ai/api/v1/client/release/download/'; Direct = $true },
        @{ Base = 'https://vpn.zelya.ai/api/v1/client/release/download/'; Direct = $false },
        @{ Base = 'https://yg-vpn.juvymark1.workers.dev/api/v1/client/release/download/'; Direct = $true },
        @{ Base = 'https://yg-vpn.juvymark1.workers.dev/api/v1/client/release/download/'; Direct = $false }
    )
    for ($i = 0; $i -lt $attempts.Length; $i++) {
        if ($dest.CanSeek) {
            $dest.SetLength(0)
            $dest.Position = 0
        }
        $url = $attempts[$i].Base + $objectName
        if ($objectName -ceq 'YG-VPN-Windows-Channel.zip') { $url += '?check=' + [guid]::NewGuid().ToString('N') }
        $request = [Net.HttpWebRequest]::CreateHttp([uri]$url)
        if ($attempts[$i].Direct) { $request.Proxy = $null }
        $request.UserAgent = 'YG-VPN-Windows-Setup'
        $request.AllowAutoRedirect = $false
        $request.CachePolicy = [Net.Cache.RequestCachePolicy]::new([Net.Cache.RequestCacheLevel]::NoCacheNoStore)
        $request.Timeout = 30000
        $request.ReadWriteTimeout = 60000
        $wrote = $false
        $incomplete = $false
        try {
            $r = $request.GetResponse()
            try {
                if ([int]$r.StatusCode -ne 200 -or $r.ContentLength -gt $limit) { throw 'Unexpected release response.' }
                $wrote = $true
                $size = CopyBounded ($r.GetResponseStream()) $dest $limit
                if ($size -eq 0 -or ($r.ContentLength -ge 0 -and $r.ContentLength -ne $size)) {
                    $incomplete = $true
                } else {
                    return
                }
            } finally { $r.Dispose() }
        } catch {
            $err = $_.Exception
            while ($err -is [Management.Automation.MethodInvocationException] -and $null -ne $err.InnerException) {
                $err = $err.InnerException
            }
            $retryable = $false
            if ($err -is [Net.WebException]) {
                if ($err.Status -eq [Net.WebExceptionStatus]::ProtocolError -and $null -ne $err.Response) {
                    $err.Response.Dispose()
                } else {
                    $retryable = $true
                }
            } elseif ($err -is [IO.IOException] -or $err -is [Net.Sockets.SocketException]) {
                $retryable = $true
            }
            if ($retryable -and $i + 1 -lt $attempts.Length -and (!$wrote -or $dest.CanSeek)) {
                continue
            }
            if ($wrote -and $dest.CanSeek) {
                try { $dest.SetLength(0); $dest.Position = 0 } catch {}
            }
            throw
        }
        if ($incomplete) {
            if ($dest.CanSeek) {
                try { $dest.SetLength(0); $dest.Position = 0 } catch {}
            }
            if ($i + 1 -lt $attempts.Length -and $dest.CanSeek) { continue }
            throw 'Incomplete release response.'
        }
    }
}
function UnpackOne($zip, [string]$name, $dest, [long]$limit) {
    # Writer emits one ordinary ZIP32 file without a comment. Bound the central
    # directory before .NET allocates its collection of entries.
    if ($zip.Length -lt 22) { throw 'Truncated ZIP.' }
    $zip.Position = $zip.Length - 22
    $reader = [IO.BinaryReader]::new($zip,[Text.Encoding]::UTF8,$true)
    try {
        if ($reader.ReadUInt32() -ne 0x06054b50 -or $reader.ReadUInt32() -ne 0 -or
            $reader.ReadUInt16() -ne 1 -or $reader.ReadUInt16() -ne 1) { throw 'Invalid ZIP directory.' }
        $length = $reader.ReadUInt32()
        $offset = $reader.ReadUInt32()
        if ($length -gt 65535 -or ([long]$offset + $length) -ne $zip.Length - 22 -or $reader.ReadUInt16() -ne 0) {
            throw 'Unexpected ZIP layout.'
        }
    } finally { $reader.Dispose() }
    $zip.Position = 0
    $archive = [IO.Compression.ZipArchive]::new($zip,[IO.Compression.ZipArchiveMode]::Read,$true)
    try {
        if ($archive.Entries.Count -ne 1) { throw 'Expected one ZIP entry.' }
        $entry = $archive.Entries[0]
        if ($entry.FullName -cne $name -or $entry.Length -le 0 -or $entry.Length -gt $limit) { throw 'Unexpected ZIP member name or size.' }
        $stream = $entry.Open()
        try { $n = CopyBounded $stream $dest $entry.Length } finally { $stream.Dispose() }
        if ($n -ne $entry.Length) { throw 'Truncated ZIP member.' }
    } finally { $archive.Dispose() }
}
function ApplyRelease {
    if ($PSScriptRoot -ne $root -or (Value $arp 'YGOwner') -ne $owner -or (Value $arp 'InstallLocation') -ne $root) { throw 'Protected installation required.' }
    $current = [version](Value $arp 'DisplayVersion')
    if ($UpdateVersion -le $current -or $UpdateVersion.ToString() -notmatch '^\d{1,5}\.\d{1,5}\.\d{1,5}$') { throw 'Expected a newer Windows release.' }
    $arch = [IO.File]::ReadAllText("$root\architecture.txt").Trim()
    if ($arch -cnotin @('amd64','arm64')) { throw 'Invalid installed architecture.' }
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $null = [Reflection.Assembly]::Load('System.IO.Compression, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089')
    $channel = [IO.MemoryStream]::new()
    $json = [IO.MemoryStream]::new()
    try {
        DownloadZip 'YG-VPN-Windows-Channel.zip' $channel 131072
        UnpackOne $channel 'release.json' $json 65535
        Import-Module "$PSHOME\Modules\Microsoft.PowerShell.Utility\Microsoft.PowerShell.Utility.psd1"
        $release = ConvertFrom-Json -InputObject ([Text.UTF8Encoding]::new($false,$true).GetString($json.ToArray()))
    } finally { $json.Dispose(); $channel.Dispose() }
    if ($release.platform -cne 'windows' -or $release.version -isnot [string] -or $release.version -cne $UpdateVersion.ToString() -or
        $release.forceUpdate -isnot [bool] -or $release.notes -isnot [string]) { throw 'Windows channel changed or has invalid metadata.' }
    foreach ($cpu in @('amd64','arm64')) {
        $a = $release.assets.$cpu
        if (($a.size -isnot [int] -and $a.size -isnot [long]) -or $a.size -le 0 -or $a.size -gt 536870912 -or
            $a.sha256 -isnot [string] -or $a.sha256 -cnotmatch '\A[0-9a-fA-F]{64}\z') { throw 'Invalid channel asset size or SHA-256.' }
    }
    $asset = $release.assets.$arch
    $name = "YG-VPN-Windows-$arch-Setup.exe"
    $work = "$pf\YG VPN Update.$([guid]::NewGuid().ToString('N'))"
    if (IsPresent $work) { throw 'Update directory already exists.' }
    $null = [IO.Directory]::CreateDirectory($work)
    try {
        ProtectTree $work
        $target = "$work\$name"
        $zip = [IO.File]::Open("$work\asset.zip",'CreateNew','ReadWrite','None')
        try {
            DownloadZip "YG-VPN-Windows-v$UpdateVersion-$arch.zip" $zip ([long]$asset.size + 1048576)
            $f = [IO.File]::Open($target,'CreateNew','ReadWrite','None')
            try {
                UnpackOne $zip $name $f $asset.size
                if ($f.Length -ne $asset.size) { throw 'Setup size mismatch.' }
                $f.Position = 0
                $sha = [Security.Cryptography.SHA256]::Create()
                try { $hex = [BitConverter]::ToString($sha.ComputeHash($f)).Replace('-','') } finally { $sha.Dispose() }
                if ($hex -ine $asset.sha256) { throw 'Setup SHA-256 mismatch.' }
            } finally { $f.Dispose() }
        } finally { $zip.Dispose() }
        if ((Value $arp 'YGOwner') -ne $owner -or [version](Value $arp 'DisplayVersion') -ne $current) { throw 'Installation changed during download. Check for updates again.' }
        $si = [Diagnostics.ProcessStartInfo]::new($target)
        if ($Quiet) { $si.Arguments = '/S' }
        $si.WorkingDirectory = $work
        $si.UseShellExecute = $false
        $setup = [Diagnostics.Process]::Start($si)
        try {
            $setup.WaitForExit()
            if ($setup.ExitCode) { throw "Setup exited with code $($setup.ExitCode)." }
        } finally { $setup.Dispose() }
    } finally { DeleteTree $work }
}
function Run {
    if (![Environment]::Is64BitProcess) { throw 'Native 64-bit Windows PowerShell is required.' }
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        if (!$Remove -and !$UpdateVersion) { throw 'Administrator consent is required.' }
        # Elevate ONLY the fixed installed script. Never forward the caller's script path or arguments.
        $action = '-Remove'
        if ($UpdateVersion) { $action = '-UpdateVersion ' + $UpdateVersion.ToString() }
        $si = [Diagnostics.ProcessStartInfo]::new($psExe, ('-NoLogo -NoProfile -ExecutionPolicy Bypass -File "{0}\maintenance.ps1" {1}' -f $root,$action))
        if ($Quiet) { $si.Arguments += ' -Quiet' }
        $si.WorkingDirectory = $system
        $si.UseShellExecute = $true
        $si.Verb = 'runas'
        $p = [Diagnostics.Process]::Start($si)
        $p.WaitForExit()
        exit $p.ExitCode
    }
    if ($UpdateVersion) { ApplyRelease; return }
    $mutex = [Threading.Mutex]::new($false, 'Global\YG-VPN-Setup-ACF78AD1')
    $held = $false
    try {
        try { $held = $mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $held = $true }
        if (!$held) { throw 'Another YG VPN installation is active.' }
        $pending = Value $journal 'Pending'
        if ($pending) { Restore $pending; DeleteTree $pending }
        if ($Remove) {
            if ($PSScriptRoot -ne $root) { throw 'Uninstall must run from the protected installation.' }
            $work = "$pf\YG VPN Setup.$([guid]::NewGuid().ToString('N'))"
            $null = [IO.Directory]::CreateDirectory($work)
        } else {
            $work = [IO.Path]::GetDirectoryName($PSScriptRoot)
            WorkPath $work
            if ($PSScriptRoot -ne "$work\payload") { throw 'Unexpected installation input.' }
            ProtectTree $PSScriptRoot
        }
        try { ApplyChange $work } finally {
            if (!(Value $journal 'Pending')) { DeleteTree $work }
        }
    } finally {
        if ($held) { $mutex.ReleaseMutex() }
        $mutex.Dispose()
    }
}
try {
    [Environment]::CurrentDirectory = $system
    Import-Module "$PSHOME\Modules\Microsoft.PowerShell.Management\Microsoft.PowerShell.Management.psd1"
    Set-Location -LiteralPath $system
    Run
    exit 0
} catch {
    $msg = $_.Exception.Message
    [Console]::Error.WriteLine($msg)
    if (!$Quiet) {
        $null = [Reflection.Assembly]::Load('System.Windows.Forms, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089')
        $null = [Windows.Forms.MessageBox]::Show($msg, 'YG VPN Setup')
    }
    exit 1603
}
