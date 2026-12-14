#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Installer,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$InstallerSHA256,
    [ValidateNotNullOrEmpty()][string]$PreviousInstaller,
    [ValidatePattern('^[0-9a-fA-F]{64}$')][string]$PreviousInstallerSHA256,
    [switch]$DisposableVM,
    [switch]$TunService,
    [switch]$ProxyRecovery,
    [switch]$RequireOffline
)
$ErrorActionPreference = 'Stop'
function Require($condition, [string]$message) { if (!$condition) { throw $message } }
function WaitFor([scriptblock]$check, [string]$what, [int]$seconds = 25) {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    do {
        if (& $check) { return }
        Start-Sleep -Milliseconds 250
    } while ($clock.Elapsed.TotalSeconds -lt $seconds)
    throw "Timed out waiting for $what."
}
function Elevated([string]$exe, [string]$arguments) {
    $si = [Diagnostics.ProcessStartInfo]::new($exe,$arguments)
    $si.UseShellExecute = $true
    $si.Verb = 'runas'
    $si.WorkingDirectory = [Environment]::SystemDirectory
    $p = [Diagnostics.Process]::Start($si)
    try {
        Require ($p.WaitForExit(300000)) 'Installer/uninstaller timed out. Reset the disposable snapshot.'
        Require ($p.ExitCode -eq 0) "Installer/uninstaller exited with code $($p.ExitCode)."
    } finally { $p.Dispose() }
}
function InstallChecked($path, $expected) {
    $fullPath = (Get-Item -LiteralPath $path).FullName
    Require ([IO.Path]::GetFileName($fullPath) -ceq "YG-VPN-Windows-$arch-Setup.exe") 'Wrong installer filename for this guest.'
    # Hold the exact file open without write/delete sharing throughout UAC and setup.
    $locked = [IO.File]::Open($fullPath,'Open','Read','Read')
    try {
        $sha = [Security.Cryptography.SHA256]::Create()
        try { $hex = [BitConverter]::ToString($sha.ComputeHash($locked)).Replace('-','') } finally { $sha.Dispose() }
        Require ($hex -ieq $expected) 'Installer digest mismatch.'
        Elevated $fullPath '/S'
    } finally { $locked.Dispose() }
}
function LocalRequest($route, $body = $null) {
    $r = [Net.HttpWebRequest]::CreateHttp([uri]($script:base + $route))
    $r.Proxy = $null
    $r.AllowAutoRedirect = $false
    $r.Timeout = 30000
    $r.ReadWriteTimeout = 30000
    $r.Headers['Authorization'] = 'Bearer ' + $script:session.Token
    if ($null -ne $body) {
        $r.Method = 'POST'
        $r.ContentType = 'application/json'
        $bytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json $body -Compress -Depth 10))
        $r.ContentLength = $bytes.Length
        $stream = $r.GetRequestStream()
        try { $stream.Write($bytes,0,$bytes.Length) } finally { $stream.Dispose() }
    }
    $response = $r.GetResponse()
    try {
        Require ([int]$response.StatusCode -eq 200) "Unexpected HTTP response from $route."
        $reader = [IO.StreamReader]::new($response.GetResponseStream())
        try { return $reader.ReadToEnd() } finally { $reader.Dispose() }
    } finally { $response.Dispose() }
}
function Api($route, $body = $null) {
    return ConvertFrom-Json -InputObject (LocalRequest $route $body)
}
function Unseal($path) {
    $sealed = [IO.File]::ReadAllBytes($path)
    $bytes = [Security.Cryptography.ProtectedData]::Unprotect($sealed,$null,[Security.Cryptography.DataProtectionScope]::CurrentUser)
    try { return ConvertFrom-Json -InputObject ([Text.Encoding]::UTF8.GetString($bytes)) }
    finally { [Array]::Clear($bytes,0,$bytes.Length) }
}
function AppWindows([int]$processId, [string]$className) {
    $wnd = [IntPtr]::Zero
    while (($wnd = [YGAcceptance.Native]::FindWindowEx([IntPtr]::Zero,$wnd,$className,[IntPtr]::Zero)) -ne [IntPtr]::Zero) {
        [uint32]$ownerId = 0
        $null = [YGAcceptance.Native]::GetWindowThreadProcessId($wnd,[ref]$ownerId)
        if ($ownerId -eq $processId) { $wnd }
    }
}
function DesktopProcesses {
    Get-CimInstance Win32_Process -Filter "Name='yg-desktop.exe' AND SessionId=$sessionId" |
        Where-Object { $_.ExecutablePath -eq $desktop -or $_.ParentProcessId -eq $appProcess.Id }
}
function WaitForWindow {
    WaitFor {
        Require (!$appProcess.HasExited) 'Tray process exited before GPUI opened.'
        $children = @(DesktopProcesses)
        Require ($children.Count -le 1) 'Multiple GPUI processes in this session.'
        if (!$children.Count) { return $false }
        $child = $children[0]
        Require ($child.ParentProcessId -eq $appProcess.Id -and $child.ExecutablePath -eq $desktop) 'Wrong GPUI parent or executable.'
        Require ($child.CommandLine -and !$child.CommandLine.Contains($session.Token)) 'Missing GPUI command line or exposed session token.'
        if (!$script:uiProcess) {
            $script:uiProcess = Get-Process -Id $child.ProcessId
            $null = $script:uiProcess.Handle
        }
        Require (!$uiProcess.HasExited -and $uiProcess.Id -eq $child.ProcessId) 'Activation replaced the GPUI process.'
        $windows = @(AppWindows $child.ProcessId 'Zed::Window' | Where-Object { [YGAcceptance.Native]::IsWindowVisible($_) })
        Require ($windows.Count -le 1) 'Multiple visible GPUI windows.'
        if (!$windows.Count -or [YGAcceptance.Native]::IsIconic($windows[0])) { return $false }
        $uiProcess.Refresh()
        if ($uiProcess.MainWindowHandle -ne $windows[0] -or $uiProcess.MainWindowTitle -cnotmatch '^\u610F\u6784\u52A0\u901F$') { return $false }
        Require (!$script:uiWindow -or $script:uiWindow -eq $windows[0]) 'Activation replaced the original window.'
        $script:uiWindow = $windows[0]
        return @(AppWindows $appProcess.Id 'YG VPN Tray Window').Count -eq 1
    } 'one visible GPUI main window with the product title and its owning tray process'
}
function MinimizeWindow {
    Require ([YGAcceptance.Native]::ShowWindowAsync($uiWindow,6)) 'Could not request window minimization.'
    WaitFor { [YGAcceptance.Native]::IsIconic($uiWindow) } 'minimized GPUI window'
}
function WaitForWindowExit([switch]$UserClose) {
    Require ($uiProcess.WaitForExit(15000)) 'GPUI process survived window close or launcher exit.'
    if ($UserClose) { Require ($uiProcess.ExitCode -eq 0) 'GPUI failed while closing its window.' }
    WaitFor { @(DesktopProcesses).Count -eq 0 } 'no orphaned or respawned GPUI process'
    $uiProcess.Dispose()
    $script:uiProcess = $null
    $script:uiWindow = $null
}
function StartLauncher([string]$arguments = '') {
    $si = [Diagnostics.ProcessStartInfo]::new($app,$arguments)
    $si.WorkingDirectory = $root
    $si.UseShellExecute = $false
    return [Diagnostics.Process]::Start($si)
}
function Launch {
    $old = $script:session
    $script:appProcess = StartLauncher
    WaitFor {
        Require (!$script:appProcess.HasExited) 'Desktop exited during launch.'
        try {
            $v = Unseal "$cache\window.dpapi"
        } catch { return $false }
        if ($old -and $old.Token -eq $v.Token) { return $false }
        Require ($v.Host -cmatch '^127\.0\.0\.1:([1-9][0-9]{0,4})$' -and $v.Token -cmatch '^[0-9a-f]{64}$') 'Unexpected DPAPI session.'
        $script:session = $v
        $script:base = 'http://' + $v.Host
        try { $null = Api '/api/state'; return $true } catch { return $false }
    } 'fresh current-user DPAPI session and authenticated desktop API'
    WaitForWindow
}
function LaunchAgain([string]$arguments = '') {
    $second = StartLauncher $arguments
    try { Require ($second.WaitForExit(30000) -and $second.ExitCode -eq 0) 'Second launcher failed to hand off and exit.' }
    finally { $second.Dispose() }
    WaitForWindow
    $current = Unseal "$cache\window.dpapi"
    Require ($current.Host -ceq $session.Host -and $current.Token -ceq $session.Token) 'Second launcher replaced the session.'
    $null = Api '/api/state'
}
function NewListener {
    $l = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
    $l.Start()
    return $l
}
function AcceptOne($listener) {
    $task = $listener.AcceptTcpClientAsync()
    Require ($task.Wait(10000)) 'No connection reached the loopback fixture.'
    $client = $task.Result
    $client.ReceiveTimeout = 10000
    $client.SendTimeout = 10000
    return $client
}
function WriteWire($socket, [string]$data) {
    $b = [Text.Encoding]::ASCII.GetBytes($data)
    $socket.GetStream().Write($b,0,$b.Length)
}
function Headers($socket) {
    $text = [Text.StringBuilder]::new()
    $stream = $socket.GetStream()
    while ($text.Length -lt 16384) {
        $b = $stream.ReadByte()
        Require ($b -ge 0) 'Premature EOF in HTTP headers.'
        $null = $text.Append([char]$b)
        if ($b -eq 10 -and $text.ToString().EndsWith("`r`n`r`n")) { return $text.ToString() }
    }
    throw 'Oversized HTTP headers.'
}
function ProbeProxy($port, $node, $origin) {
    $authority = "127.0.0.1:$($origin.LocalEndpoint.Port)"
    $path = '/' + [guid]::NewGuid().ToString('N')
    $answer = 'origin-' + [guid]::NewGuid().ToString('N')
    $sockets = [Collections.Generic.List[Net.Sockets.TcpClient]]::new()
    try {
        $front = [Net.Sockets.TcpClient]::new()
        $sockets.Add($front)
        $front.Connect([Net.IPAddress]::Loopback,$port)
        $front.ReceiveTimeout = 10000
        WriteWire $front "GET http://$authority$path HTTP/1.1`r`nHost: $authority`r`nConnection: close`r`n`r`n"
        # The engine can probe latency immediately after connect. Reject those
        # requests locally and serve only the reserved origin authority.
        $timer = [Diagnostics.Stopwatch]::StartNew()
        do {
            Require ($timer.Elapsed.TotalSeconds -lt 20) 'No matching fixture CONNECT.'
            $up = AcceptOne $node
            $sockets.Add($up)
            $header = Headers $up
            if ($header.StartsWith("CONNECT $authority HTTP/1.1`r`n")) { break }
            try { WriteWire $up "HTTP/1.1 502 Offline fixture`r`nContent-Length: 0`r`nConnection: close`r`n`r`n" } finally { $up.Close() }
        } while ($true)
        WriteWire $up "HTTP/1.1 200 Connection established`r`n`r`n"
        $request = Headers $up
        Require ($request.StartsWith("GET $path HTTP/1.1`r`n")) 'Missing GET in the upstream tunnel.'
        # The dummy proxy can forward to this one pre-bound loopback socket only.
        $back = [Net.Sockets.TcpClient]::new()
        $sockets.Add($back)
        $back.ReceiveTimeout = 10000
        $back.Connect([Net.IPAddress]::Loopback,$origin.LocalEndpoint.Port)
        WriteWire $back $request
        $server = AcceptOne $origin
        $sockets.Add($server)
        Require ((Headers $server) -ceq $request) 'Origin did not receive the tunneled request.'
        WriteWire $server "HTTP/1.1 200 OK`r`nContent-Length: $($answer.Length)`r`nConnection: close`r`n`r`n$answer"
        $server.Close()
        $back.GetStream().CopyTo($up.GetStream())
        $up.Close()
        $reader = [IO.StreamReader]::new($front.GetStream())
        try { $reply = $reader.ReadToEnd() } finally { $reader.Dispose() }
        Require ($reply.StartsWith('HTTP/1.1 200') -and $reply.EndsWith($answer)) 'Origin response did not return through Mihomo.'
    } finally { foreach ($s in $sockets) { $s.Dispose() } }
}
function ProxySnapshot {
    $k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Software\Microsoft\Windows\CurrentVersion\Internet Settings')
    try {
        return (@([int]$k.GetValue('ProxyEnable',0), [string]$k.GetValue('ProxyServer',''), [string]$k.GetValue('AutoConfigURL','')) -join '|')
    } finally { $k.Dispose() }
}
function Receipt {
    return [Microsoft.Win32.Registry]::GetValue('HKEY_CURRENT_USER\Software\YG VPN\Desktop','ProxyReceiptV1',$null)
}
function AssertStopped($port) {
    $s = Api '/api/state'
    Require (!$s.connected) 'Engine still reports connected.'
    WaitFor { @(Get-NetTCPConnection -State Listen -ErrorAction Stop | Where-Object LocalPort -eq $port).Count -eq 0 } 'released proxy port'
}
function PEArch($path) {
    $stream = [IO.File]::OpenRead($path)
    $reader = [IO.BinaryReader]::new($stream)
    try {
        Require ($reader.ReadUInt16() -eq 0x5a4d) 'Missing DOS header.'
        $stream.Position = 60
        $offset = $reader.ReadUInt32()
        $stream.Position = $offset
        Require ($reader.ReadUInt32() -eq 0x4550) 'Missing PE header.'
        return $reader.ReadUInt16()
    } finally { $reader.Dispose() }
}

Require ($DisposableVM -and $env:OS -eq 'Windows_NT') 'Pass -DisposableVM inside a disposable Windows guest.'
Require ($PSVersionTable.PSEdition -eq 'Desktop' -and $PSVersionTable.PSVersion.Major -eq 5 -and [Environment]::Is64BitProcess) 'Use the native 64-bit Windows PowerShell 5.1 console.'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
Require (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) 'Use a normal, non-elevated interactive desktop.'
if ($RequireOffline) {
    $active = @([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | Where-Object {
        $_.OperationalStatus -eq 'Up' -and $_.NetworkInterfaceType -ne 'Loopback'
    })
    Require ($active.Count -eq 0) 'Offline mode requires a guest with its network adapters disconnected.'
}
$cpu = (Get-CimInstance Win32_Processor | Select-Object -First 1).Architecture
Require ($cpu -in @(9,12)) 'Requires native AMD64 or ARM64 Windows.'
$arch = if ($cpu -eq 9) { 'amd64' } else { 'arm64' }
Require ($env:PROCESSOR_ARCHITECTURE -ieq $arch) 'Start native PowerShell, outside CPU emulation.'
$expectedMachine = if ($cpu -eq 9) { 0x8664 } else { 0xaa64 }
Require ([bool]$PreviousInstaller -eq [bool]$PreviousInstallerSHA256) 'Provide both the previous installer and its trusted SHA-256.'
$root = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'YG VPN'
$app = "$root\YG-VPN.exe"
$desktop = "$root\yg-desktop.exe"
$sessionId = (Get-Process -Id $PID).SessionId
$cache = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'YG VPN'
Require ($cache -eq "$env:LOCALAPPDATA\YG VPN") 'Unexpected user cache path.'
$arp = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\YG-VPN.Windows'
$svc = 'HKLM:\SYSTEM\CurrentControlSet\Services\YGVPN-TUN'
$progID = 'HKLM:\SOFTWARE\Classes\YG-VPN.Windows.Node'
$links = @("$([Environment]::GetFolderPath('CommonPrograms'))\YG VPN.lnk","$([Environment]::GetFolderPath('CommonDesktopDirectory'))\YG VPN.lnk")
foreach ($item in @($root,$cache,$arp,$svc,$progID,'HKCU:\Software\YG VPN','HKLM:\SOFTWARE\YG VPN\WindowsSetup') + $links) {
    Require (!(Test-Path -LiteralPath $item)) "Fresh snapshot required. Existing item: $item"
}
$beforeProxy = ProxySnapshot
Require ($beforeProxy -eq '0||') 'Use a fresh user without a configured proxy or PAC.'
$beforeDefault = [Microsoft.Win32.Registry]::GetValue('HKEY_CLASSES_ROOT\.ygnode','',$null)
$psExe = "$([Environment]::SystemDirectory)\WindowsPowerShell\v1.0\powershell.exe"
$removeArgs = '-NoLogo -NoProfile -ExecutionPolicy Bypass -File "{0}\maintenance.ps1" -Remove -Quiet' -f $root
$owner = '{ACF78AD1-E03E-473F-9CD4-B177D59DF27B}'
Add-Type -AssemblyName System.Security
Add-Type -Namespace YGAcceptance -Name Native -MemberDefinition @'
[DllImport("user32.dll", CharSet = CharSet.Unicode)]
public static extern IntPtr FindWindowEx(IntPtr parent, IntPtr after, string className, IntPtr title);
[DllImport("user32.dll")]
public static extern uint GetWindowThreadProcessId(IntPtr window, out uint processId);
[DllImport("user32.dll")]
public static extern bool IsWindowVisible(IntPtr window);
[DllImport("user32.dll")]
public static extern bool IsIconic(IntPtr window);
[DllImport("user32.dll")]
public static extern bool ShowWindowAsync(IntPtr window, int command);
'@
$fixture = "$env:TEMP\YGVPN-QA-$([guid]::NewGuid().ToString('N'))"
$node = $null
$origin = $null
$session = $null
$appProcess = $null
$uiProcess = $null
$uiWindow = $null
$installed = $false
try {
    if ($PreviousInstaller) {
        InstallChecked $PreviousInstaller $PreviousInstallerSHA256
        $installed = $true
        $previous = Get-ItemProperty -LiteralPath $arp
        Require ($previous.YGOwner -eq $owner -and $previous.InstallLocation -eq $root -and
                 [IO.File]::Exists($app) -and !(Test-Path -LiteralPath $desktop)) 'Expected an owned pre-GPUI installation.'
    }
    InstallChecked $Installer $InstallerSHA256
    $installed = $true
    $record = Get-ItemProperty -LiteralPath $arp
    Require ($record.YGOwner -eq $owner -and $record.InstallLocation -eq $root -and
             $record.QuietUninstallString -ceq ('"{0}" {1}' -f $psExe,$removeArgs)) 'Unexpected uninstall registration.'
    if ($PreviousInstaller) {
        Require ([version]$record.DisplayVersion -gt [version]$previous.DisplayVersion) 'Upgrade did not advance the installed version.'
        Write-Output "PASS $arch in-place upgrade from $($previous.DisplayVersion) to $($record.DisplayVersion)"
    }
    $service = Get-ItemProperty -LiteralPath $svc
    Require ($service.ImagePath -ceq ('"{0}" --tun-service' -f $app) -and $service.Start -eq 3 -and
             $service.Type -eq 16 -and $service.ObjectName -eq 'LocalSystem') 'Unexpected TUN service configuration.'
    Require ((Get-Service YGVPN-TUN).Status -eq 'Stopped') 'TUN should start on demand.'
    foreach ($p in @($app,$desktop,"$root\assets\mihomo.exe","$root\assets\wintun.dll")) { Require ((PEArch $p) -eq $expectedMachine) "Payload architecture mismatch: $p" }
    $inventory = [IO.File]::ReadAllLines("$root\installed-files.txt")
    Require ('yg-desktop.exe' -cin $inventory -and 'assets/licenses/Rust.txt' -cin $inventory) 'GPUI payload missing from inventory.'
    $rust = [IO.File]::ReadAllText("$root\assets\licenses\Rust.txt")
    $uiHash = (Get-FileHash -LiteralPath $desktop -Algorithm SHA256).Hash.ToLowerInvariant()
    Require ($rust.StartsWith("yg-desktop.exe SHA-256: $uiHash" + [char]10) -and
             $rust.Contains('gpui-pre-windows ') -and $rust.Contains('LICENSE-LUCIDE')) 'GPUI digest or Rust notices mismatch.'
    $shell = New-Object -ComObject WScript.Shell
    foreach ($lnk in $links) {
        Require ([IO.File]::Exists($lnk) -and $shell.CreateShortcut($lnk).TargetPath -eq $app) 'Missing or incorrect application shortcut.'
    }
    $openCommand = [Microsoft.Win32.Registry]::GetValue('HKEY_CLASSES_ROOT\YG-VPN.Windows.Node\shell\open\command','',$null)
    Require ($openCommand -ceq ('"{0}" "%1"' -f $app)) 'Open With command mismatch.'
    $openKey = [Microsoft.Win32.Registry]::ClassesRoot.OpenSubKey('.ygnode\OpenWithProgids')
    try { Require ($openKey -and 'YG-VPN.Windows.Node' -in $openKey.GetValueNames()) 'Open With registration is missing.' } finally { if ($openKey) { $openKey.Dispose() } }
    Require ([Microsoft.Win32.Registry]::GetValue('HKEY_CLASSES_ROOT\.ygnode','',$null) -eq $beforeDefault) 'Default file association changed.'
    foreach ($file in @("$root\maintenance.ps1",$PSCommandPath)) {
        $tokens = $null; $errors = $null
        $null = [Management.Automation.Language.Parser]::ParseFile($file,[ref]$tokens,[ref]$errors)
        Require ($errors.Count -eq 0) "PowerShell 5.1 parser rejected $file."
    }
    Write-Output "PASS $arch install, service, shortcuts and PS 5.1 parse"
    Launch
    $initial = Api '/api/state'
    Require (@($initial.sources).Count -eq 0 -and !$initial.connected -and $initial.version -eq $record.DisplayVersion) 'Expected an empty, disconnected first launch.'
    MinimizeWindow
    LaunchAgain
    Require ($uiProcess.CloseMainWindow()) 'Could not close the GPUI window.'
    WaitForWindowExit -UserClose
    Require (!$appProcess.HasExited -and @(AppWindows $appProcess.Id 'YG VPN Tray Window').Count -eq 1) 'Window close also closed the tray.'
    $null = Api '/api/state'
    LaunchAgain
    Write-Output 'PASS native GPUI, restore, close to tray and reopen in the same DPAPI session'
    $node = NewListener
    $origin = NewListener
    $reservation = NewListener
    $port = $reservation.LocalEndpoint.Port
    $reservation.Stop()
    $null = [IO.Directory]::CreateDirectory($fixture)
    $profile = "$fixture\Offline-QA.yaml"
    [IO.File]::WriteAllText($profile,"proxies:`n  - name: Offline-QA`n    type: http`n    server: 127.0.0.1`n    port: $($node.LocalEndpoint.Port)`n")
    LaunchAgain ('"{0}"' -f $profile)
    $library = Unseal "$cache\library.dpapi"
    Require ($library.entries.Count -eq 1 -and $library.entries[0].name -eq 'Offline-QA' -and $library.selected -eq $library.entries[0].id) 'Imported node missing from DPAPI-protected library.'
    $null = Api '/api/preferences' @{autoReconnect=$false;connectOnLaunch=$false;autoSyncOnLaunch=$false}
    $null = Api '/api/settings' @{mode='global';mixedPort=$port;systemProxyEnabled=$false;tunEnabled=$false;aiAppsViaVPN=$false}
    $null = Api '/api/connect' @{}
    $state = Api '/api/state'
    Require ($state.connected -and $state.traffic.mixedPort -eq $port -and !$state.traffic.tun -and !$state.traffic.systemProxy) 'Unexpected proxy session state.'
    ProbeProxy $port $node $origin
    $null = Api '/api/disconnect' @{}
    AssertStopped $port
    Write-Output 'PASS loopback client -> Mihomo -> dummy HTTP proxy -> loopback origin; listener released'
    if ($ProxyRecovery) {
        MinimizeWindow
        $null = Api '/api/connect' @{}
        $null = Api '/api/settings' @{systemProxyEnabled=$true}
        Require ((ProxySnapshot) -eq "1|127.0.0.1:${port}|" -and $null -ne (Receipt)) 'WinINet proxy or durable receipt is missing.'
        # Only this process handle, obtained from our own launch in the fresh guest.
        $appProcess.Kill()
        Require ($appProcess.WaitForExit(10000)) 'Desktop did not terminate in recovery exercise.'
        WaitFor { (ProxySnapshot) -eq $beforeProxy -and $null -eq (Receipt) } 'watchdog recovery before relaunch' 20
        WaitForWindowExit
        $appProcess.Dispose()
        Launch
        Require ((ProxySnapshot) -eq $beforeProxy -and $null -eq (Receipt)) 'Relaunch did not restore the previous proxy.'
        AssertStopped $port
        Write-Output 'PASS opt-in HKCU proxy crash recovery'
    }
    if ($TunService) {
        $null = Api '/api/elevate' @{}
        WaitFor { (Get-Service YGVPN-TUN).Status -eq 'Running' } 'UAC-authorized TUN service'
        Write-Output 'PASS opt-in service preflight and SCM startup'
    }
    $null = Api '/api/quit' @{}
    Require ($appProcess.WaitForExit(20000) -and $appProcess.ExitCode -eq 0) 'Desktop did not quit cleanly.'
    WaitForWindowExit
    Require (@(AppWindows $appProcess.Id 'YG VPN Tray Window').Count -eq 0) 'Tray window survived launcher exit.'
    Require (!(Test-Path "$cache\window.dpapi") -and (ProxySnapshot) -eq $beforeProxy -and $null -eq (Receipt)) 'Live session or proxy state survived clean shutdown.'
    if ($TunService) { WaitFor { (Get-Service YGVPN-TUN).Status -eq 'Stopped' } 'TUN service exit with its desktop' 70 }
    Write-Output 'PASS clean desktop shutdown'
} finally {
    if ($node) { $node.Stop() }
    if ($origin) { $origin.Stop() }
    if ($appProcess -and !$appProcess.HasExited -and $session) {
        try { $null = Api '/api/disconnect' @{}; $null = Api '/api/quit' @{}; $null = $appProcess.WaitForExit(15000) } catch { Write-Warning 'Desktop cleanup incomplete; reset the disposable snapshot.' }
    }
    $busy = ($uiProcess -and !$uiProcess.HasExited) -or ($appProcess -and !$appProcess.HasExited)
    if ($uiProcess) { $uiProcess.Dispose() }
    if ($appProcess) { $appProcess.Dispose() }
    if ($busy) { Write-Warning 'Processes still active. Reset this disposable VM instead of forcing removal.' }
    elseif ($installed -and (Test-Path $arp) -and (Get-ItemProperty -LiteralPath $arp).YGOwner -eq $owner) { Elevated $psExe $removeArgs }
    if ([IO.Directory]::Exists($fixture)) { [IO.Directory]::Delete($fixture, $true) }
}
WaitFor { !(Test-Path -LiteralPath $svc) } 'SCM service deletion'
foreach ($item in @($root,$arp,$svc,$progID) + $links) { Require (!(Test-Path -LiteralPath $item)) "Uninstall left $item." }
Require ([Microsoft.Win32.Registry]::GetValue('HKEY_CLASSES_ROOT\.ygnode','',$null) -eq $beforeDefault) 'Uninstall changed the original file association.'
Write-Output "PASS $arch uninstall, SCM and shortcut cleanup. Reset the guest before another run."
