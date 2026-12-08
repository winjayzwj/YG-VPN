#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Installer,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$InstallerSHA256,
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
function Launch {
    $old = $script:session
    $script:appProcess = Start-Process -FilePath $app -WorkingDirectory $root -PassThru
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
$installerPath = (Get-Item -LiteralPath $Installer).FullName
Require ([IO.Path]::GetFileName($installerPath) -ceq "YG-VPN-Windows-$arch-Setup.exe") 'Wrong installer filename for this guest.'
$root = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'YG VPN'
$app = "$root\YG-VPN.exe"
$cache = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'YG VPN'
Require ($cache -eq "$env:LOCALAPPDATA\YG VPN") 'Unexpected user cache path.'
$arp = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\YG-VPN.Windows'
$svc = 'HKLM:\SYSTEM\CurrentControlSet\Services\YGVPN-TUN'
$progID = 'HKLM:\SOFTWARE\Classes\YG-VPN.Windows.Node'
$links = @("$([Environment]::GetFolderPath('CommonPrograms'))\YG VPN.lnk","$([Environment]::GetFolderPath('CommonDesktopDirectory'))\YG VPN.lnk")
foreach ($item in @($root,$cache,$arp,$svc,$progID,'HKCU:\Software\YG VPN','HKLM:\SOFTWARE\YG VPN\WindowsSetup') + $links) {
    Require (!(Test-Path -LiteralPath $item)) "Fresh snapshot required. Existing item: $item"
}
$edgePaths = @("$([Environment]::GetFolderPath('ProgramFilesX86'))\Microsoft\Edge\Application\msedge.exe","$([Environment]::GetFolderPath('ProgramFiles'))\Microsoft\Edge\Application\msedge.exe")
Require (@($edgePaths | Where-Object { [IO.File]::Exists($_) }).Count -gt 0) 'Machine-installed Edge is required for standalone shell acceptance.'
$beforeProxy = ProxySnapshot
Require ($beforeProxy -eq '0||') 'Use a fresh user without a configured proxy or PAC.'
$beforeDefault = [Microsoft.Win32.Registry]::GetValue('HKEY_CLASSES_ROOT\.ygnode','',$null)
$psExe = "$([Environment]::SystemDirectory)\WindowsPowerShell\v1.0\powershell.exe"
$removeArgs = '-NoLogo -NoProfile -ExecutionPolicy Bypass -File "{0}\maintenance.ps1" -Remove -Quiet' -f $root
$owner = '{ACF78AD1-E03E-473F-9CD4-B177D59DF27B}'
Add-Type -AssemblyName System.Security
$fixture = "$env:TEMP\YGVPN-QA-$([guid]::NewGuid().ToString('N'))"
$node = $null
$origin = $null
$session = $null
$appProcess = $null
$installed = $false
try {
    # Hold the exact file open without write/delete sharing throughout UAC and setup.
    $locked = [IO.File]::Open($installerPath,'Open','Read','Read')
    try {
        $sha = [Security.Cryptography.SHA256]::Create()
        try { $hex = [BitConverter]::ToString($sha.ComputeHash($locked)).Replace('-','') } finally { $sha.Dispose() }
        Require ($hex -ieq $InstallerSHA256) 'Installer digest mismatch.'
        Elevated $installerPath '/S'
    } finally { $locked.Dispose() }
    $installed = $true
    $record = Get-ItemProperty -LiteralPath $arp
    Require ($record.YGOwner -eq $owner -and $record.InstallLocation -eq $root -and
             $record.QuietUninstallString -ceq ('"{0}" {1}' -f $psExe,$removeArgs)) 'Unexpected uninstall registration.'
    $service = Get-ItemProperty -LiteralPath $svc
    Require ($service.ImagePath -ceq ('"{0}" --tun-service' -f $app) -and $service.Start -eq 3 -and
             $service.Type -eq 16 -and $service.ObjectName -eq 'LocalSystem') 'Unexpected TUN service configuration.'
    Require ((Get-Service YGVPN-TUN).Status -eq 'Stopped') 'TUN should start on demand.'
    foreach ($p in @($app,"$root\assets\mihomo.exe","$root\assets\wintun.dll")) { Require ((PEArch $p) -eq $expectedMachine) 'Payload architecture mismatch.' }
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
    # Match "<title>\u610F\u6784\u52A0\u901F" via regex Unicode escapes so UTF-8 without BOM works under any PS 5.1 ANSI code page.
    Require ((LocalRequest '/') -match '<title>\u610F\u6784\u52A0\u901F') 'Installed desktop shell HTML is missing.'
    WaitFor {
        foreach ($proc in @(Get-CimInstance Win32_Process -Filter "Name='msedge.exe' AND ParentProcessId=$($appProcess.Id)")) {
            if ($proc.ExecutablePath -in $edgePaths -and $proc.CommandLine.Contains("--user-data-dir=$cache\Window") -and
                $proc.CommandLine.Contains("--app=$base/open#") -and (Get-Process -Id $proc.ProcessId).MainWindowHandle -ne 0) { return $true }
        }
        return $false
    } 'visible standalone Edge app window'
    Write-Output 'PASS standalone shell and per-user DPAPI session'
    $node = NewListener
    $origin = NewListener
    $reservation = NewListener
    $port = $reservation.LocalEndpoint.Port
    $reservation.Stop()
    $null = [IO.Directory]::CreateDirectory($fixture)
    $profile = "$fixture\Offline-QA.yaml"
    [IO.File]::WriteAllText($profile,"proxies:`n  - name: Offline-QA`n    type: http`n    server: 127.0.0.1`n    port: $($node.LocalEndpoint.Port)`n")
    $second = Start-Process -FilePath $app -ArgumentList ('"{0}"' -f $profile) -WorkingDirectory $root -PassThru
    try { Require ($second.WaitForExit(30000) -and $second.ExitCode -eq 0) 'File import through the second launcher failed.' } finally { $second.Dispose() }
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
        $null = Api '/api/settings' @{systemProxyEnabled=$true}
        $null = Api '/api/connect' @{}
        Require ((ProxySnapshot) -eq "1|127.0.0.1:${port}|" -and $null -ne (Receipt)) 'WinINet proxy or durable receipt is missing.'
        # Only this process handle, obtained from our own launch in the fresh guest.
        $appProcess.Kill()
        Require ($appProcess.WaitForExit(10000)) 'Desktop did not terminate in recovery exercise.'
        $appProcess.Dispose()
        WaitFor { (ProxySnapshot) -eq $beforeProxy -and $null -eq (Receipt) } 'watchdog recovery before relaunch' 20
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
    Require (!(Test-Path "$cache\window.dpapi") -and (ProxySnapshot) -eq $beforeProxy -and $null -eq (Receipt)) 'Live session or proxy state survived clean shutdown.'
    if ($TunService) { WaitFor { (Get-Service YGVPN-TUN).Status -eq 'Stopped' } 'TUN service exit with its desktop' 70 }
    Write-Output 'PASS clean desktop shutdown'
} finally {
    if ($node) { $node.Stop() }
    if ($origin) { $origin.Stop() }
    if ($appProcess -and !$appProcess.HasExited -and $session) {
        try { $null = Api '/api/disconnect' @{}; $null = Api '/api/quit' @{}; $null = $appProcess.WaitForExit(15000) } catch { Write-Warning 'Desktop cleanup incomplete; reset the disposable snapshot.' }
    }
    if ($appProcess) { $appProcess.Dispose() }
    if ($installed -and (Test-Path $arp) -and (Get-ItemProperty -LiteralPath $arp).YGOwner -eq $owner) { Elevated $psExe $removeArgs }
    if ([IO.File]::Exists("$fixture\Offline-QA.yaml")) { [IO.File]::Delete("$fixture\Offline-QA.yaml"); [IO.Directory]::Delete($fixture) }
}
foreach ($item in @($root,$arp,$svc,$progID) + $links) { Require (!(Test-Path -LiteralPath $item)) "Uninstall left $item." }
Require ([Microsoft.Win32.Registry]::GetValue('HKEY_CLASSES_ROOT\.ygnode','',$null) -eq $beforeDefault) 'Uninstall changed the original file association.'
Write-Output "PASS $arch uninstall, SCM and shortcut cleanup. Reset the guest before another run."
