[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = 'SilentlyContinue'
$result = [ordered]@{ devices = @(); error = $null }

# Local IPv4 interfaces: up, non-virtual, non-loopback, non-APIPA (pure .NET, fast).
$localAddresses = @()
$gatewayIps = New-Object 'System.Collections.Generic.HashSet[string]'
try {
    $virtualPattern = '(?i)virtual|vmware|vbox|hyper-v|vethernet|pseudo|loopback|tunnel|bluetooth|tap-|wintun|wireguard|tailscale|zerotier|docker|wsl|vpn|npcap|wan miniport'
    foreach ($nic in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        if ($nic.OperationalStatus -ne [System.Net.NetworkInformation.OperationalStatus]::Up) { continue }
        if ($nic.NetworkInterfaceType -eq [System.Net.NetworkInformation.NetworkInterfaceType]::Loopback) { continue }
        if ([string]$nic.Description -match $virtualPattern -or [string]$nic.Name -match $virtualPattern) { continue }
        $props = $nic.GetIPProperties()
        foreach ($gw in $props.GatewayAddresses) {
            if ($null -ne $gw.Address -and $gw.Address.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork -and [string]$gw.Address -ne '0.0.0.0') {
                [void]$gatewayIps.Add([string]$gw.Address)
            }
        }
        $mac = ([string]$nic.GetPhysicalAddress()).ToUpper()
        if ($mac.Length -eq 12) { $mac = ($mac -replace '(.{2})', '$1-').TrimEnd('-') }
        foreach ($uni in $props.UnicastAddresses) {
            if ($uni.Address.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) { continue }
            $ip = [string]$uni.Address
            if ($ip -like '127.*' -or $ip -like '169.254.*') { continue }
            $localAddresses += [pscustomobject]@{ IPAddress = $ip; Mac = $mac }
        }
    }
} catch { $result.error = $_.Exception.Message }

if ($localAddresses.Count -eq 0) {
    if (-not $result.error) { $result.error = 'No active IPv4 network interface.' }
    $result | ConvertTo-Json -Depth 5 -Compress
    exit
}

# Scan /24 blocks around each local IPv4 address.
$targets = New-Object 'System.Collections.Generic.List[string]'
$prefixSet = New-Object 'System.Collections.Generic.HashSet[string]'
$localIpSet = New-Object 'System.Collections.Generic.HashSet[string]'
foreach ($addr in $localAddresses) {
    $ip = [string]$addr.IPAddress
    [void]$localIpSet.Add($ip)
    $octets = $ip.Split('.')
    if ($octets.Count -ne 4) { continue }
    $network = "$($octets[0]).$($octets[1]).$($octets[2])"
    if (-not $prefixSet.Add($network)) { continue }
    for ($n = 1; $n -le 254; $n++) { $targets.Add("$network.$n") | Out-Null }
}

# ARP sweep: send a tiny UDP datagram to each target to force ARP resolution.
$arpUdp = New-Object System.Net.Sockets.UdpClient
try {
    $probe = [byte[]]@(0)
    foreach ($ip in $targets) {
        try { [void]$arpUdp.Send($probe, 1, $ip, 33434) } catch { }
    }
} catch { } finally { try { $arpUdp.Close() } catch { } }
Start-Sleep -Milliseconds 1200

# ARP / neighbor table (IP -> MAC).
$neighbors = @{}
try {
    foreach ($n in @(Get-NetNeighbor -AddressFamily IPv4 -ErrorAction Stop)) {
        $mac = ([string]$n.LinkLayerAddress).ToUpper().Replace(':','-')
        if ($mac -match '^([0-9A-F]{2}-){5}[0-9A-F]{2}$' -and $mac -ne 'FF-FF-FF-FF-FF-FF' -and $mac -ne '00-00-00-00-00-00') {
            $neighbors[[string]$n.IPAddress] = $mac
        }
    }
} catch { }
if ($neighbors.Count -eq 0) {
    foreach ($line in @(arp -a)) {
        $m = [regex]::Match([string]$line, '^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})\s+')
        if ($m.Success) {
            $mac = $m.Groups[2].Value.ToUpper().Replace(':','-')
            if ($mac -ne 'FF-FF-FF-FF-FF-FF' -and $mac -ne '00-00-00-00-00-00') { $neighbors[$m.Groups[1].Value] = $mac }
        }
    }
}

# mDNS discovery (unicast responses via QU bit) to learn names and device types.
function Read-DnsName {
    param([byte[]]$Packet, [int]$Start)
    $labels = New-Object 'System.Collections.Generic.List[string]'
    $pos = $Start
    $next = $Start
    $jumped = $false
    $guard = 0
    while ($pos -ge 0 -and $pos -lt $Packet.Length -and $guard -lt 128) {
        $guard++
        $len = [int]$Packet[$pos]
        if ($len -eq 0) {
            $pos++
            if (-not $jumped) { $next = $pos }
            break
        }
        if (($len -band 0xC0) -eq 0xC0) {
            if ($pos + 1 -ge $Packet.Length) { break }
            $pointer = (($len -band 0x3F) -shl 8) -bor [int]$Packet[$pos + 1]
            if (-not $jumped) { $next = $pos + 2; $jumped = $true }
            $pos = $pointer
            continue
        }
        $pos++
        if ($pos + $len -gt $Packet.Length) { break }
        $labels.Add([System.Text.Encoding]::UTF8.GetString($Packet, $pos, $len))
        $pos += $len
    }
    return [pscustomobject]@{ name = ($labels -join '.'); next = $next }
}

function Add-MdnsPacket {
    param([byte[]]$Packet, [hashtable]$State)
    if ($Packet.Length -lt 12) { return }
    $qd = ([int]$Packet[4] * 256) + [int]$Packet[5]
    $an = ([int]$Packet[6] * 256) + [int]$Packet[7]
    $ns = ([int]$Packet[8] * 256) + [int]$Packet[9]
    $ar = ([int]$Packet[10] * 256) + [int]$Packet[11]
    $pos = 12
    for ($i = 0; $i -lt $qd; $i++) {
        $r = Read-DnsName $Packet $pos
        $pos = $r.next + 4
        if ($pos -gt $Packet.Length) { return }
    }
    $records = $an + $ns + $ar
    for ($i = 0; $i -lt $records; $i++) {
        $r = Read-DnsName $Packet $pos
        $pos = $r.next
        if ($pos + 10 -gt $Packet.Length) { break }
        $type = ([int]$Packet[$pos] * 256) + [int]$Packet[$pos + 1]
        $rdlen = ([int]$Packet[$pos + 8] * 256) + [int]$Packet[$pos + 9]
        $rdata = $pos + 10
        if ($rdata + $rdlen -gt $Packet.Length) { break }
        $owner = $r.name.ToLower().TrimEnd('.')
        $ownerLabel = $r.name.Split('.')[0]
        try {
            if ($type -eq 12) {
                $target = Read-DnsName $Packet $rdata
                $inst = $target.name.TrimEnd('.')
                if ($inst) {
                    $key = $inst.ToLower()
                    if (-not $State.instances.ContainsKey($key)) {
                        $State.instances[$key] = @{ name = ($inst.Split('.')[0]); service = $owner; target = ''; port = 0 }
                    } else {
                        $State.instances[$key].service = $owner
                    }
                }
            } elseif ($type -eq 33) {
                if ($rdlen -ge 7) {
                    $srv = Read-DnsName $Packet ($rdata + 6)
                    $target = $srv.name.ToLower().TrimEnd('.')
                    if (-not $State.instances.ContainsKey($owner)) {
                        $State.instances[$owner] = @{ name = $ownerLabel; service = ''; target = ''; port = 0 }
                    }
                    $State.instances[$owner].target = $target
                    $State.instances[$owner].port = (([int]$Packet[$rdata + 4] * 256) + [int]$Packet[$rdata + 5])
                }
            } elseif ($type -eq 1) {
                if ($rdlen -ge 4) {
                    $ip = "$($Packet[$rdata]).$($Packet[$rdata + 1]).$($Packet[$rdata + 2]).$($Packet[$rdata + 3])"
                    $State.hosts[$owner] = $ip
                }
            } elseif ($type -eq 16) {
                $chunks = New-Object 'System.Collections.Generic.List[string]'
                $tp = $rdata
                $tend = $rdata + $rdlen
                while ($tp -lt $tend) {
                    $slen = [int]$Packet[$tp]
                    $tp++
                    if ($slen -eq 0 -or $tp + $slen -gt $tend) { break }
                    $chunks.Add([System.Text.Encoding]::UTF8.GetString($Packet, $tp, $slen))
                    $tp += $slen
                }
                if ($owner) { $State.txt[$owner] = ($chunks -join "`n") }
            }
        } catch { }
        $pos = $rdata + $rdlen
    }
}

$mdns = @{ instances = @{}; hosts = @{}; txt = @{} }
$udp = New-Object System.Net.Sockets.UdpClient
try {
    $udp.Client.ReceiveTimeout = 250
    $remote = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Parse('224.0.0.251'), 5353)
    $serviceTypes = @(
        '_apple-mobdev2._tcp.local', '_companion-link._tcp.local', '_airplay._tcp.local',
        '_raop._tcp.local', '_device-info._tcp.local', '_googlecast._tcp.local',
        '_androidtvremote2._tcp.local', '_adb._tcp.local', '_adb-tls-connect._tcp.local',
        '_smb._tcp.local', '_workstation._tcp.local', '_rdp._tcp.local'
    )
    $queries = @()
    foreach ($service in $serviceTypes) {
        $bytes = New-Object 'System.Collections.Generic.List[byte]'
        $bytes.AddRange([byte[]]@(0,0, 0,0, 0,1, 0,0, 0,0, 0,0))
        foreach ($label in $service.Split('.')) {
            $lb = [System.Text.Encoding]::ASCII.GetBytes($label)
            $bytes.Add([byte]$lb.Length)
            $bytes.AddRange([byte[]]$lb)
        }
        $bytes.Add(0)
        $bytes.AddRange([byte[]]@(0,12, 0x80,0x01))
        $queries += ,$bytes.ToArray()
    }
    $deadline = [datetime]::UtcNow.AddMilliseconds(1800)
    $nextSend = [datetime]::UtcNow
    $sent = 0
    while ([datetime]::UtcNow -lt $deadline) {
        if ($sent -lt 2 -and [datetime]::UtcNow -ge $nextSend) {
            foreach ($q in $queries) { try { [void]$udp.Send($q, $q.Length, $remote) } catch { } }
            $sent++
            $nextSend = [datetime]::UtcNow.AddMilliseconds(700)
        }
        $from = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
        try {
            $data = $udp.Receive([ref]$from)
            if ($null -ne $data -and $data.Length -gt 0) { Add-MdnsPacket $data $mdns }
        } catch { }
    }
} catch { } finally { try { $udp.Close() } catch { } }

$serviceKinds = @{
    '_apple-mobdev2' = 'ios'; '_companion-link' = 'ios'; '_device-info' = 'ios'; '_airplay' = 'ios'; '_raop' = 'ios'
    '_googlecast' = 'android'; '_androidtvremote2' = 'android'; '_adb' = 'android'; '_adb-tls-connect' = 'android'
    '_smb' = 'windows'; '_rdp' = 'windows'
}
$hints = @{}
foreach ($key in @($mdns.instances.Keys)) {
    $inst = $mdns.instances[$key]
    $ip = $null
    if ($inst.target -and $mdns.hosts.ContainsKey($inst.target)) { $ip = $mdns.hosts[$inst.target] }
    if (-not $ip) {
        $first = ([string]$inst.name).ToLower()
        foreach ($hostKey in @($mdns.hosts.Keys)) {
            if ($hostKey.Split('.')[0] -eq $first) { $ip = $mdns.hosts[$hostKey]; break }
        }
    }
    if (-not $ip) { continue }
    $name = (([string]$inst.name) -replace '\s*\[[0-9a-fA-F:]+\]\s*$', '').Trim()
    if ($name -match '^[0-9a-fA-F-]{16,}$') { $name = '' }
    if (-not $name -and $mdns.txt.ContainsKey($key)) {
        $m = [regex]::Match([string]$mdns.txt[$key], '(?im)^(?:fn|name)=(.+)$')
        if ($m.Success) { $name = $m.Groups[1].Value.Trim() }
    }
    $kind = $null
    $svcLabel = ([string]$inst.service).Split('.')[0].ToLower()
    if ($serviceKinds.ContainsKey($svcLabel)) { $kind = $serviceKinds[$svcLabel] }
    if (-not $hints.ContainsKey($ip)) {
        $hints[$ip] = @{ name = $name; kind = $kind }
    } else {
        if (-not $hints[$ip].name -and $name) { $hints[$ip].name = $name }
        if (-not $hints[$ip].kind -and $kind) { $hints[$ip].kind = $kind }
    }
}

# OUI prefixes used as a classification hint (partial lists; phones often randomize MACs).
function New-OuiSet {
    param([string]$Text)
    $set = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($item in ($Text -split '\s+')) { if ($item) { [void]$set.Add($item.ToUpper()) } }
    return $set
}
$appleOuis = New-OuiSet @'
00-1B-63 00-1E-C2 00-23-12 00-25-00 00-26-08 00-26-B0 00-30-65 00-3E-E1 00-50-E4 04-0C-CE
04-15-52 04-F1-3E 10-9A-DD 18-65-90 28-37-37 28-6A-B8 28-CF-E9 30-63-6B 34-36-3B 34-51-C9
38-C9-86 3C-07-54 3C-2E-F9 40-30-04 40-6C-8F 48-43-7C 4C-57-CA 58-55-CA 5C-95-AE 5C-F5-DA
60-33-4B 64-76-BA 68-AB-1E 70-73-CB 70-CD-60 78-7B-8A 7C-6D-62 84-38-35 88-63-DF 8C-29-37
8C-85-90 90-27-E4 90-B2-1F 94-E9-6A 9C-04-EB A0-99-9B A4-5E-60 A4-83-E7 A8-20-66 A8-66-7F
AC-29-3A B0-34-95 B8-17-C2 B8-8D-12 BC-52-B7 C0-63-94 C4-2C-03 C8-2A-14 CC-08-8D D0-03-4B
D4-9A-20 D8-30-62 DC-2B-2A DC-A9-04 E0-AC-CB E4-8B-7F E8-80-2E F0-18-98 F0-99-B6 F4-F1-5A
F8-1E-DF FC-E9-98
'@
$androidOuis = New-OuiSet @'
00-12-FB 00-15-99 00-16-6B 00-16-DB 00-1A-8A 00-1D-25 00-1E-7D 00-21-19 00-23-39 00-23-D6
00-24-54 00-26-37 08-37-3D 0C-71-5D 10-1D-C0 14-49-E0 18-46-17 1C-66-AA 20-64-32 24-4B-03
28-39-5E 2C-AE-2B 30-19-66 34-23-BA 38-01-95 3C-5A-B4 40-0E-85 44-4E-1A 48-44-F7 4C-3C-16
50-01-BB 54-88-0E 58-C3-8B 5C-0A-5B 60-A1-0A 64-B3-10 68-EB-AE 6C-2F-2C 70-F9-27 78-1F-DB
7C-0B-C6 80-57-19 84-11-9E 88-32-9B 8C-77-12 90-F1-AA 94-35-0A 98-52-B1 9C-D3-5B A0-21-95
A4-07-B6 A8-06-00 AC-5F-3E B0-72-BF B4-3A-28 B8-5E-7B BC-20-A4 C0-0E-41 C4-57-6E C8-19-F7
CC-07-AB D0-22-BE D4-87-D8 D8-57-EF DC-71-44 E0-DB-10 E4-40-E2 E8-50-8B EC-1F-72 F0-25-B7
F4-9F-54 F8-04-2E FC-A1-3E
00-9E-C8 0C-1D-AF 14-F6-5A 18-0F-76 1C-99-4C 20-82-C0 24-DF-6A 28-6C-07 2C-AB-33 30-64-56
34-8A-AE 38-A4-ED 3C-BD-D8 40-31-3C 44-8F-17 48-8B-0A 4C-49-E3 50-64-2B 54-48-E6 58-44-98
5C-02-14 60-AB-14 64-09-80 64-B4-73 68-AB-BC 6C-5A-B5 70-8B-CD 74-23-44 78-02-F8 78-11-DC
7C-1D-D9 80-BE-AF 84-DD-20 88-C3-B3 8C-BE-BE 90-B6-86 94-0E-6B 98-AA-FC 9C-99-A0 A0-86-C6
A4-0C-C3 A8-57-4E AC-C1-EE B0-E2-35 B4-0E-DC B8-41-5F BC-8C-CD C0-EE-FB C4-0B-CB C8-0D-32
CC-2D-83 D0-03-DF D4-97-0B D8-CE-3A DC-6D-CD E0-1D-3C E4-AA-EC E8-AB-FA EC-D0-9F F0-B4-29
F4-8B-32 F8-1A-67 FC-64-BA
00-E0-FC 04-BD-70 04-F9-38 08-19-A6 0C-37-DC 10-47-80 10-51-72 14-5F-94 18-C5-8A 1C-1D-86
20-0B-C7 20-F3-A3 24-09-95 24-69-A5 28-31-52 28-3C-E4 2C-55-D3 2C-AB-00 30-87-30 30-D1-7E
34-6B-D3 34-CD-BE 38-37-8B 38-BC-1A 3C-DF-BD 40-4D-8E 40-CB-A8 44-6A-2E 44-C3-46 48-46-FB
48-62-76 4C-1F-CC 4C-54-99 50-01-D9 50-9F-27 54-25-EA 54-89-98 58-1F-28 5C-09-79 5C-4C-A9
5C-B3-95 60-DE-44 64-3E-8C 68-A0-F6 6C-92-BF 70-54-F5 70-72-3C 74-88-2A 78-1D-BA 78-6A-89
7C-11-BE 7C-60-97 80-71-1F 80-96-B1 84-25-3F 84-5B-12 84-A8-E4 88-53-2E 88-E3-AB 8C-0C-90
8C-34-FD 8C-E5-EF 90-17-AC 90-67-1C 90-E2-BA 94-04-9C 94-77-2B 98-E7-F4 9C-28-EF 9C-74-1A
9C-D6-43 A0-8C-F8 A0-AB-1B A4-99-47 A4-C6-4F A8-0C-63 A8-C8-3A AC-4E-91 AC-85-3D AC-E2-15
B0-5B-67 B0-89-91 B4-15-13 B8-08-CF B8-BC-1B BC-25-E0 BC-76-70 C0-70-09 C4-05-28 C4-75-AB
C8-0C-C8 C8-D1-5E CC-53-B5 CC-A2-23 D0-7A-B5 D0-7F-C4 D4-6E-5C D4-6A-6A D4-B1-10 D8-49-0B
D8-C7-71 DC-D2-FC E0-24-7F E0-97-96 E4-68-A3 E4-C2-D1 E8-08-8B E8-BD-D1 EC-23-3D EC-CB-30
F0-43-47 F4-55-9C F4-8E-92 F4-9F-F3 F8-01-13 F8-4A-BF FC-48-EF FC-E3-3C
F4-F5-D8 F4-F5-E8 1C-F2-9A 20-DF-B9 44-07-0B 54-60-09 6C-AD-F8 94-EB-CD A4-77-33 D8-6C-63
F0-EF-86
14-9A-10 40-78-B2 5C-51-88 CC-C3-EA F8-CF-C5 24-DA-9B 94-65-2D
'@
$windowsOuis = New-OuiSet @'
00-15-5D 00-50-F2 28-18-78 7C-1E-52 C8-3F-26 DC-98-40
00-14-22 00-1A-A0 00-21-9B 18-A9-9B 84-2B-2B B8-2A-72 F8-B1-56 00-22-19 00-23-AE 14-FE-B5
24-B6-FD F8-BC-12
00-1F-29 00-25-B3 3C-4A-92 A0-48-1C B0-5A-DA D4-85-64 00-1E-0B 00-21-5A 10-60-4B 3C-D9-2B
68-B5-99 94-18-82
00-59-07 54-E1-AD 98-FA-9B C8-5B-76 00-21-CC 00-24-7E 28-D2-44 60-D9-C7
00-1B-FC 04-D4-C4 1C-87-2C 2C-56-DC 38-D5-47 AC-22-0B F8-32-E4 00-1F-C6 00-24-8C 08-60-6E
14-DA-E9 2C-FD-A1 30-5A-3A 50-46-5D 60-45-CB 74-D0-2B D8-50-E6 E0-3F-49 F4-6D-E2
00-16-17 30-9C-23 D4-3D-7E 00-24-21 4C-CC-6A
1C-1B-0D 94-DE-80 B4-2E-99 E0-D5-5E 00-1A-4D 00-24-1D 40-8D-5C 50-E5-49 6C-F0-49
00-1B-21 00-1E-64 00-21-6A 00-22-FA 00-24-D7 3C-97-0E 44-85-00 5C-51-4F 7C-7A-91 8C-16-45
A0-36-9F B4-96-91 C8-F7-50 E4-A4-71 F8-63-3F 00-13-02 00-13-CE 00-15-17 00-16-6F 00-18-DE
00-19-D2 00-1C-BF 00-1D-09 00-1E-65 00-1E-67 00-1F-3B 00-1F-3C 00-21-5C 00-21-5D 00-22-FB
00-23-14 00-23-15 00-24-D6 18-03-73 24-77-03 34-13-E8 40-A6-B7 48-51-B7 50-76-9B 60-36-96
64-80-99 68-05-CA 70-1C-E7 74-E5-0B 80-86-F2 84-3A-4B 88-53-EC 8C-70-5A 94-65-9C 98-AF-65
A0-88-69 A4-C4-94 B0-C7-45 C0-3F-D5 CC-2F-71 D0-57-7E D8-FC-93 E0-94-67 E4-8D-8C E8-B1-FC
F8-16-54 FC-F8-AE
00-E0-4C 00-10-18 00-1D-72 04-7C-16 20-6E-9C 40-C2-45
'@

function Get-OuiCategory {
    param([string]$Mac)
    if ($Mac.Length -lt 8) { return $null }
    $prefix = $Mac.Substring(0, 8).ToUpper()
    if ($appleOuis.Contains($prefix)) { return 'apple' }
    if ($androidOuis.Contains($prefix)) { return 'android' }
    if ($windowsOuis.Contains($prefix)) { return 'windows' }
    return $null
}

# Parallel NetBIOS node status queries (UDP 137) to learn Windows computer names.
function Get-NetBiosNameFromPacket {
    param([byte[]]$Packet)
    if ($Packet.Length -lt 12) { return $null }
    $qd = ([int]$Packet[4] * 256) + [int]$Packet[5]
    $an = ([int]$Packet[6] * 256) + [int]$Packet[7]
    $pos = 12
    for ($i = 0; $i -lt $qd; $i++) {
        $r = Read-DnsName $Packet $pos
        $pos = $r.next + 4
    }
    for ($i = 0; $i -lt $an; $i++) {
        $r = Read-DnsName $Packet $pos
        $pos = $r.next
        if ($pos + 10 -gt $Packet.Length) { return $null }
        $type = ([int]$Packet[$pos] * 256) + [int]$Packet[$pos + 1]
        $rdlen = ([int]$Packet[$pos + 8] * 256) + [int]$Packet[$pos + 9]
        $rdata = $pos + 10
        if ($type -eq 0x21 -and $rdata + $rdlen -le $Packet.Length) {
            $count = [int]$Packet[$rdata]
            $p = $rdata + 1
            for ($n = 0; $n -lt $count; $n++) {
                if ($p + 18 -gt $rdata + $rdlen) { break }
                $suffix = [int]$Packet[$p + 15]
                $flags = ([int]$Packet[$p + 16] * 256) + [int]$Packet[$p + 17]
                if ($suffix -eq 0 -and (($flags -band 0x8000) -eq 0)) {
                    $name = [System.Text.Encoding]::ASCII.GetString($Packet, $p, 15).Trim([char[]]@(0, 32))
                    if ($name) { return $name }
                }
                $p += 18
            }
        }
        $pos = $rdata + $rdlen
    }
    return $null
}

function Get-NetBiosNames {
    param([System.Collections.Generic.HashSet[string]]$Ips)
    $names = @{}
    $nameBytes = New-Object 'System.Collections.Generic.List[byte]'
    $nameBytes.Add([byte]0x20)
    foreach ($b in @(0x2A, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)) {
        $nameBytes.Add([byte](0x41 + (($b -shr 4) -band 0x0F)))
        $nameBytes.Add([byte](0x41 + ($b -band 0x0F)))
    }
    $nameBytes.Add(0)
    $query = [byte[]]@(0,1, 0,0, 0,1, 0,0, 0,0, 0,0) + $nameBytes.ToArray() + [byte[]]@(0x00,0x21, 0x00,0x01)
    $jobs = New-Object 'System.Collections.Generic.List[object]'
    $tasks = New-Object 'System.Collections.Generic.List[System.Threading.Tasks.Task]'
    foreach ($ip in $Ips) {
        $client = $null
        try {
            $client = New-Object System.Net.Sockets.UdpClient
            $client.Connect([System.Net.IPAddress]::Parse($ip), 137)
            [void]$client.Send($query, $query.Length)
            $task = $client.ReceiveAsync()
            $jobs.Add([pscustomobject]@{ ip = $ip; task = $task; client = $client })
            $tasks.Add($task)
        } catch { try { if ($null -ne $client) { $client.Close() } } catch { } }
    }
    try { [void][System.Threading.Tasks.Task]::WaitAll($tasks.ToArray(), 1000) } catch { }
    foreach ($job in $jobs) {
        try {
            if ($job.task.IsCompleted -and -not $job.task.IsFaulted) {
                $name = Get-NetBiosNameFromPacket $job.task.Result.Buffer
                if ($name) { $names[$job.ip] = $name }
            }
        } catch { }
        try { $job.client.Close() } catch { }
    }
    return $names
}

# Candidates: ARP neighbors inside scanned /24s + mDNS hints.
$candidateIps = New-Object 'System.Collections.Generic.HashSet[string]'
foreach ($ip in @($neighbors.Keys)) {
    $oct = ([string]$ip).Split('.')
    if ($oct.Count -eq 4 -and $prefixSet.Contains("$($oct[0]).$($oct[1]).$($oct[2])")) { [void]$candidateIps.Add($ip) }
}
foreach ($ip in @($hints.Keys)) { [void]$candidateIps.Add($ip) }
foreach ($ip in @($localIpSet)) { [void]$candidateIps.Remove($ip) }

# NetBIOS computer names (parallel UDP 137 queries, bounded wait).
$netbiosNames = Get-NetBiosNames $candidateIps

# Ping only discovered candidates to read their TTL (OS hint).
$ttl = @{}
$pingJobs = New-Object 'System.Collections.Generic.List[object]'
$pingTasks = New-Object 'System.Collections.Generic.List[System.Threading.Tasks.Task]'
foreach ($ip in $candidateIps) {
    try {
        $ping = New-Object System.Net.NetworkInformation.Ping
        $task = $ping.SendPingAsync($ip, 800)
        $pingJobs.Add([pscustomobject]@{ ip = $ip; task = $task; ping = $ping })
        $pingTasks.Add($task)
    } catch { }
}
try { [void][System.Threading.Tasks.Task]::WaitAll($pingTasks.ToArray(), 1400) } catch { }
foreach ($job in $pingJobs) {
    try {
        if ($job.task.IsCompleted -and -not $job.task.IsFaulted -and $job.task.Result.Status -eq [System.Net.NetworkInformation.IPStatus]::Success) {
            $reply = $job.task.Result
            $ttl[$job.ip] = if ($null -ne $reply.Options) { [int]$reply.Options.Ttl } else { 0 }
        }
    } catch { }
    try { $job.ping.Dispose() } catch { }
}

# TCP probes for OS hints.
$probePorts = @(135, 139, 445, 3389, 5985, 5555, 7000, 62078)
$probes = New-Object 'System.Collections.Generic.List[object]'
$probeTasks = New-Object 'System.Collections.Generic.List[System.Threading.Tasks.Task]'
foreach ($ip in $candidateIps) {
    foreach ($port in $probePorts) {
        $client = New-Object System.Net.Sockets.TcpClient
        try {
            $task = $client.ConnectAsync($ip, $port)
            $probes.Add([pscustomobject]@{ ip = $ip; port = $port; task = $task; client = $client })
            $probeTasks.Add($task)
        } catch { try { $client.Close() } catch { } }
    }
}
try { [void][System.Threading.Tasks.Task]::WaitAll($probeTasks.ToArray(), 800) } catch { }
$openPorts = @{}
foreach ($probe in $probes) {
    $open = $false
    try { if ($probe.task.IsCompleted -and -not $probe.task.IsFaulted -and $probe.client.Connected) { $open = $true } } catch { }
    try { $probe.client.Close() } catch { }
    if ($open) {
        if (-not $openPorts.ContainsKey($probe.ip)) { $openPorts[$probe.ip] = New-Object 'System.Collections.Generic.HashSet[int]' }
        [void]$openPorts[$probe.ip].Add([int]$probe.port)
    }
}

# Reverse DNS (async).
$reverse = @{}
$dnsJobs = New-Object 'System.Collections.Generic.List[object]'
$dnsTasks = New-Object 'System.Collections.Generic.List[System.Threading.Tasks.Task]'
foreach ($ip in $candidateIps) {
    try {
        $task = [System.Net.Dns]::GetHostEntryAsync($ip)
        $dnsJobs.Add([pscustomobject]@{ ip = $ip; task = $task })
        $dnsTasks.Add($task)
    } catch { }
}
try { [void][System.Threading.Tasks.Task]::WaitAll($dnsTasks.ToArray(), 1500) } catch { }
foreach ($job in $dnsJobs) {
    try {
        if ($job.task.IsCompleted -and -not $job.task.IsFaulted) {
            $entry = $job.task.Result
            if ($null -ne $entry -and $entry.HostName -and $entry.HostName -ne $job.ip) { $reverse[$job.ip] = [string]$entry.HostName }
        }
    } catch { }
}

# Build device list.
$devices = New-Object 'System.Collections.Generic.List[object]'
$seen = New-Object 'System.Collections.Generic.HashSet[string]'

# Own machine first.
foreach ($addr in $localAddresses) {
    $ip = [string]$addr.IPAddress
    if (-not $seen.Add($ip)) { continue }
    $mac = if ($addr.Mac) { [string]$addr.Mac } else { '' }
    $name = [string]$env:COMPUTERNAME
    if (-not $name) { try { $name = [System.Net.Dns]::GetHostName() } catch { } }
    $devices.Add([pscustomobject]@{ name = $name; ip = $ip; mac = $mac; kind = 'windows' })
}

foreach ($ip in $candidateIps) {
    if (-not $seen.Add($ip)) { continue }
    $mac = if ($neighbors.ContainsKey($ip)) { [string]$neighbors[$ip] } else { '' }
    $ports = $openPorts[$ip]
    $hasWinPorts = ($null -ne $ports) -and ($ports.Contains(445) -or $ports.Contains(139) -or $ports.Contains(135) -or $ports.Contains(3389) -or $ports.Contains(5985))
    $ttlValue = if ($ttl.ContainsKey($ip)) { [int]$ttl[$ip] } else { 0 }
    $hint = $hints[$ip]
    $hintName = if ($hint -and $hint.name) { [string]$hint.name } else { '' }
    $hintKind = if ($hint -and $hint.kind) { [string]$hint.kind } else { $null }
    $oui = Get-OuiCategory $mac
    $isGateway = $gatewayIps.Contains($ip)
    $netbios = if ($netbiosNames.ContainsKey($ip)) { [string]$netbiosNames[$ip] } else { '' }

    $hostname = $hintName
    if (-not $hostname -and $netbios) { $hostname = $netbios }
    if (-not $hostname -and $reverse.ContainsKey($ip)) { $hostname = [string]$reverse[$ip] }

    $kind = 'other'
    if ($isGateway) {
        $kind = 'other'
    } elseif ($hintKind) {
        $kind = $hintKind
    } elseif (($null -ne $ports) -and ($ports.Contains(62078) -or ($ports.Contains(7000) -and $ttlValue -gt 0 -and $ttlValue -le 64))) {
        $kind = 'ios'
    } elseif (($null -ne $ports) -and $ports.Contains(5555)) {
        $kind = 'android'
    } elseif ($hasWinPorts) {
        $kind = 'windows'
    } elseif ($hostname -match '(?i)\b(iphone|ipad|ipod)') {
        $kind = 'ios'
    } elseif ($hostname -match '(?i)android|galaxy|pixel|redmi|xiaomi|oneplus|samsung|huawei|honor|oppo|vivo|realme|motorola|poco') {
        $kind = 'android'
    } elseif ($ttlValue -gt 64 -and $ttlValue -le 128) {
        # Windows' default ICMP TTL starts at 128.
        $kind = 'windows'
    } elseif ($oui -eq 'apple') {
        $kind = 'ios'
    } elseif ($oui -eq 'android') {
        $kind = 'android'
    } elseif ($oui -eq 'windows') {
        $kind = 'windows'
    }

    $devices.Add([pscustomobject]@{ name = [string]$hostname; ip = [string]$ip; mac = [string]$mac; kind = $kind })
}

$result['devices'] = $devices.ToArray()
$result | ConvertTo-Json -Depth 5 -Compress
