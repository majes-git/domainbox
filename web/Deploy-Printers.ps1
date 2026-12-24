# Syncs the printers of this PC with printers.json. Runs as SYSTEM at startup.
# Only changes or removes printers that this script created itself.
# Log: C:\Windows\DomainBox\printers.log
param(
    [string]$StateDir = "$env:windir\DomainBox",
    [string]$ComputerDN
)
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force -Path $StateDir | Out-Null
$stateFile = Join-Path $StateDir 'printers-state.json'
$logFile = Join-Path $StateDir 'printers.log'

function Write-Log([string]$Text) {
    if ((Test-Path $logFile) -and (Get-Item $logFile).Length -gt 1MB) { Remove-Item $logFile }
    Add-Content -Path $logFile -Encoding UTF8 -Value ('{0:yyyy-MM-dd HH:mm:ss} {1}' -f (Get-Date), $Text)
}

function Test-Target($Printer) {
    $targets = @($Printer.targets)
    if ($targets.Count -eq 0) { return $true }
    foreach ($dn in $targets) {
        if ($ComputerDN.EndsWith(',' + $dn, [StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}

function Remove-Managed($Entry) {
    if (Get-Printer -Name $Entry.name -ErrorAction SilentlyContinue) { Remove-Printer -Name $Entry.name }
    if ($Entry.port -and (Get-PrinterPort -Name $Entry.port -ErrorAction SilentlyContinue)) {
        # Another printer may still use this port
        try { Remove-PrinterPort -Name $Entry.port } catch { Write-Log "Keeping port $($Entry.port): $_" }
    }
}

try {
    $config = Get-Content -Raw -Path (Join-Path $PSScriptRoot 'printers.json') | ConvertFrom-Json
    if ($config.version -ne 1) { throw "Unknown printer list version: $($config.version)" }
    if (-not $ComputerDN) {
        $ComputerDN = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\State\Machine').'Distinguished-Name'
    }
    if (-not $ComputerDN) { throw 'The location of this PC in the directory is unknown.' }
} catch {
    # Do not touch anything without a reliable list
    Write-Log "Aborted: $_"
    exit 1
}

$state = @{}
if (Test-Path $stateFile) {
    try {
        foreach ($entry in @((Get-Content -Raw $stateFile | ConvertFrom-Json).printers)) {
            if ($entry) { $state[$entry.id] = $entry }
        }
    } catch { Write-Log "State file is unreadable and will be recreated: $_" }
}
$wanted = @{}
foreach ($printer in @($config.printers)) { if ($printer -and (Test-Target $printer)) { $wanted[$printer.id] = $printer } }

function Save-State {
    ConvertTo-Json -Depth 4 @{ printers = @($state.Values) } | Set-Content -Path $stateFile -Encoding UTF8
}

foreach ($id in @($state.Keys)) {
    if ($wanted.ContainsKey($id)) { continue }
    try {
        Remove-Managed $state[$id]
        Write-Log "Removed: $($state[$id].name)"
        $state.Remove($id)
    } catch { Write-Log "Failed to remove $($state[$id].name): $_" }
    Save-State
}

foreach ($id in @($wanted.Keys)) {
    $p = $wanted[$id]
    $signature = ConvertTo-Json -Compress @($p.name, $p.type, $p.address, $p.driver, $p.location, $p.comment)
    $old = $state[$id]
    try {
        $exists = Get-Printer -Name $p.name -ErrorAction SilentlyContinue
        if ($old -and $old.signature -eq $signature -and $exists) { continue }
        if ($old) {
            Remove-Managed $old
            $state.Remove($id)
            Save-State
            $exists = Get-Printer -Name $p.name -ErrorAction SilentlyContinue
        }
        if ($exists) { Write-Log "Skipped: this PC already has a printer named $($p.name)."; continue }

        $common = @{ Name = $p.name }
        if ($p.location) { $common.Location = $p.location }
        if ($p.comment) { $common.Comment = $p.comment }
        $port = $null
        if ($p.type -eq 'ipp') {
            Add-Printer @common -IppURL $p.address
        } else {
            $port = "DomainBox_$($p.address)"
            if (-not (Get-PrinterDriver -Name $p.driver -ErrorAction SilentlyContinue)) {
                # Installs drivers that are already in the driver store
                Add-PrinterDriver -Name $p.driver
            }
            if (-not (Get-PrinterPort -Name $port -ErrorAction SilentlyContinue)) {
                Add-PrinterPort -Name $port -PrinterHostAddress $p.address
            }
            Add-Printer @common -DriverName $p.driver -PortName $port
        }
        $state[$id] = [pscustomobject]@{ id = $id; name = $p.name; port = $port; signature = $signature }
        Save-State
        Write-Log "Added: $($p.name)"
    } catch { Write-Log "Failed to add $($p.name): $_" }
}
