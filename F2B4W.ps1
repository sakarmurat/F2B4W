<#==============================
Fail2Ban4W / Fail To Ban For Windows
V:2.0.1 (Modernized & Optimized 30.12.2026)
==============================

Fail2Ban4W / Fail To Ban For Windows

06.12.2024 murats => sakarmurat@hotmail.com / You can contact me from this e-mail address
V:1.0.0

This script was developed to detect and block IP addresses of those who tried wrong passwords xx2 times in xx1 time period.
The values in question are variable. You can change these values.
Blocked IP addresses (default values) If there are less than 50 password attempts in 24 hours, temporary blocking is applied, if there are more than 50 wrong password attempts, permanent blocking is applied.
Temporarily blocked IP addresses are removed after 6 hours.
This script is set to run every 10 minutes. You can review the codes below to change the values
By default, it is set to run under the "C:\script\" folder. It has not been tested to work in any other folder.
This script has been tested on Windows2012Server_x64, Windows2019Server_x64 and Windows11EnterpriseLTSC_x64 systems.
All these movements are recorded.
You can send an e-mail to ask your questions about the subject.
#>


# Set to $false and run once to remove firewall rule, scheduled task, and clear all database records.
#================
$status = $true #
#================

#==============================
# CONFIGURATION
#==============================
$RunPath = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
$ScriptPath = if ($PSCommandPath) { $PSCommandPath } else { Join-Path $RunPath "f2b4w.ps1" }

$Last_Hours = 24                  # Lookback period in hours (Min = 1)
$WhiteList = "10.10.166.243,10.10.10.11,192.168.0.100" # Trusted IPv4 addresses (comma separated)
$NOA = 10                         # Number of failed attempts threshold before blocking
$PermanentThreshold = 50          # Attempts >= this value get permanent block; < get temporary block
$Database = Join-Path $RunPath "IP_BAN_DB.sqlite"
$DeleteLog = 365                  # Days to keep operational logs
$DeleteRawData = 365              # Days to keep raw IP attempt records
$TemporaryBlockHours = 23         # Hours for temporary block
$PermanentlyDays = 180            # Days for permanent (continual) block
$MaxFirewallIPs = 1000            # Windows Firewall rule IP limit (oldest purged when exceeded)
$TaskName = "F2B4W"
$RuleName = "_F2B4W"
#==============================

Set-Location -Path $RunPath

# 1. Module Check & Installation (PSSQLite)
if (-not (Get-Module -ListAvailable -Name PSSQLite)) {
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Force -ErrorAction SilentlyContinue | Out-Null
        Install-Module -Name PSSQLite -Confirm:$false -Force -Scope AllUsers
    } catch {
        Write-Error "Failed to install PSSQLite module: $_"
        exit 1
    }
}
Import-Module PSSQLite -ErrorAction Stop

# 2. Automatic Database & Table Initialization
$InitQueries = @(
    "CREATE TABLE IF NOT EXISTS Log (ID INTEGER PRIMARY KEY AUTOINCREMENT, LogDate DATETIME, LogMessage TEXT);",
    "CREATE TABLE IF NOT EXISTS TempData (ID INTEGER PRIMARY KEY AUTOINCREMENT, ActionTimeStamps DATETIME, IPAddress TEXT, AttemptCount INTEGER);",
    "CREATE TABLE IF NOT EXISTS RawData (ID INTEGER PRIMARY KEY AUTOINCREMENT, ActionTimeStamps DATETIME, IPAddress TEXT, AttemptCount INTEGER);",
    "CREATE TABLE IF NOT EXISTS WhiteList (ID INTEGER PRIMARY KEY AUTOINCREMENT, IPAddress TEXT);",
    "CREATE TABLE IF NOT EXISTS TempFWBlockList (ID INTEGER PRIMARY KEY AUTOINCREMENT, IPAddress TEXT, BlockType TEXT);",
    "CREATE TABLE IF NOT EXISTS FWBlockList (RefID INTEGER PRIMARY KEY AUTOINCREMENT, IPAddress TEXT, BlockType TEXT, DateAdded DATETIME DEFAULT (datetime('now', 'localtime')));"
)

foreach ($q in $InitQueries) {
    Invoke-SqliteQuery -DataSource $Database -Query $q
}

# Helper Function: Parameterized Logging
function WriteLog {
    param([string]$LogMessage)
    $Query = "INSERT INTO Log (LogDate, LogMessage) VALUES (datetime('now', 'localtime'), @Msg)"
    Invoke-SqliteQuery -DataSource $Database -Query $Query -SqlParameters @{ Msg = $LogMessage }
}

# 3. Retention Cleanup (Log & RawData)
$OldLogs = (Invoke-SqliteQuery -DataSource $Database -Query "SELECT COUNT(*) AS cnt FROM Log WHERE LogDate < datetime('now', 'localtime', @Days)" -SqlParameters @{ Days = "-$DeleteLog days" }).cnt
if ($OldLogs -gt 0) {
    Invoke-SqliteQuery -DataSource $Database -Query "DELETE FROM Log WHERE LogDate < datetime('now', 'localtime', @Days)" -SqlParameters @{ Days = "-$DeleteLog days" }
    WriteLog "$OldLogs record(s) deleted from Log table."
}

$OldRaw = (Invoke-SqliteQuery -DataSource $Database -Query "SELECT COUNT(*) AS cnt FROM RawData WHERE ActionTimeStamps < datetime('now', 'localtime', @Days)" -SqlParameters @{ Days = "-$DeleteRawData days" }).cnt
if ($OldRaw -gt 0) {
    Invoke-SqliteQuery -DataSource $Database -Query "DELETE FROM RawData WHERE ActionTimeStamps < datetime('now', 'localtime', @Days)" -SqlParameters @{ Days = "-$DeleteRawData days" }
    WriteLog "$OldRaw record(s) deleted from RawData table."
}

# 4. Main Execution Block
if ($status -eq $true) {
    
    # Fast XML-based WinEvent Query for Failed Logons (Event ID 4625)
    $Milliseconds = $Last_Hours * 3600 * 1000
    $FilterXml = @"
<QueryList>
  <Query Id="0" Path="Security">
    <Select Path="Security">*[System[(EventID=4625) and TimeCreated[timediff(@SystemTime) &lt;= $Milliseconds]]]</Select>
  </Query>
</QueryList>
"@

    $Events = Get-WinEvent -FilterXml $FilterXml -ErrorAction SilentlyContinue
    
    # Extract valid IPv4 addresses directly from Event XML Data
    $BadIPs = foreach ($Event in $Events) {
        $EventXml = [xml]$Event.ToXml()
        $IpNode = $EventXml.Event.EventData.Data | Where-Object { $_.Name -eq 'IpAddress' }
        $IpVal = $IpNode.'#text'
        if ($IpVal -and $IpVal -ne '-' -and $IpVal -ne '127.0.0.1' -and $IpVal -ne '::1') {
            $IpVal.Trim()
        }
    }

   
    $GroupedIPs = $BadIPs | ForEach-Object { $_.Trim() } | Group-Object | Where-Object { $_.Count -gt $NOA }

    # Refresh TempData & Archive to RawData
    Invoke-SqliteQuery -DataSource $Database -Query "DELETE FROM TempData"
    
    foreach ($item in $GroupedIPs) {
        Invoke-SqliteQuery -DataSource $Database -Query "INSERT INTO TempData (ActionTimeStamps, IPAddress, AttemptCount) VALUES (datetime('now', 'localtime'), @IP, @Cnt)" -SqlParameters @{
            IP  = $item.Name
            Cnt = $item.Count
        }
    }
    
    $AddedTempCount = ($GroupedIPs | Measure-Object).Count
    WriteLog "$AddedTempCount IP address(es) added to TempData table."

    if ($AddedTempCount -gt 0) {
        Invoke-SqliteQuery -DataSource $Database -Query "INSERT INTO RawData (ActionTimeStamps, IPAddress, AttemptCount) SELECT ActionTimeStamps, IPAddress, AttemptCount FROM TempData"
        WriteLog "TempData imported into RawData table."
    }
# Update WhiteList (Supports both string and array formats, trims all whitespace)
    Invoke-SqliteQuery -DataSource $Database -Query "DELETE FROM WhiteList"
    
    $RawWhiteList = ($WhiteList -join ",") -split '[,;\s]+' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }

    foreach ($wip in $RawWhiteList) {
        $CleanIP = $wip.Trim()
        if ($CleanIP -as [ipaddress]) {
            Invoke-SqliteQuery -DataSource $Database -Query "INSERT INTO WhiteList (IPAddress) VALUES (@IP)" -SqlParameters @{ IP = $CleanIP }
        }
    }

    # Immediately purge any whitelisted IP from existing block lists (using TRIM for exact match)
    Invoke-SqliteQuery -DataSource $Database -Query "DELETE FROM FWBlockList WHERE TRIM(IPAddress) IN (SELECT TRIM(IPAddress) FROM WhiteList)"

    # Rebuild TempFWBlockList (>= 50 is Continually, < 50 is Temp)
    Invoke-SqliteQuery -DataSource $Database -Query "DELETE FROM TempFWBlockList"
    
    $ClassifyQuery = @"
INSERT INTO TempFWBlockList (IPAddress, BlockType)
SELECT IPAddress, 'Continually'
FROM TempData
WHERE IPAddress NOT IN (SELECT IPAddress FROM WhiteList)
  AND AttemptCount >= @Threshold
UNION
SELECT IPAddress, 'Temp'
FROM TempData
WHERE IPAddress NOT IN (SELECT IPAddress FROM WhiteList)
  AND AttemptCount < @Threshold;
"@
    Invoke-SqliteQuery -DataSource $Database -Query $ClassifyQuery -SqlParameters @{ Threshold = $PermanentThreshold }

    # Upgrade existing 'Temp' blocks to 'Continually' if attacker kept trying
    Invoke-SqliteQuery -DataSource $Database -Query @"
UPDATE FWBlockList
SET BlockType = 'Continually', DateAdded = datetime('now', 'localtime')
WHERE IPAddress IN (SELECT IPAddress FROM TempFWBlockList WHERE BlockType = 'Continually')
  AND BlockType = 'Temp';
"@

    # Insert new blocks into FWBlockList
    $NewBlocksCount = (Invoke-SqliteQuery -DataSource $Database -Query @"
SELECT COUNT(*) AS cnt FROM (
    SELECT IPAddress FROM TempFWBlockList
    EXCEPT
    SELECT IPAddress FROM FWBlockList
)
"@).cnt

    if ($NewBlocksCount -gt 0) {
        Invoke-SqliteQuery -DataSource $Database -Query @"
INSERT INTO FWBlockList (IPAddress, BlockType, DateAdded)
SELECT IPAddress, BlockType, datetime('now', 'localtime')
FROM TempFWBlockList
WHERE IPAddress NOT IN (SELECT IPAddress FROM FWBlockList);
"@
        WriteLog "FWBlockList updated: $NewBlocksCount new IP(s) added."
    }

    # Remove expired Temporary blocks
    $ExpiredTemp = (Invoke-SqliteQuery -DataSource $Database -Query "SELECT COUNT(*) AS cnt FROM FWBlockList WHERE BlockType = 'Temp' AND DateAdded < datetime('now', 'localtime', @Hours)" -SqlParameters @{ Hours = "-$TemporaryBlockHours hours" }).cnt
    if ($ExpiredTemp -gt 0) {
        Invoke-SqliteQuery -DataSource $Database -Query "DELETE FROM FWBlockList WHERE BlockType = 'Temp' AND DateAdded < datetime('now', 'localtime', @Hours)" -SqlParameters @{ Hours = "-$TemporaryBlockHours hours" }
        WriteLog "Removed $ExpiredTemp expired temporary block(s) older than $TemporaryBlockHours hour(s)."
    }

    # Remove expired Continual blocks
    $ExpiredPerm = (Invoke-SqliteQuery -DataSource $Database -Query "SELECT COUNT(*) AS cnt FROM FWBlockList WHERE BlockType = 'Continually' AND DateAdded < datetime('now', 'localtime', @Days)" -SqlParameters @{ Days = "-$PermanentlyDays days" }).cnt
    if ($ExpiredPerm -gt 0) {
        Invoke-SqliteQuery -DataSource $Database -Query "DELETE FROM FWBlockList WHERE BlockType = 'Continually' AND DateAdded < datetime('now', 'localtime', @Days)" -SqlParameters @{ Days = "-$PermanentlyDays days" }
        WriteLog "Removed $ExpiredPerm expired continual block(s) older than $PermanentlyDays day(s)."
    }

    # Enforce 1000 IP Limit (Purge oldest entries first)
    $TotalBlocked = (Invoke-SqliteQuery -DataSource $Database -Query "SELECT COUNT(*) AS cnt FROM FWBlockList").cnt
    if ($TotalBlocked -gt $MaxFirewallIPs) {
        $ExcessCount = $TotalBlocked - $MaxFirewallIPs
        Invoke-SqliteQuery -DataSource $Database -Query @"
DELETE FROM FWBlockList
WHERE RefID IN (
    SELECT RefID FROM FWBlockList
    ORDER BY DateAdded ASC, RefID ASC
    LIMIT @Limit
);
"@ -SqlParameters @{ Limit = $ExcessCount }
        WriteLog "Firewall limit ($MaxFirewallIPs) exceeded. Purged $ExcessCount oldest IP(s)."
    }

    # Update Windows Firewall Rule (Safe fallback to 127.127.127.127 if list is empty)
    $ExistingRule = Get-NetFirewallRule -DisplayName $RuleName -ErrorAction SilentlyContinue
    if (-not $ExistingRule) {
        New-NetFirewallRule -DisplayName $RuleName -RemoteAddress "127.127.127.127" -Direction Inbound -Protocol TCP -Action Block | Out-Null
    }

    $BlockIPs = (Invoke-SqliteQuery -DataSource $Database -Query "SELECT IPAddress FROM FWBlockList").IPAddress
    if ($BlockIPs -and $BlockIPs.Count -gt 0) {
        Set-NetFirewallRule -DisplayName $RuleName -RemoteAddress $BlockIPs
    } else {
        Set-NetFirewallRule -DisplayName $RuleName -RemoteAddress "127.127.127.127"
    }
    WriteLog "Firewall rule ($RuleName) synchronized."

    # Smart Scheduled Task Registration (Quote-safe)
    $ExistingTask = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    $Quote = [char]34
    $ExpectedArg = "-NoProfile -ExecutionPolicy Bypass -File " + $Quote + $ScriptPath + $Quote

    if (-not $ExistingTask -or $ExistingTask.Actions.Arguments -ne $ExpectedArg) {
        if ($ExistingTask) {
            Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        }
        $Action = New-ScheduledTaskAction -Execute "PowerShell.exe" -Argument $ExpectedArg
        $Trigger = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 10)
        $Principal = New-ScheduledTaskPrincipal -UserID "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest
        $Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
        $Task = New-ScheduledTask -Action $Action -Trigger $Trigger -Principal $Principal -Settings $Settings -Description "Fail2Ban4W - Automated Brute Force Protection"
        Register-ScheduledTask -TaskName $TaskName -InputObject $Task | Out-Null
        WriteLog "Scheduled task ($TaskName) registered/updated."
    }

} else {
    # Reset / Cleanup Mode ($status = $false)
    if (Get-NetFirewallRule -DisplayName $RuleName -ErrorAction SilentlyContinue) {
        Remove-NetFirewallRule -DisplayName $RuleName
    }
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    }

    $Tables = @("FWBlockList", "Log", "RawData", "TempData", "TempFWBlockList", "WhiteList")
    foreach ($tbl in $Tables) {
        Invoke-SqliteQuery -DataSource $Database -Query "DELETE FROM $tbl"
        Invoke-SqliteQuery -DataSource $Database -Query "UPDATE sqlite_sequence SET seq = 0 WHERE name = '$tbl'"
    }
    WriteLog "System reset completed (status = false). Firewall rule, task, and all records cleared."
}
