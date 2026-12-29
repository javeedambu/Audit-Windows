# Export security policy
$cfg = "$env:TEMP\secpol.cfg"
secedit /export /cfg $cfg /areas USER_RIGHTS | Out-Null

# Windows API for privilege friendly names
if (-not ("PrivilegeHelper" -as [type])) {
    Add-Type @"
using System;
using System.Text;
using System.Runtime.InteropServices;

public class PrivilegeHelper {
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool LookupPrivilegeDisplayName(
        string systemName,
        string name,
        StringBuilder displayName,
        ref int size,
        out int languageId);
}
"@
}

function Get-PrivilegeName($privilege) {
    $size = 256
    $buffer = New-Object System.Text.StringBuilder($size)
    $languageId = 0

    if ([PrivilegeHelper]::LookupPrivilegeDisplayName(
        $null, $privilege, $buffer, [ref]$size, [ref]$languageId
    )) {
        return $buffer.ToString()
    }

    return $privilege
}

# Extract privileges and resolve SIDs
$results = Select-String $cfg -Pattern '^Se\w+\s*=' | ForEach-Object {

    $privilege, $sids = $_.Line -split '=', 2
    $privilege = $privilege.Trim()
    $friendlyName = Get-PrivilegeName $privilege

    foreach ($sid in ($sids -split ',')) {
        $sid = $sid.Trim().TrimStart('*')
        if (-not $sid) { continue }

        [PSCustomObject]@{
            Privilege    = $privilege
            FriendlyName = $friendlyName
            SID          = $sid
            Account      = try {
                ([System.Security.Principal.SecurityIdentifier]$sid).Translate(
                    [System.Security.Principal.NTAccount]
                ).Value
            } catch {
                "Unresolved"
            }
        }
    }
}

# Display results
$results | Format-Table -AutoSize

# Export to CSV
$results | Export-Csv "C:\TEMP\SecPrivUserRights_$(hostname)_$(Get-Date -Format yyyyMMdd).csv" -NoTypeInformation -Encoding UTF8
