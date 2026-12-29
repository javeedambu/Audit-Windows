# Export Local Security Policy
secedit /export /cfg C:\Temp\secpol.cfg

# List all SIDs with permission to "Adjust memory quotas for a process"
$mySids = ((Select-String C:\Temp\secpol.cfg -Pattern '^SeIncreaseQuotaPrivilege\s*=').Line -split '=')[1].Split(',').Trim().TrimStart('*')

# Resolve SIDs to Names
$mySids | ForEach-Object {
    [PSCustomObject]@{
        SID = $_
        Account = try {
            ([System.Security.Principal.SecurityIdentifier]$_).Translate([System.Security.Principal.NTAccount]).Value
        } catch {
            "Unresolved"
        }
    }
} | Format-Table -AutoSize

# Export to CSV
$results | Export-Csv "C:\Temp\SIDResults_$(hostname)_$(Get-Date -Format yyyyMMdd).csv" -NoTypeInformation
