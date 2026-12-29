# Exports members of privileged AD groups, plus any groups you add. Read-only.
# Needs the ActiveDirectory module (RSAT). Run from the access-review folder.
Import-Module ActiveDirectory -ErrorAction Stop
$ErrorActionPreference = 'Stop'

$Groups = @(
    'Domain Admins', 'Enterprise Admins', 'Schema Admins', 'Administrators',
    'Account Operators', 'Backup Operators', 'Server Operators', 'Print Operators',
    'Group Policy Creator Owners', 'DnsAdmins'
    # Add your own, such as 'VPN Users' or 'Finance Share'
)
$OutFile = 'exports/ad_groups.csv'
New-Item -ItemType Directory -Force -Path 'exports' | Out-Null

$Rows = foreach ($Group in $Groups) {
    try {
        $Members = Get-ADGroupMember -Identity $Group -Recursive |
            Where-Object { $_.objectClass -eq 'user' }
    } catch {
        Write-Warning "Skipped group '$Group': $($_.Exception.Message)"
        continue
    }
    foreach ($Member in $Members) {
        $User = Get-ADUser -Identity $Member.DistinguishedName -Properties Mail, LastLogonDate
        [pscustomobject]@{
            SamAccountName = $User.SamAccountName
            Mail           = $User.Mail
            Enabled        = $User.Enabled
            LastLogonDate  = if ($User.LastLogonDate) { $User.LastLogonDate.ToString('yyyy-MM-dd') } else { 'never' }
            Group          = $Group
        }
    }
}
$Rows | Export-Csv -Path $OutFile -NoTypeInformation -Encoding UTF8
Write-Host "$(@($Rows).Count) rows saved to $OutFile"
