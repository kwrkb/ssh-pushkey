<#
.SYNOPSIS
Finds, and optionally removes, the personal access that ssh-pushkey 2.0.1 and earlier
(v1: 1.9.5 and earlier) left on an OpenSSH server for Windows.

.DESCRIPTION
Those versions gave the administrator who deployed a key personal full control of
C:\ProgramData\ssh and of administrators_authorized_keys in it. On the key file, this
locks the other administrators out of key login.

Without -Remove, the script only reports and changes nothing. With -Remove, it asks
before it removes each entry. It looks only for the entries that ssh-pushkey created:
full control, granted directly to one user account or group of this computer or domain,
and not inherited by other files. SYSTEM, Administrators and Authenticated Users are
never touched.

Exit code: 0 nothing left, 1 entries left, 2 the check could not run.

.EXAMPLE
powershell -ExecutionPolicy Bypass -File .\leftover-admin-access.ps1

.EXAMPLE
powershell -ExecutionPolicy Bypass -File .\leftover-admin-access.ps1 -Remove
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
  # Remove the entries that are found, after asking for each one.
  [switch]$Remove,
  # The OpenSSH data directory of the server.
  [string]$SshDir = (Join-Path $env:ProgramData 'ssh')
)

$ErrorActionPreference = 'Stop'

try {
  $me = New-Object System.Security.Principal.WindowsPrincipal([System.Security.Principal.WindowsIdentity]::GetCurrent())
  if (-not $me.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script in PowerShell as an administrator.'
  }
  if (-not (Test-Path -LiteralPath $SshDir -PathType Container)) {
    throw "$SshDir was not found. Run this script on the SSH server."
  }

  $sidType = [System.Security.Principal.SecurityIdentifier]
  $left = 0
  $keyFile = Join-Path $SshDir 'administrators_authorized_keys'
  foreach ($path in @($keyFile, $SshDir)) {
    if (-not (Test-Path -LiteralPath $path)) {
      Write-Output "not found  $path"
      continue
    }
    # S-1-5-21-... are accounts of this computer or a domain, S-1-12-1-... are Microsoft Entra accounts.
    $rules = @((Get-Acl -LiteralPath $path).GetAccessRules($true, $false, $sidType) | Where-Object {
      $_.AccessControlType -eq 'Allow' -and $_.FileSystemRights -eq 'FullControl' -and
      $_.InheritanceFlags -eq 'None' -and $_.IdentityReference.Value -match '^S-1-(5-21|12-1)-'
    })
    if ($rules.Count -eq 0) { Write-Output "ok         $path" }

    foreach ($rule in $rules) {
      $sid = $rule.IdentityReference
      try { $name = "$($sid.Translate([System.Security.Principal.NTAccount]).Value) ($sid)" } catch { $name = "deleted or unknown account ($sid)" }
      Write-Output "found      $path : $name has full control"
      if ($Remove -and $PSCmdlet.ShouldProcess($path, "Remove the full control of $name")) {
        # Read the ACL again, so that each change is based on the current one. icacls cannot remove
        # the entry of a deleted account.
        $acl = Get-Acl -LiteralPath $path
        $acl.RemoveAccessRuleSpecific($rule)
        # Already confirmed above. With -Confirm, Set-Acl would ask again, and answering N there
        # would leave the entry although it is reported as removed.
        Set-Acl -LiteralPath $path -AclObject $acl -Confirm:$false
        Write-Output "removed    $path : $name"
      } else {
        $left++
      }
    }
  }
} catch {
  [Console]::Error.WriteLine("Error: $_")
  exit 2
}

if ($left -gt 0) {
  if (-not $Remove) { Write-Output 'Nothing was changed. To remove the entries above, run the script again with -Remove.' }
  exit 1
}
Write-Output 'No leftover access from earlier versions of ssh-pushkey.'
exit 0
