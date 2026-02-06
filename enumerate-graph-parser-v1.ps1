# enumerate-graph-parser-v11.ps1
# ScriptVersion: 11

[CmdletBinding()]
param(
  [Parameter(Mandatory = $true, Position = 0)]
  [Alias('I')]
  [ValidateNotNullOrEmpty()]
  [string]$InputFile
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath $InputFile)) { throw "Input file not found: $InputFile" }
$in = (Resolve-Path -LiteralPath $InputFile).Path

# ----------------------------
# Output files (keep existing + add missing base CSVs)
# ----------------------------
$ParsedUpnsOut   = ".\parsed_upns_emails.txt"

$UsersOut        = ".\users.csv"
$GroupsOut       = ".\groups.csv"
$RolesOut        = ".\directory_roles.csv"
$DynGroupsOut    = ".\dynamic_groups_membershipRules.csv"
$AppsOut         = ".\applications.csv"
$SPsOut          = ".\service_principals.csv"

$CapOut          = ".\conditional_access_policies.json" # text capture from pasted output (still named .json for consistency)
$SPSitesOut      = ".\sharepoint_sites_urls.txt"

# 6 useful HIT CSVs you said are working correctly (retain)
$UserImpOut      = ".\oauth2PermissionScopes_user_impersonation_hits.csv"
$PersonalOut     = ".\personal_keyword_hits.csv"
$PwdCredsOut     = ".\applications_passwordCredentials_hits.csv"
$ReportingOut    = ".\reporting_endpoints_hits_context.csv"
$WeakPermsOut    = ".\weak_permission_keyword_hits.csv"
$JuicyOut        = ".\juicy_privilege_keywords_hits.csv"

# ----------------------------
# Keyword sets
# ----------------------------
$HighRiskPerms = @(
  "Directory.ReadWrite.All",
  "RoleManagement.ReadWrite.Directory",
  "AppRoleAssignment.ReadWrite.All",
  "Application.ReadWrite.All",
  "Application.ReadWrite.OwnedBy",
  "DelegatedPermissionGrant.ReadWrite.All",
  "Policy.ReadWrite.ConditionalAccess",
  "Policy.ReadWrite.AuthenticationMethod",
  "User.ReadWrite.All",
  "Group.ReadWrite.All",
  "Mail.ReadWrite",
  "Mail.Send",
  "Sites.FullControl.All",
  "Sites.ReadWrite.All",
  "Files.ReadWrite.All",
  "SecurityEvents.ReadWrite.All",
  "IdentityProvider.ReadWrite.All"
)

$JuicyKeywords = @(
  "Global Administrator","Privileged Role Administrator","Application Administrator","Cloud Application Administrator",
  "User Administrator","Security Administrator","Conditional Access Administrator","Exchange Administrator","SharePoint Administrator",
  "Privileged Authentication Administrator","Authentication Administrator",
  "Owner","Contributor","User Access Administrator",
  "PIM","eligible","permanent","assignment","roleTemplateId","directoryRoles",
  "oauth2PermissionGrant","appRoleAssignment","servicePrincipal","appId","appDisplayName","displayName",
  "membershipRule","dynamicMembership","memberOf","/members",
  "trustedLocations","breakglass","excludeUsers","excludeApplications","compliant","hybrid",
  "sharepoint","onedrive","sites","drives","webUrl",
  "passwordCredentials","keyCredentials","verifiedPublisher","signInAudience"
)

# ----------------------------
# Helpers
# ----------------------------
function Export-CsvAlways {
  param([Parameter(Mandatory=$true)][string]$Path, $Data)
  $arr = @($Data)
  if ($null -ne $Data -and $arr.Count -gt 0) {
    $arr | Export-Csv -LiteralPath $Path -NoTypeInformation -Encoding UTF8
  } else {
    @() | Export-Csv -LiteralPath $Path -NoTypeInformation -Encoding UTF8
  }
}

function Set-Text {
  param([Parameter(Mandatory=$true)][string]$Path, [string[]]$Lines)
  if ($null -eq $Lines) { $Lines = @() }
  $Lines | Set-Content -LiteralPath $Path -Encoding UTF8
}

function Build-AltPattern {
  param([string[]]$Terms)
  $escaped = @()
  foreach ($t in $Terms) {
    if ([string]::IsNullOrWhiteSpace($t)) { continue }
    $escaped += [regex]::Escape($t)
  }
  if ($escaped.Count -eq 0) { return "" }
  return "(?i)(" + ($escaped -join "|") + ")"
}

function Emit-ContextHitsFromTextBlock {
  param(
    [Parameter(Mandatory=$true)][string]$Path,
    [Parameter(Mandatory=$true)][string]$HitPattern,
    [Parameter(Mandatory=$true)][string]$OutCsv
  )

  $hits = @()
  $cur = [ordered]@{
    appDisplayName = $null
    displayName    = $null
    appId          = $null
    id             = $null
    signInAudience = $null
  }

  $i = 0
  foreach ($line in (Get-Content -LiteralPath $Path)) {
    $i++

    if ($line -match '^\s*appDisplayName\s*:\s*(.+)\s*$') { $cur.appDisplayName = $matches[1].Trim(); continue }
    if ($line -match '^\s*displayName\s*:\s*(.+)\s*$')    { $cur.displayName    = $matches[1].Trim(); continue }
    if ($line -match '^\s*appId\s*:\s*([0-9a-fA-F-]{36})\s*$') { $cur.appId = $matches[1].Trim(); continue }
    if ($line -match '^\s*id\s*:\s*([0-9a-fA-F-]{36})\s*$')    { $cur.id    = $matches[1].Trim(); continue }
    if ($line -match '^\s*signInAudience\s*:\s*(.+)\s*$')      { $cur.signInAudience = $matches[1].Trim(); continue }

    if ($line -match $HitPattern) {
      $hits += [pscustomobject]@{
        line          = $i
        hitLine       = $line.Trim()
        appDisplayName= $cur.appDisplayName
        displayName   = $cur.displayName
        appId         = $cur.appId
        id            = $cur.id
        signInAudience= $cur.signInAudience
      }
    }
  }

  Export-CsvAlways -Path $OutCsv -Data $hits
}

function Parse-PastedObjects {
  param([Parameter(Mandatory=$true)][string]$Path)

  # Parses blocks like:
  # key : value
  # (blank line)
  # key : value
  $objs = @()
  $cur = @{}
  $lineNo = 0
  $startLine = 0

  foreach ($line in (Get-Content -LiteralPath $Path)) {
    $lineNo++

    # object boundary: blank line ends a block IF we have an id
    if ([string]::IsNullOrWhiteSpace($line)) {
      if ($cur.ContainsKey("id")) {
        $cur["_startLine"] = $startLine
        $objs += [pscustomobject]$cur
        $cur = @{}
        $startLine = 0
      }
      continue
    }

    # parse "key : value" (powershell format-list style)
    if ($line -match '^\s*([A-Za-z0-9_@.\-]+)\s*:\s*(.*)\s*$') {
      $k = $matches[1]
      $v = $matches[2]
      if (-not $startLine) { $startLine = $lineNo }
      # store first occurrence; ignore repeats to keep stable
      if (-not $cur.ContainsKey($k)) { $cur[$k] = $v }
      continue
    }
  }

  # flush last object if file didn't end with blank line
  if ($cur.ContainsKey("id")) {
    $cur["_startLine"] = $startLine
    $objs += [pscustomobject]$cur
  }

  return $objs
}

function Is-Guid([string]$s) {
  if ([string]::IsNullOrWhiteSpace($s)) { return $false }
  return $s -match '^[0-9a-fA-F-]{36}$'
}

# ----------------------------
# 0) Always generate parsed_upns_emails.txt (you said this is valuable)
# ----------------------------
$emails = Select-String -Path $in -Pattern '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}' -AllMatches |
  ForEach-Object { $_.Matches.Value } | Sort-Object -Unique
Set-Text -Path $ParsedUpnsOut -Lines $emails

# ----------------------------
# 1) Parse pasted output blocks into objects
# ----------------------------
$objs = Parse-PastedObjects -Path $in

# ----------------------------
# 2) Classify and output base CSVs (these were missing in v10)
# ----------------------------
$users = @()
$groups = @()
$roles = @()
$appRegs = @()
$svcPrincipals = @()

foreach ($o in $objs) {
  # Normalize a few likely fields
  $id  = $o.id
  $appId = $o.appId
  $displayName = $o.displayName
  $upn = $o.userPrincipalName
  if (-not $upn -and $o.upn) { $upn = $o.upn }

  # Role object
  if ($o.PSObject.Properties.Name -contains "roleTemplateId") {
    $roles += [pscustomobject]@{
      id             = $id
      displayName    = $displayName
      roleTemplateId = $o.roleTemplateId
      startLine      = $o._startLine
    }
    continue
  }

  # User object
  if ($o.PSObject.Properties.Name -contains "userPrincipalName" -or $o.PSObject.Properties.Name -contains "upn") {
    $users += [pscustomobject]@{
      id                = $id
      displayName       = $displayName
      userPrincipalName = $upn
      mail              = $o.mail
      accountEnabled    = $o.accountEnabled
      userType          = $o.userType
      onPremisesSid     = $o.onprem_sid
      startLine         = $o._startLine
    }
    continue
  }

  # Group object (your sample shows these keys)
  $looksGroup =
    ($o.PSObject.Properties.Name -contains "securityEnabled") -or
    ($o.PSObject.Properties.Name -contains "mailEnabled") -or
    ($o.PSObject.Properties.Name -contains "groupTypes") -or
    ($o.PSObject.Properties.Name -contains "membershipRule") -or
    ($o.PSObject.Properties.Name -contains "onPremisesSamAccountName")

  if ($looksGroup) {
    $groups += [pscustomobject]@{
      id                            = $id
      displayName                   = $displayName
      description                   = $o.description
      mail                          = $o.mail
      mailEnabled                   = $o.mailEnabled
      securityEnabled               = $o.securityEnabled
      groupTypes                    = $o.groupTypes
      isAssignableToRole            = $o.isAssignableToRole
      membershipRule                = $o.membershipRule
      membershipRuleProcessingState = $o.membershipRuleProcessingState
      onPremisesSyncEnabled         = $o.onPremisesSyncEnabled
      onPremisesSamAccountName      = $o.onPremisesSamAccountName
      onPremisesSecurityIdentifier  = $o.onPremisesSecurityIdentifier
      createdDateTime               = $o.createdDateTime
      startLine                     = $o._startLine
    }
    continue
  }

  # Service principal object
  if (($o.PSObject.Properties.Name -contains "servicePrincipalType") -and (Is-Guid $appId)) {
    $svcPrincipals += [pscustomobject]@{
      id                 = $id
      appId              = $appId
      displayName        = $displayName
      appDisplayName     = $o.appDisplayName
      servicePrincipalType = $o.servicePrincipalType
      appOwnerOrganizationId = $o.appOwnerOrganizationId
      publisherName      = $o.publisherName
      accountEnabled     = $o.accountEnabled
      signInAudience     = $o.signInAudience
      replyUrls          = $o.replyUrls
      startLine          = $o._startLine
    }
    continue
  }

  # App registration object (best-effort: has appId but not servicePrincipalType)
  if ((Is-Guid $appId) -and -not ($o.PSObject.Properties.Name -contains "servicePrincipalType")) {
    $pwd = $o.passwordCredentials
    $pwdPresent = $false
    if ($null -ne $pwd -and $pwd.Trim() -ne "" -and $pwd.Trim() -ne "{}" -and $pwd.Trim() -ne "@{}") { $pwdPresent = $true }

    $appRegs += [pscustomobject]@{
      id             = $id
      appId          = $appId
      displayName    = $displayName
      publisherDomain= $o.publisherDomain
      signInAudience = $o.signInAudience
      passwordCredentialsPresent = $pwdPresent
      createdDateTime= $o.createdDateTime
      startLine      = $o._startLine
    }
    continue
  }
}

# Always create these CSVs even if empty
Export-CsvAlways -Path $UsersOut  -Data ($users | Sort-Object userPrincipalName, id -Unique)
Export-CsvAlways -Path $GroupsOut -Data ($groups | Sort-Object displayName, id -Unique)
Export-CsvAlways -Path $RolesOut  -Data ($roles | Sort-Object displayName, id -Unique)
Export-CsvAlways -Path $AppsOut   -Data ($appRegs | Sort-Object displayName, appId, id -Unique)
Export-CsvAlways -Path $SPsOut    -Data ($svcPrincipals | Sort-Object displayName, appId, id -Unique)

# dynamic groups CSV
$dyn = $groups | Where-Object { $_.membershipRule -and $_.membershipRule.Trim() -ne "" } |
  Select-Object id,displayName,membershipRule,membershipRuleProcessingState,groupTypes,securityEnabled,mailEnabled,onPremisesSyncEnabled,startLine
Export-CsvAlways -Path $DynGroupsOut -Data ($dyn | Sort-Object displayName, id -Unique)

# ----------------------------
# 3) Keep your 6 HIT CSVs (context-aware, works on pasted output)
# ----------------------------
Emit-ContextHitsFromTextBlock -Path $in -HitPattern '(?i)\bvalue\s*=\s*user_impersonation\b' -OutCsv $UserImpOut
Emit-ContextHitsFromTextBlock -Path $in -HitPattern '(?i)^\s*passwordCredentials\s*:\s*' -OutCsv $PwdCredsOut
Emit-ContextHitsFromTextBlock -Path $in -HitPattern '(?i)\bpersonal\b' -OutCsv $PersonalOut

$weakPattern  = Build-AltPattern -Terms $HighRiskPerms
$juicyPattern = Build-AltPattern -Terms $JuicyKeywords
$reportPattern = '(?i)(/reports/|Reports\.Read|report(s)?\b|Report Message|Teams Work Report|Reporting|Analytics)'

Emit-ContextHitsFromTextBlock -Path $in -HitPattern $weakPattern  -OutCsv $WeakPermsOut
Emit-ContextHitsFromTextBlock -Path $in -HitPattern $juicyPattern -OutCsv $JuicyOut
Emit-ContextHitsFromTextBlock -Path $in -HitPattern $reportPattern -OutCsv $ReportingOut

# ----------------------------
# 4) SharePoint/OneDrive URLs (simple extraction)
# ----------------------------
$spUrls = Select-String -Path $in -Pattern 'https?://[^\s"''<>]*sharepoint\.com[^\s"''<>]*|https?://[^\s"''<>]*-my\.sharepoint\.com[^\s"''<>]*|https?://[^\s"''<>]*onedrive\.[^\s"''<>]*' -AllMatches |
  ForEach-Object { $_.Matches.Value } | Sort-Object -Unique
Set-Text -Path $SPSitesOut -Lines $spUrls

# ----------------------------
# 5) Conditional Access capture into ONE file (text mode)
# ----------------------------
$capLines = Select-String -Path $in -Pattern '(?i)conditionalAccess|conditional access|/identity/conditionalAccess/policies|grantControls|sessionControls|signInRiskLevels|userRiskLevels|includeUsers|excludeUsers|includeApplications|excludeApplications|includeLocations|excludeLocations|displayName\s*:\s*|state\s*:\s*' -Context 0,10 |
  ForEach-Object { $_.ToString() }
Set-Text -Path $CapOut -Lines $capLines
