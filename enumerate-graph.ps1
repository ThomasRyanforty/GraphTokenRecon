<# Direct Graph calls with GraphRunner access token
Import-Module .\GraphRunner.ps1
Get-GraphTokens
..
"You have signed in to the Microsoft Office application on your device. You may now close this window.”
#>
# Import-Module .\GraphRunner.ps1, Get-GraphTokens, authenticate to Microsoft Office, then run this script
# --- Setup: headers + helper (handles JSON + paging + basic 429 backoff) ---
$accessToken = $tokens.access_token
$H = @{ Authorization = "Bearer $accessToken" }

function Invoke-GraphGet {
  param([Parameter(Mandatory=$true)][string]$Url)
  $maxRetries = 6; $delay = 2
  for ($i=0; $i -le $maxRetries; $i++) {
    try {
      return Invoke-RestMethod -Method GET -Uri $Url -Headers $H -ErrorAction Stop
    } catch {
      $resp = $_.Exception.Response
      if ($resp -and $resp.StatusCode.value__ -eq 429) {
        $ra = $resp.Headers["Retry-After"]
        if ($ra -and ($ra -match '^\d+$')) { $delay = [int]$ra }
        Start-Sleep -Seconds $delay; $delay = [Math]::Min($delay*2,60); continue
      }
      throw
    }
  }
  throw "429 throttled after retries: $Url"
}

function Invoke-GraphGetAll {
  param([Parameter(Mandatory=$true)][string]$Url)
  $out = @()
  do {
    $r = Invoke-GraphGet -Url $Url
    if ($r.value) { $out += $r.value } else { return $r }
    $Url = $r.'@odata.nextLink'
  } while ($Url)
  $out
}

# --- 1) Confirm token scopes + identity context (no extra perms needed) ---
Invoke-GraphGet "https://graph.microsoft.com/v1.0/me"
Invoke-GraphGet "https://graph.microsoft.com/v1.0/organization"

# --- 2) Users enumeration (requires User.Read.All or Directory.Read.All for full list) ---
Invoke-GraphGetAll "https://graph.microsoft.com/v1.0/users?$select=id,displayName,userPrincipalName,userType,accountEnabled,onPremisesSyncEnabled&$top=999"

# --- 3) Groups + membership (requires Group.Read.All) ---
Invoke-GraphGetAll "https://graph.microsoft.com/v1.0/groups?$select=id,displayName,mailEnabled,securityEnabled,groupTypes,onPremisesSyncEnabled&$top=999"
# Example: members of a specific group
# Invoke-GraphGetAll "https://graph.microsoft.com/v1.0/groups/<GROUP_ID>/members?$select=id,displayName,userPrincipalName&$top=999"

# --- 4) Applications + service principals (requires Directory.Read.All / Application.Read.All depending) ---
Invoke-GraphGetAll "https://graph.microsoft.com/v1.0/applications?$select=id,appId,displayName,createdDateTime&$top=999"
Invoke-GraphGetAll "https://graph.microsoft.com/v1.0/servicePrincipals?$select=id,appId,displayName,servicePrincipalType&$top=999"

# --- 5) Conditional Access policies (requires Policy.Read.All / or the tool’s specific requirements; try it) ---
Invoke-GraphGetAll "https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies?$top=999"

# --- 6) Directory roles + assignments (helps explain what “actually works”) ---
Invoke-GraphGetAll "https://graph.microsoft.com/v1.0/directoryRoles?$select=id,displayName&$top=999"
# Example: members of a role
# Invoke-GraphGetAll "https://graph.microsoft.com/v1.0/directoryRoles/<ROLE_ID>/members?$select=id,displayName,userPrincipalName&$top=999"

# --- 7) Reports (requires Reports.Read.All; availability varies) ---
Invoke-GraphGet "https://graph.microsoft.com/v1.0/reports/getOffice365ActiveUserDetail(period='D7')"

# --- 8) Mailbox checks are high impact; only run if explicitly in-scope ---
# List recent messages in your own mailbox (Mail.ReadWrite)
# Invoke-GraphGetAll "https://graph.microsoft.com/v1.0/me/messages?$top=25&$select=receivedDateTime,subject,from"

# --- 9) Quick “what do I have access to” probes (helps map scope->endpoint reality) ---
$probe = @(
  "https://graph.microsoft.com/v1.0/users?$top=1",
  "https://graph.microsoft.com/v1.0/groups?$top=1",
  "https://graph.microsoft.com/v1.0/applications?$top=1",
  "https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies?$top=1"
)
$probe | % { try { "$_ => OK" | Out-Host; Invoke-GraphGet $_ | Out-Null } catch { "$_ => $($_.Exception.Message)" | Out-Host } }
