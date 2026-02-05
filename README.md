# Graph Token Recon & Enumeration Helper

PowerShell helper for token-based Microsoft Graph reconnaissance. Reuses delegated access tokens to safely enumerate users, groups, applications, roles, Conditional Access policies, and reports with built-in paging and throttling handling.

## Overview

This script is designed for authorized security assessments where a delegated Microsoft Graph access token is already available (for example, from GraphRunner or similar tooling). It avoids `Connect-MgGraph` and instead performs direct Microsoft Graph API calls using a supplied bearer token.

## Features

- Reuses existing delegated Microsoft Graph access tokens
- Handles large datasets with automatic `@odata.nextLink` paging
- Implements basic 429 (TooManyRequests) throttling handling with backoff
- Validates token context via `/me` and `/organization`
- Enumerates common high-value directory objects as permitted by the token and tenant controls

## Enumerated Resources

Depending on granted scopes and tenant policy enforcement, the script can enumerate:

- Users
- Groups and group membership
- Applications and service principals
- Directory roles and role membership
- Conditional Access policies
- Tenant-level organizational information
- Select Microsoft 365 reporting endpoints

## Intended Use

- Token capability validation during authorized engagements
- Lightweight Microsoft Graph reconnaissance without SDK dependencies
- Controlled enumeration prior to running heavier tooling

## Requirements

- PowerShell 7+
- Valid delegated Microsoft Graph access token

## Usage

1. Obtain a delegated Microsoft Graph access token and store it in a variable (for example, `$tokens.access_token`).
2. Update the script to reference the token variable.
3. Execute the desired enumeration functions.

All output is returned as parsed JSON objects and can be piped to standard PowerShell cmdlets for filtering or export.

## Disclaimer

This tool is intended for use in environments where you have explicit authorization. Unauthorized use against tenants or data you do not own or manage is prohibited.
