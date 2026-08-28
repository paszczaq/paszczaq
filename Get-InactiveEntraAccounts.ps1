<#
.SYNOPSIS
    Generuje raport nieaktywnych kont z Entra ID (Azure AD) na podstawie
    daty ostatniego logowania (signInActivity).

.DESCRIPTION
    Skrypt korzysta z Microsoft Graph PowerShell SDK i właściwości
    signInActivity, która jest dostępna w planach:
      - Microsoft 365 Business Premium (zawiera Entra ID P1)
      - Entra ID P1 / P2
    signInActivity NIE jest dostępne dla darmowego Entra ID (Free),
    dlatego wymagany jest jeden z powyższych planów.

    Raport zawiera konta, które nie logowały się od co najmniej X dni
    (domyślnie 60) oraz konta, które nigdy się nie logowały.

.PARAMETER InactiveDays
    Liczba dni bez logowania kwalifikująca konto jako nieaktywne. Domyślnie 60.

.PARAMETER IncludeNeverSignedIn
    Jeśli ustawione, do raportu trafią również konta, które nigdy się nie logowały.

.PARAMETER OnlyEnabledAccounts
    Jeśli ustawione, raport obejmie wyłącznie konta włączone (accountEnabled = true).

.PARAMETER ExcludeGuests
    Jeśli ustawione, pomija konta gościnne (userType = Guest).

.PARAMETER OutputPath
    Ścieżka do pliku CSV. Domyślnie tworzy plik na pulpicie / w katalogu bieżącym.

.EXAMPLE
    .\Get-InactiveEntraAccounts.ps1 -InactiveDays 60 -IncludeNeverSignedIn -OnlyEnabledAccounts

.NOTES
    Autor:   Jakub Paszkowski
    Wymaga:  Microsoft.Graph PowerShell SDK
             Install-Module Microsoft.Graph -Scope CurrentUser
    Uprawnienia (delegowane): User.Read.All, AuditLog.Read.All, Directory.Read.All
#>

[CmdletBinding()]
param(
    [int]    $InactiveDays          = 60,
    [switch] $IncludeNeverSignedIn,
    [switch] $OnlyEnabledAccounts,
    [switch] $ExcludeGuests,
    [string] $OutputPath = (Join-Path -Path (Get-Location) -ChildPath ("InactiveEntraAccounts_{0}.csv" -f (Get-Date -Format 'yyyyMMdd_HHmmss')))
)

# ------------------------------------------------------------------
# 1. Sprawdzenie i import modułu Microsoft.Graph
# ------------------------------------------------------------------
$requiredModules = @('Microsoft.Graph.Authentication','Microsoft.Graph.Users')
foreach ($module in $requiredModules) {
    if (-not (Get-Module -ListAvailable -Name $module)) {
        Write-Warning "Brak modułu '$module'. Instaluję dla bieżącego użytkownika..."
        Install-Module $module -Scope CurrentUser -Force -AllowClobber
    }
}
Import-Module Microsoft.Graph.Authentication -ErrorAction Stop
Import-Module Microsoft.Graph.Users          -ErrorAction Stop

# ------------------------------------------------------------------
# 2. Połączenie z Microsoft Graph
# ------------------------------------------------------------------
Write-Host "Łączenie z Microsoft Graph..." -ForegroundColor Cyan
Connect-MgGraph -Scopes 'User.Read.All','AuditLog.Read.All','Directory.Read.All' -NoWelcome

# signInActivity jest dostępne w v1.0, ale dla pewności/kompletności użyjemy beta
# (v1.0 również działa - w razie potrzeby zmień na 'v1.0')
Select-MgProfile -Name 'beta' -ErrorAction SilentlyContinue

# ------------------------------------------------------------------
# 3. Pobranie użytkowników wraz z aktywnością logowania
# ------------------------------------------------------------------
$thresholdDate = (Get-Date).AddDays(-$InactiveDays)
Write-Host ("Data graniczna nieaktywności: {0:yyyy-MM-dd} (>{1} dni bez logowania)" -f $thresholdDate, $InactiveDays) -ForegroundColor Cyan

$properties = @(
    'Id','DisplayName','UserPrincipalName','UserType','AccountEnabled',
    'CreatedDateTime','SignInActivity','AssignedLicenses','Mail','Department','JobTitle'
)

Write-Host "Pobieranie kont z Entra ID (może chwilę potrwać dla dużych tenantów)..." -ForegroundColor Cyan
$allUsers = Get-MgUser -All -Property $properties -PageSize 999 -ConsistencyLevel eventual `
    | Select-Object $properties

Write-Host ("Pobrano łącznie kont: {0}" -f $allUsers.Count) -ForegroundColor Green

# ------------------------------------------------------------------
# 4. Filtrowanie kont nieaktywnych
# ------------------------------------------------------------------
$report = foreach ($user in $allUsers) {

    # Filtry wstępne
    if ($OnlyEnabledAccounts -and -not $user.AccountEnabled) { continue }
    if ($ExcludeGuests -and $user.UserType -eq 'Guest')      { continue }

    $lastSignIn      = $user.SignInActivity.LastSignInDateTime
    $lastNonInteractive = $user.SignInActivity.LastNonInteractiveSignInDateTime

    # Ustalenie "najświeższej" aktywności (interaktywnej lub nie)
    $effectiveLast = $null
    if ($lastSignIn -and $lastNonInteractive) {
        $effectiveLast = if ($lastSignIn -gt $lastNonInteractive) { $lastSignIn } else { $lastNonInteractive }
    } elseif ($lastSignIn) {
        $effectiveLast = $lastSignIn
    } elseif ($lastNonInteractive) {
        $effectiveLast = $lastNonInteractive
    }

    $neverSignedIn = -not $effectiveLast

    if ($neverSignedIn) {
        if (-not $IncludeNeverSignedIn) { continue }
        $daysInactive = $null
        $status       = 'Nigdy nie logowano'
    }
    else {
        if ($effectiveLast -gt $thresholdDate) { continue }  # konto aktywne - pomijamy
        $daysInactive = [math]::Round(((Get-Date) - $effectiveLast).TotalDays)
        $status       = 'Nieaktywne'
    }

    # Rozpoznanie planu licencyjnego (P1 vs P2 vs Business Premium)
    $skuIds = $user.AssignedLicenses.SkuId
    $hasLicense = ($skuIds | Measure-Object).Count -gt 0

    [PSCustomObject]@{
        DisplayName            = $user.DisplayName
        UserPrincipalName      = $user.UserPrincipalName
        Mail                   = $user.Mail
        Department             = $user.Department
        JobTitle               = $user.JobTitle
        UserType               = $user.UserType
        AccountEnabled         = $user.AccountEnabled
        LastInteractiveSignIn  = $lastSignIn
        LastNonInteractiveSignIn = $lastNonInteractive
        EffectiveLastSignIn    = $effectiveLast
        DaysInactive           = $daysInactive
        Status                 = $status
        Licensed               = $hasLicense
        CreatedDateTime        = $user.CreatedDateTime
        UserId                 = $user.Id
    }
}

# ------------------------------------------------------------------
# 5. Eksport wyników
# ------------------------------------------------------------------
$sorted = $report | Sort-Object -Property @{Expression='DaysInactive';Descending=$true}

$sorted | Export-Csv -Path $OutputPath -NoTypeInformation -Encoding UTF8 -Delimiter ';'

Write-Host ""
Write-Host ("Znaleziono nieaktywnych kont: {0}" -f ($sorted | Measure-Object).Count) -ForegroundColor Yellow
Write-Host ("Raport zapisano: {0}" -f $OutputPath) -ForegroundColor Green

# Podsumowanie na ekranie
$sorted | Select-Object DisplayName, UserPrincipalName, EffectiveLastSignIn, DaysInactive, Status, AccountEnabled |
    Format-Table -AutoSize

Disconnect-MgGraph | Out-Null
