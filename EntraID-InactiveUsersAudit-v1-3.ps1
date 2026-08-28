<#
.SYNOPSIS
    Entra ID Inactive Users Audit Script
    Audyt kont nieaktywnych przez ponad 60 dni w Entra ID (Azure AD)
    
.DESCRIPTION
    Skrypt analizuje wszystkich uzytkownikow w Entra ID i identyfikuje konta,
    ktore nie logowaly sie przez okreslony czas (domylnie 60 dni).
    Uzywa Sign-In Logs z AuditLog zamiast SignInActivity.
    
    Wymagania:
    - Modul Microsoft.Graph (wersja 2.0+)
    - Uprawnienia: User.Read.All, AuditLog.Read.All, Directory.Read.All
    - Polaczenie z Microsoft Graph
    - Microsoft 365 Audit Logs dostepne (wymaga licencji Azure AD Premium P1/P2 lub E3/E5)
    
.USAGE
    Connect-MgGraph -Scopes "User.Read.All", "AuditLog.Read.All", "Directory.Read.All"
    .\EntraID-InactiveUsersAudit.ps1 -OutputPath "C:\Reports\EntraID-InactiveUsers-$(Get-Date -Format 'yyyyMMdd').html"
    
    # Zmiana okresu nieaktywnosci
    .\EntraID-InactiveUsersAudit.ps1 -InactiveDays 90
    
.NOTES
    Wersja: 2.0
    Data: 2026-08-25
    Zgodny z Microsoft Security Baseline - Identity Management
    Zmienione podejscie: uzywa Sign-In Logs zamiast SignInActivity
#>

param(
    [string]$OutputPath = ".\EntraID-InactiveUsersReport-$(Get-Date -Format 'yyyyMMdd-HHmm').html",
    [int]$InactiveDays = 60,
    [switch]$IncludeDisabled = $true,
    [switch]$ExportToCSV = $true,
    [switch]$ExcludeServiceAccounts = $true,
    [switch]$DebugMode = $false
)

# Import modulu Microsoft.Graph
if (!(Get-Module -ListAvailable -Name Microsoft.Graph)) {
    Write-Warning "Modul Microsoft.Graph nie jest zainstalowany. Instalowanie..."
    Install-Module -Name Microsoft.Graph -Force -AllowClobber -Scope CurrentUser
}

# Import potrzebnych modulow
Import-Module Microsoft.Graph.Users -ErrorAction Stop
Import-Module Microsoft.Graph.Identity.SignIns -ErrorAction Stop

# Sprawdzenie polaczenia z Microsoft Graph
try {
    $context = Get-MgContext
    if (!$context -or !$context.Account) {
        throw "Brak aktywnego polaczenia z Microsoft Graph. Uruchom: Connect-MgGraph"
    }
    Write-Host "Polaczono z Microsoft Graph: $($context.Account)" -ForegroundColor Green
    Write-Host "Tenant: $($context.TenantId)" -ForegroundColor Cyan
}
catch {
    Write-Error "Blad polaczenia z Microsoft Graph. Uruchom najpierw: Connect-MgGraph -Scopes `"User.Read.All`", `"AuditLog.Read.All`", `"Directory.Read.All`""
    exit 1
}

# Inicjalizacja
$timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
$tenantDomain = (Get-MgContext).TenantId
$inactiveThreshold = (Get-Date).AddDays(-$InactiveDays)
$allUsers = @()
$inactiveUsers = @()
$activeUsers = @()
$disabledUsers = @()
$neverLoggedInUsers = @()

Write-Host "Rozpoczynanie audytu kont w Entra ID..." -ForegroundColor Cyan
Write-Host "Data audytu: $timestamp" -ForegroundColor Cyan
Write-Host "Pró¿³³ nieaktywnosci: $InactiveDays dni" -ForegroundColor Cyan
Write-Host "Data graniczna: $inactiveThreshold" -ForegroundColor Cyan
Write-Host "----------------------------------------" -ForegroundColor Cyan

# ============================================
# 1. POBIERANIE WSZYSTKICH UZYTKOWNIKOW
# ============================================
Write-Host "`n[1/4] Pobieranie listy wszystkich uzytkownikow..." -ForegroundColor Yellow

try {
    Write-Host "  Pobieranie uzytkownikow z Microsoft Graph..." -ForegroundColor Gray
    
    # Pobierz wszystkich uzytkownikow
    $allUsers = Get-MgUser -All -Property DisplayName, UserPrincipalName, AccountEnabled, CreatedDateTime, LastPasswordChangeDateTime, Id, UserType, OnPremisesSyncEnabled
    
    Write-Host "  Znaleziono $($allUsers.Count) uzytkownikow" -ForegroundColor Green
    
    # Filtrowanie (opcjonalne)
    if ($ExcludeServiceAccounts) {
        $serviceAccountKeywords = @("svc_", "service", "automation", "bot", "app_", "sp_")
        $filteredUsers = $allUsers | Where-Object {
            $upn = $_.UserPrincipalName.ToLower()
            $displayName = $_.DisplayName.ToLower()
            -not ($serviceAccountKeywords | Where-Object { $upn -like "*$_*" -or $displayName -like "*$_*" })
        }
        Write-Host "  Po wykluczeniu kont serwisowych: $($filteredUsers.Count) uzytkownikow" -ForegroundColor Gray
        $allUsers = $filteredUsers
    }
}
catch {
    Write-Error "Blad podczas pobierania uzytkownikow: $_"
    exit 1
}

# ============================================
# 2. POBIERANIE SIGN-IN LOGS
# ============================================
Write-Host "`n[2/4] Pobieranie Sign-In Logs z ostatnich $InactiveDays dni..." -ForegroundColor Yellow

try {
    Write-Host "  Pobieranie logow logowania z Microsoft Graph..." -ForegroundColor Gray
    
    # Pobierz wszystkie sign-in logs z ostatnich InactiveDays dni
    $filterDate = $inactiveThreshold.ToString("yyyy-MM-ddTHH:mm:ssZ")
    $signInLogs = Get-MgAuditLogSignIn -Filter "createdDateTime ge $filterDate" -All
    
    Write-Host "  Znaleziono $($signInLogs.Count) logow logowania" -ForegroundColor Green
    
    # Zbuduj slownik: userId -> lastSignInDateTime
    $userLastSignIn = @{}
    
    foreach ($log in $signInLogs) {
        $userId = $log.UserId
        $createdDateTime = $log.CreatedDateTime
        
        if ($userId -and $createdDateTime) {
            if (!$userLastSignIn.ContainsKey($userId)) {
                $userLastSignIn[$userId] = $createdDateTime
            }
            else {
                # Jezeli to logowanie jest nowsze, zaktualizuj
                if ($createdDateTime -gt $userLastSignIn[$userId]) {
                    $userLastSignIn[$userId] = $createdDateTime
                }
            }
        }
    }
    
    Write-Host "  Unikalnych uzytkownikow z logowaniami: $($userLastSignIn.Count)" -ForegroundColor Green
}
catch {
    Write-Warning "Blad podczas pobierania Sign-In Logs: $_"
    Write-Host "  UWAGA: Sign-In Logs wymagaja licencji Azure AD Premium P1/P2 lub E3/E5" -ForegroundColor Yellow
    Write-Host "  Alternatywnie: uzyj Azure AD Reporting API lub Azure Monitor" -ForegroundColor Yellow
    $userLastSignIn = @{}
}

# ============================================
# 3. ANALIZA NIEAKTYWNYCH KONT
# ============================================
Write-Host "`n[3/4] Analiza nieaktywnych kont..." -ForegroundColor Yellow

if ($DebugMode) {
    Write-Host "`n=== DEBUG MODE ===" -ForegroundColor Magenta
}

foreach ($user in $allUsers) {
    $accountEnabled = $user.AccountEnabled
    $createdDateTime = $user.CreatedDateTime
    $userId = $user.Id
    $userUPN = $user.UserPrincipalName
    
    # Pobierz ostatnie logowanie ze slownika
    $lastSignIn = $null
    if ($userLastSignIn.ContainsKey($userId)) {
        $lastSignIn = $userLastSignIn[$userId]
    }
    
    # Oblicz dni od ostatniego logowania
    if ($lastSignIn) {
        try {
            $lastSignInDate = [datetime]$lastSignIn
            $daysSinceLastSignIn = [int]((Get-Date) - $lastSignInDate).TotalDays
            
            if ($DebugMode) {
                Write-Host "  DEBUG: $userUPN - LastSignIn: $lastSignInDate, Days: $daysSinceLastSignIn" -ForegroundColor Cyan
            }
        }
        catch {
            Write-Verbose "Blad konwersji daty dla $userUPN : $_"
            $daysSinceLastSignIn = $null
        }
    }
    else {
        $daysSinceLastSignIn = $null
        
        if ($DebugMode) {
            Write-Host "  DEBUG: $userUPN - LastSignIn: NULL (brak w Sign-In Logs)" -ForegroundColor DarkGray
        }
    }
    
    # Oblicz dni od utworzenia
    if ($createdDateTime) {
        try {
            $createdDate = [datetime]$createdDateTime
            $daysSinceCreation = [int]((Get-Date) - $createdDate).TotalDays
        }
        catch {
            $daysSinceCreation = $null
        }
    }
    else {
        $daysSinceCreation = $null
    }
    
    # Okreslenie statusu konta
    $status = ""
    $riskLevel = ""
    $recommendation = ""
    
    # Sprawdzenie czy konto jest wylaczone
    if ($accountEnabled -eq $false) {
        $status = "Disabled"
        $riskLevel = "Informational"
        $recommendation = "Konto wylaczone - rozwaz usuniecie jesli nie jest potrzebne"
        $disabledUsers += $user
    }
    # Sprawdzenie czy nigdy sie nie logowal
    elseif (!$lastSignIn -or $daysSinceLastSignIn -eq $null) {
        $status = "NeverLoggedIn"
        $riskLevel = "Medium"
        $recommendation = "Konto nigdy sie nie logowalo (lub brak logow) - weryfikuj czy jest potrzebne"
        $neverLoggedInUsers += $user
        
        if ($DebugMode) {
            Write-Host "  ==> NEVER LOGGED IN: $userUPN" -ForegroundColor Yellow
        }
    }
    # Sprawdzenie czy ostatnie logowanie bylo przed progiem nieaktywnosci
    elseif ($lastSignInDate -lt $inactiveThreshold) {
        $status = "Inactive"
        $daysInactive = $daysSinceLastSignIn
        
        if ($DebugMode) {
            Write-Host "  ==> INACTIVE: $userUPN - $daysInactive dni" -ForegroundColor Yellow
        }
        
        if ($daysInactive -gt ($InactiveDays * 2)) {
            $riskLevel = "High"
            $recommendation = "Konto nieaktywne od ponad $daysInactive dni - rozwaz wylaczenie lub usuniecie"
        }
        elseif ($daysInactive -gt $InactiveDays) {
            $riskLevel = "Medium"
            $recommendation = "Konto nieaktywne od $daysInactive dni - weryfikuj czy jest nadal potrzebne"
        }
        else {
            $riskLevel = "Low"
            $recommendation = "Konto nieaktywne od $daysInactive dni - monitoruj"
        }
        
        $inactiveUsers += $user
    }
    else {
        $status = "Active"
        $riskLevel = "Informational"
        $recommendation = "Konto aktywne"
        $activeUsers += $user
        
        if ($DebugMode) {
            Write-Host "  ==> ACTIVE: $userUPN - ostatnie logowanie: $daysSinceLastSignIn dni temu" -ForegroundColor Green
        }
    }
    
    # Dodaj dodatkowe wlasciwosci
    $user | Add-Member -NotePropertyName "Status" -NotePropertyValue $status -Force
    $user | Add-Member -NotePropertyName "RiskLevel" -NotePropertyValue $riskLevel -Force
    $user | Add-Member -NotePropertyName "Recommendation" -NotePropertyValue $recommendation -Force
    $user | Add-Member -NotePropertyName "DaysSinceLastSignIn" -NotePropertyValue $daysSinceLastSignIn -Force
    $user | Add-Member -NotePropertyName "DaysSinceCreation" -NotePropertyValue $daysSinceCreation -Force
    $user | Add-Member -NotePropertyName "LastSignInDateTime" -NotePropertyValue $lastSignIn -Force
}

Write-Host "  Analiza zakonczona" -ForegroundColor Green
Write-Host "  - Aktywne: $($activeUsers.Count)" -ForegroundColor Green
Write-Host "  - Nieaktywne (> $InactiveDays dni): $($inactiveUsers.Count)" -ForegroundColor Yellow
Write-Host "  - Nigdy nie logowane: $($neverLoggedInUsers.Count)" -ForegroundColor DarkYellow
Write-Host "  - Wylaczone: $($disabledUsers.Count)" -ForegroundColor Gray

if ($DebugMode) {
    Write-Host "`n=== KONIEC DEBUG MODE ===" -ForegroundColor Magenta
}

# ============================================
# 4. GENEROWANIE RAPORTU
# ============================================
Write-Host "`n[4/4] Generowanie raportu..." -ForegroundColor Yellow

# Posortuj nieaktywnych uzytkownikow po dniach nieaktywnosci
$sortedInactiveUsers = $inactiveUsers | Sort-Object -Property DaysSinceLastSignIn -Descending
$sortedNeverLoggedInUsers = $neverLoggedInUsers | Sort-Object -Property CreatedDateTime

# Oblicz statystyki
$totalUsers = $allUsers.Count
$activeCount = $activeUsers.Count
$inactiveCount = $inactiveUsers.Count
$neverLoggedInCount = $neverLoggedInUsers.Count
$disabledCount = $disabledUsers.Count
$highRiskCount = ($inactiveUsers | Where-Object { $_.RiskLevel -eq 'High' }).Count
$mediumRiskCount = ($inactiveUsers | Where-Object { $_.RiskLevel -eq 'Medium' }).Count

Write-Host "`n========================================" -ForegroundColor Cyan
Write-Host "PODSUMOWANIE AUDYTU KONT" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "`nLiczba wszystkich kont: $totalUsers" -ForegroundColor White
Write-Host "  - Aktywne: $activeCount" -ForegroundColor Green
Write-Host "  - Nieaktywne (> $InactiveDays dni): $inactiveCount" -ForegroundColor Yellow
Write-Host "  - Nigdy nie logowane: $neverLoggedInCount" -ForegroundColor DarkYellow
Write-Host "  - Wylaczone: $disabledCount" -ForegroundColor Gray
Write-Host "`nPoziomy ryzyka:" -ForegroundColor White
Write-Host "  - High Risk: $highRiskCount" -ForegroundColor Red
Write-Host "  - Medium Risk: $mediumRiskCount" -ForegroundColor DarkYellow
Write-Host "  - Low Risk: $($inactiveUsers.Count - $highRiskCount - $mediumRiskCount)" -ForegroundColor Yellow

# Generowanie HTML
$htmlContent = @"
<!DOCTYPE html>
<html lang="pl">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Entra ID - Inactive Users Audit Report</title>
    <style>
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            margin: 0;
            padding: 20px;
            background-color: #f5f5f5;
            color: #333;
        }
        .container {
            max-width: 1400px;
            margin: 0 auto;
            background: white;
            padding: 30px;
            border-radius: 8px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
        }
        h1 {
            color: #0078d4;
            border-bottom: 3px solid #0078d4;
            padding-bottom: 10px;
        }
        h2 {
            color: #2b88d8;
            margin-top: 30px;
            border-left: 4px solid #2b88d8;
            padding-left: 15px;
        }
        .summary {
            background: #e6f3ff;
            padding: 20px;
            border-radius: 6px;
            margin: 20px 0;
            border-left: 5px solid #0078d4;
        }
        .alert-box {
            background: #f8d7da;
            border: 1px solid #f5c6cb;
            padding: 15px;
            margin: 15px 0;
            border-radius: 6px;
        }
        .alert-title {
            font-weight: bold;
            color: #721c24;
            margin-bottom: 10px;
        }
        .summary-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 15px;
            margin-top: 15px;
        }
        .stat-card {
            background: white;
            padding: 15px;
            border-radius: 6px;
            text-align: center;
            box-shadow: 0 2px 5px rgba(0,0,0,0.1);
        }
        .stat-number {
            font-size: 2em;
            font-weight: bold;
        }
        .stat-label {
            color: #666;
            font-size: 0.9em;
        }
        table {
            width: 100%;
            border-collapse: collapse;
            margin: 20px 0;
            font-size: 0.85em;
        }
        th, td {
            padding: 10px;
            text-align: left;
            border-bottom: 1px solid #ddd;
        }
        th {
            background-color: #0078d4;
            color: white;
            font-weight: 600;
        }
        tr:hover {
            background-color: #f5f5f5;
        }
        .risk-high {
            background-color: #f8d7da;
            color: #721c24;
            padding: 4px 8px;
            border-radius: 4px;
            font-weight: 600;
        }
        .risk-medium {
            background-color: #fff3cd;
            color: #856404;
            padding: 4px 8px;
            border-radius: 4px;
            font-weight: 600;
        }
        .risk-low {
            background-color: #d1ecf1;
            color: #0c5460;
            padding: 4px 8px;
            border-radius: 4px;
            font-weight: 600;
        }
        .risk-informational {
            background-color: #e2e3e5;
            color: #383d41;
            padding: 4px 8px;
            border-radius: 4px;
            font-weight: 600;
        }
        .status-active {
            background-color: #d4edda;
            color: #155724;
            padding: 4px 8px;
            border-radius: 4px;
            font-weight: 600;
        }
        .status-inactive {
            background-color: #fff3cd;
            color: #856404;
            padding: 4px 8px;
            border-radius: 4px;
            font-weight: 600;
        }
        .status-neverloggedin {
            background-color: #ffe5e5;
            color: #856404;
            padding: 4px 8px;
            border-radius: 4px;
            font-weight: 600;
        }
        .status-disabled {
            background-color: #e2e3e5;
            color: #383d41;
            padding: 4px 8px;
            border-radius: 4px;
            font-weight: 600;
        }
        .footer {
            margin-top: 40px;
            padding-top: 20px;
            border-top: 2px solid #ddd;
            color: #666;
            font-size: 0.85em;
        }
        .code-block {
            background: #f8f9fa;
            border: 1px solid #ddd;
            padding: 15px;
            border-radius: 4px;
            font-family: 'Consolas', 'Courier New', monospace;
            font-size: 0.85em;
            overflow-x: auto;
            margin: 10px 0;
        }
        .filter-section {
            background: #fff3cd;
            padding: 15px;
            margin: 20px 0;
            border-radius: 6px;
            border-left: 4px solid #ffc107;
        }
        .top-users {
            background: #f8f9fa;
            padding: 15px;
            margin: 20px 0;
            border-radius: 6px;
            border: 1px solid #ddd;
        }
        .license-warning {
            background: #fff3cd;
            border: 1px solid #ffc107;
            padding: 15px;
            margin: 20px 0;
            border-radius: 6px;
            border-left: 4px solid #ffc107;
        }
    </style>
</head>
<body>
    <div class="container">
        <h1>Entra ID - Inactive Users Audit Report</h1>
        
        <div class="summary">
            <h2>Podsumowanie audytu</h2>
            <p><strong>Tenant ID:</strong> $tenantDomain</p>
            <p><strong>Data audytu:</strong> $timestamp</p>
            <p><strong>Pró¿³³ nieaktywnosci:</strong> $InactiveDays dni</p>
            <p><strong>Liczba wszystkich kont:</strong> $totalUsers</p>
            
            <div class="summary-grid">
                <div class="stat-card">
                    <div class="stat-number" style="color: #28a745;">$activeCount</div>
                    <div class="stat-label">Aktywne</div>
                </div>
                <div class="stat-card">
                    <div class="stat-number" style="color: #dc3545;">$inactiveCount</div>
                    <div class="stat-label">Nieaktywne</div>
                </div>
                <div class="stat-card">
                    <div class="stat-number" style="color: #fd7e14;">$neverLoggedInCount</div>
                    <div class="stat-label">Nigdy nie logowane</div>
                </div>
                <div class="stat-card">
                    <div class="stat-number" style="color: #6c757d;">$disabledCount</div>
                    <div class="stat-label">Wylaczone</div>
                </div>
                <div class="stat-card">
                    <div class="stat-number" style="color: #721c24;">$highRiskCount</div>
                    <div class="stat-label">High Risk</div>
                </div>
            </div>
        </div>

"@

# Sekcja alertow dla wysokiego ryzyka
if ($highRiskCount -gt 0) {
    $htmlContent += @"
        <div class="alert-box">
            <div class="alert-title">[!] WYKRYTO $highRiskCount KONT WYSOKIEGO RYZYKA</div>
            <p>Te konta nie logowaly sie przez ponad $($InactiveDays * 2) dni. Zalecane jest ich wylaczenie lub usuniecie w ramach higieny tozsamosci.</p>
        </div>

"@
}

# Top 10 najdluzej nieaktywnych kont
if ($sortedInactiveUsers.Count -gt 0) {
    $htmlContent += @"
        <div class="top-users">
            <h3>Top 10 najdluzej nieaktywnych kont</h3>
            <table>
                <thead>
                    <tr>
                        <th>Uzytkownik</th>
                        <th>Display Name</th>
                        <th>Dni nieaktywnosci</th>
                        <th>Ostatnie logowanie</th>
                        <th>Ryzyko</th>
                    </tr>
                </thead>
                <tbody>
"@
    
    foreach ($user in $sortedInactiveUsers | Select-Object -First 10) {
        $riskClass = switch ($user.RiskLevel) {
            'High' { 'risk-high' }
            'Medium' { 'risk-medium' }
            'Low' { 'risk-low' }
            default { 'risk-informational' }
        }
        
        $htmlContent += @"
                    <tr>
                        <td>$($user.UserPrincipalName)</td>
                        <td>$($user.DisplayName)</td>
                        <td>$($user.DaysSinceLastSignIn)</td>
                        <td>$($user.LastSignInDateTime)</td>
                        <td><span class="$riskClass">$($user.RiskLevel)</span></td>
                    </tr>
"@
    }
    
    $htmlContent += @"
                </tbody>
            </table>
        </div>

"@
}

# Tabela wszystkich nieaktywnych uzytkownikow
$htmlContent += @"
        <h2>Wszystkie nieaktywne konta (> $InactiveDays dni)</h2>
        <table>
            <thead>
                <tr>
                    <th>Uzytkownik</th>
                    <th>Display Name</th>
                    <th>Status</th>
                    <th>Dni nieaktywnosci</th>
                    <th>Ostatnie logowanie</th>
                    <th>Utworzono</th>
                    <th>Ryzyko</th>
                    <th>Rekomendacja</th>
                </tr>
            </thead>
            <tbody>
"@

foreach ($user in $sortedInactiveUsers) {
    $riskClass = switch ($user.RiskLevel) {
        'High' { 'risk-high' }
        'Medium' { 'risk-medium' }
        'Low' { 'risk-low' }
        default { 'risk-informational' }
    }
    
    $statusClass = switch ($user.Status) {
        'Active' { 'status-active' }
        'Inactive' { 'status-inactive' }
        'NeverLoggedIn' { 'status-neverloggedin' }
        'Disabled' { 'status-disabled' }
        default { 'status-informational' }
    }
    
    $htmlContent += @"
                <tr>
                    <td>$($user.UserPrincipalName)</td>
                    <td>$($user.DisplayName)</td>
                    <td><span class="$statusClass">$($user.Status)</span></td>
                    <td>$($user.DaysSinceLastSignIn)</td>
                    <td>$($user.LastSignInDateTime)</td>
                    <td>$($user.CreatedDateTime)</td>
                    <td><span class="$riskClass">$($user.RiskLevel)</span></td>
                    <td>$($user.Recommendation)</td>
                </tr>
"@
}

$htmlContent += @"
            </tbody>
        </table>

"@

# Tabela nigdy nie logowanych uzytkownikow
if ($sortedNeverLoggedInUsers.Count -gt 0) {
    $htmlContent += @"
        <h2>Konta, ktore nigdy sie nie logowaly</h2>
        <table>
            <thead>
                <tr>
                    <th>Uzytkownik</th>
                    <th>Display Name</th>
                    <th>Data utworzenia</th>
                    <th>Dni od utworzenia</th>
                    <th>Ryzyko</th>
                    <th>Rekomendacja</th>
                </tr>
            </thead>
            <tbody>
"@
    
    foreach ($user in $sortedNeverLoggedInUsers) {
        $riskClass = switch ($user.RiskLevel) {
            'High' { 'risk-high' }
            'Medium' { 'risk-medium' }
            'Low' { 'risk-low' }
            default { 'risk-informational' }
        }
        
        $htmlContent += @"
                <tr>
                    <td>$($user.UserPrincipalName)</td>
                    <td>$($user.DisplayName)</td>
                    <td>$($user.CreatedDateTime)</td>
                    <td>$($user.DaysSinceCreation)</td>
                    <td><span class="$riskClass">$($user.RiskLevel)</span></td>
                    <td>$($user.Recommendation)</td>
                </tr>
"@
    }
    
    $htmlContent += @"
            </tbody>
        </table>

"@
}

# Skrypty naprawcze
$htmlContent += @"
        <h2>Skrypty naprawcze</h2>
        <p>Ponizej znajdziesz komendy PowerShell do zarzadzania nieaktywnymi kontami:</p>
        
        <div class="code-block">
# 1. Wylaczenie konkretnego konta
Disable-MgUser -UserId "user@domain.com"

# 2. Wylaczenie wszystkich nieaktywnych kont z listy
`$inactiveUsers = @(
    "user1@domain.com",
    "user2@domain.com",
    "user3@domain.com"
)

foreach (`$upn in `$inactiveUsers) {
    Disable-MgUser -UserId `$upn
    Write-Host "Wylaczono: `$upn" -ForegroundColor Yellow
}

# 3. Usuniecie konkretnego konta (ostatecznosc!)
Remove-MgUser -UserId "user@domain.com"

# 4. Wylaczenie kont nieaktywnych ponad 90 dni
`$threshold = (Get-Date).AddDays(-90)
`$users = Get-MgUser -All -Property DisplayName, UserPrincipalName, AccountEnabled
`$signInLogs = Get-MgAuditLogSignIn -Filter "createdDateTime ge `$(`$threshold.ToString('yyyy-MM-ddTHH:mm:ssZ'))" -All

`$userLastSignIn = @{}
foreach (`$log in `$signInLogs) {
    if (`$log.UserId -and `$log.CreatedDateTime) {
        if (!`$userLastSignIn.ContainsKey(`$log.UserId) -or `$log.CreatedDateTime -gt `$userLastSignIn[`$log.UserId]) {
            `$userLastSignIn[`$log.UserId] = `$log.CreatedDateTime
        }
    }
}

`$inactiveUsers = `$users | Where-Object { 
    `$_.AccountEnabled -eq `$true -and 
    !$userLastSignIn.ContainsKey(`$_.Id) 
}

foreach (`$user in `$inactiveUsers) {
    Disable-MgUser -UserId `$user.Id
    Write-Host "Wylaczono: `$(`$user.UserPrincipalName)" -ForegroundColor Yellow
}

# 5. Export nieaktywnych uzytkownikow do CSV
`$inactiveUsers | Select-Object UserPrincipalName, DisplayName, LastSignInDateTime, DaysSinceLastSignIn | 
    Export-Csv -Path "C:\Reports\InactiveUsers.csv" -NoTypeInformation -Encoding UTF8
        </div>

        <h2>Rekomendacje bezpieczenstwa</h2>
        <div class="filter-section">
            <h3>Best Practices - Zarzadzanie nieaktywnymi kontami</h3>
            <ul>
                <li><strong>Regularny audyt:</strong> Uruchamiaj ten skrypt co najmniej raz w miesiacu</li>
                <li><strong>Automatyczne wylaczanie:</strong> Rozwaz wdrozenie Access Review w Entra ID dla automatycznego wylaczania</li>
                <li><strong>Process offboardingu:</strong> Upewnij sie, ze konta sa wylaczane niezwlocznie po zakonczeniu wspolpracy</li>
                <li><strong>Monitoring:</strong> Skonfiguruj alerty dla logowan na wylaczone konta</li>
                <li><strong>Higiena tozsamosci:</strong> Usuwaj konta nieaktywne ponad 90-180 dni</li>
                <li><strong>Service accounts:</strong> Wyklucz konta serwisowe z automatycznego wylaczania</li>
                <li><strong>Documentation:</strong> Dokumentuj wszystkie wylaczenia i usuniecia kont</li>
            </ul>
        </div>

        <div class="footer">
            <p><strong>Uwaga:</strong> Ten raport zostal wygenerowany automatycznie. Przed wylaczeniem lub usunieciem kont upewnij sie, ze nie sa juz potrzebne.</p>
            <p>Generowane przez: Entra ID Inactive Users Audit Script | Data: $timestamp</p>
            <p>Zrodlo: Microsoft Security Baseline - Identity Management, CIS Controls v8</p>
        </div>
    </div>
</body>
</html>
"@

# Zapis raportu HTML
$htmlContent | Out-File -FilePath $OutputPath -Encoding UTF8 -Force
Write-Host "`nRaport HTML zostal wygenerowany: $OutputPath" -ForegroundColor Green

# Export do CSV (opcjonalne)
if ($ExportToCSV) {
    $csvPath = $OutputPath -replace '\.html$', '.csv'
    
    $csvData = $sortedInactiveUsers | Select-Object `
        UserPrincipalName,
        DisplayName,
        @{Name='Status';Expression={$_.Status}},
        @{Name='RiskLevel';Expression={$_.RiskLevel}},
        @{Name='DaysSinceLastSignIn';Expression={$_.DaysSinceLastSignIn}},
        @{Name='LastSignInDateTime';Expression={$_.LastSignInDateTime}},
        @{Name='CreatedDateTime';Expression={$_.CreatedDateTime}},
        @{Name='Recommendation';Expression={$_.Recommendation}}
    
    $csvData | Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8 -Delimiter ";"
    Write-Host "Raport CSV zostal wygenerowany: $csvPath" -ForegroundColor Green
}

Write-Host "`nAby otworzyc raport w przegladarce:" -ForegroundColor Cyan
Write-Host "  Start-Process '$OutputPath'" -ForegroundColor White

if ($DebugMode) {
    Write-Host "`n[!] Skrypt uruchomiony w trybie DEBUG - sprawdz konsolę dla szczegolow" -ForegroundColor Magenta
}