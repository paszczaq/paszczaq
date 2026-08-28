<#
.SYNOPSIS
  Audyt konfiguracji SharePoint Online dla malej organizacji i raport HTML.
.DESCRIPTION
  Skrypt jest tylko do odczytu. Sprawdza konfiguracje tenant-level i site-level,
  klasyfikuje obserwacje jako PASS/WARN/FAIL/INFO i generuje raport HTML oraz CSV.
  Progi sa profilem rekomendowanym dla malej organizacji i powinny zostac
  zatwierdzone wzgledem wymagan biznesowych.
.PARAMETER AdminUrl
  Adres centrum administracyjnego, np. https://contoso-admin.sharepoint.com
.PARAMETER OutputPath
  Katalog raportu. Domyslnie biezacy katalog.
.PARAMETER IncludeOneDrive
  Uwzglednia witryny osobiste OneDrive.
.PARAMETER InactiveDays
  Prog nieaktywnosci witryny. Domyslnie 180 dni.
.PARAMETER StorageWarningPercent
  Prog wykorzystania przydzielonego limitu. Domyslnie 85 procent.
.EXAMPLE
  .\Invoke-SPOBestPracticeAudit.ps1 -AdminUrl https://contoso-admin.sharepoint.com
.EXAMPLE
  .\Invoke-SPOBestPracticeAudit.ps1 -AdminUrl https://contoso-admin.sharepoint.com -IncludeOneDrive -InactiveDays 120 -OutputPath C:\Raporty
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^https://.+-admin\.sharepoint\.com/?$')]
    [string]$AdminUrl,

    [string]$OutputPath = (Get-Location).Path,

    [switch]$IncludeOneDrive,

    [ValidateRange(30,3650)]
    [int]$InactiveDays = 180,

    [ValidateRange(1,100)]
    [int]$StorageWarningPercent = 85
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

function Get-SafeProperty {
    param([object]$Object,[string]$Name,[object]$Default = $null)
    if ($null -eq $Object) { return $Default }
    $p = $Object.PSObject.Properties[$Name]
    if ($null -eq $p) { return $Default }
    return $p.Value
}

function Convert-HtmlSafe {
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return '' }
    return [System.Net.WebUtility]::HtmlEncode([string]$Value)
}

function Format-Value {
    param([AllowNull()][object]$Value)
    if ($null -eq $Value -or [string]::IsNullOrWhiteSpace([string]$Value)) { return '(brak)' }
    if ($Value -is [System.Array]) { return ($Value -join ', ') }
    if ($Value -is [bool]) { if ($Value) { return 'True' } else { return 'False' } }
    return [string]$Value
}

$Findings = [System.Collections.Generic.List[object]]::new()
function Add-Finding {
    param(
        [string]$Scope,[string]$Category,[string]$Check,[string]$Status,
        [AllowNull()][object]$CurrentValue,[string]$Recommendation,[string]$Risk,
        [string]$SiteUrl = ''
    )
    $Findings.Add([pscustomobject]@{
        Scope=$Scope; Category=$Category; Check=$Check; Status=$Status
        CurrentValue=(Format-Value $CurrentValue); Recommendation=$Recommendation
        Risk=$Risk; SiteUrl=$SiteUrl
    })
}

function Test-PropertyEqual {
    param(
        [object]$Object,[string]$Property,[object]$Expected,
        [string]$Scope,[string]$Category,[string]$Check,
        [string]$Recommendation,[string]$Risk,[string]$SiteUrl=''
    )
    $p = $Object.PSObject.Properties[$Property]
    if ($null -eq $p) {
        Add-Finding $Scope $Category $Check 'INFO' 'Wlasciwosc niedostepna w zainstalowanej wersji modulu' `
            'Zaktualizuj Microsoft.Online.SharePoint.PowerShell i zweryfikuj ustawienie recznie.' $Risk $SiteUrl
        return
    }
    $actual = $p.Value
    $status = if ([string]$actual -eq [string]$Expected) { 'PASS' } else { 'FAIL' }
    Add-Finding $Scope $Category $Check $status $actual $Recommendation $Risk $SiteUrl
}

# Przygotowanie srodowiska
if (-not (Test-Path -LiteralPath $OutputPath)) {
    New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
}
$module = Get-Module Microsoft.Online.SharePoint.PowerShell -ListAvailable |
    Sort-Object Version -Descending | Select-Object -First 1
if (-not $module) {
    throw 'Brak modulu Microsoft.Online.SharePoint.PowerShell. Uruchom: Install-Module Microsoft.Online.SharePoint.PowerShell -Scope CurrentUser'
}

if ($PSVersionTable.PSEdition -eq 'Core') {
    Import-Module Microsoft.Online.SharePoint.PowerShell -UseWindowsPowerShell -ErrorAction Stop
} else {
    Import-Module Microsoft.Online.SharePoint.PowerShell -ErrorAction Stop
}

Write-Host "Laczenie z $AdminUrl..." -ForegroundColor Cyan
Connect-SPOService -Url $AdminUrl

$tenant = Get-SPOTenant
if ($IncludeOneDrive) {
    $sites = @(Get-SPOSite -Limit All -IncludePersonalSite $true -Detailed)
} else {
    $sites = @(Get-SPOSite -Limit All -Detailed)
}

# Kontrole tenant-level
$tenantSharing = [string](Get-SafeProperty $tenant 'SharingCapability' 'Unknown')
switch ($tenantSharing) {
    'Disabled' {
        Add-Finding 'Tenant' 'Udostepnianie' 'Maksymalny poziom udostepniania zewnetrznego' 'PASS' $tenantSharing `
            'Brak zmian, o ile organizacja nie wymaga wspolpracy zewnetrznej.' 'Brak udostepniania zewnetrznego.'
    }
    'ExternalUserSharingOnly' {
        Add-Finding 'Tenant' 'Udostepnianie' 'Maksymalny poziom udostepniania zewnetrznego' 'PASS' $tenantSharing `
            'Dla malej organizacji preferuj uwierzytelnionych gosci zamiast linkow anonimowych.' 'Dostep zewnetrzny wymaga uwierzytelnienia.'
    }
    'ExistingExternalUserSharingOnly' {
        Add-Finding 'Tenant' 'Udostepnianie' 'Maksymalny poziom udostepniania zewnetrznego' 'PASS' $tenantSharing `
            'Utrzymuj proces zatwierdzania i okresowego przegladu gosci.' 'Udostepnianie ograniczone do istniejacych gosci.'
    }
    'ExternalUserAndGuestSharing' {
        Add-Finding 'Tenant' 'Udostepnianie' 'Maksymalny poziom udostepniania zewnetrznego' 'FAIL' $tenantSharing `
            'Rozwaz ExternalUserSharingOnly albo ExistingExternalUserSharingOnly. Linki Anyone dopuszczaj tylko jako udokumentowany wyjatek.' 'Anonimowe linki zwiekszaja ryzyko niekontrolowanego ujawnienia danych.'
    }
    default {
        Add-Finding 'Tenant' 'Udostepnianie' 'Maksymalny poziom udostepniania zewnetrznego' 'INFO' $tenantSharing `
            'Zweryfikuj wartosc w SharePoint Admin Center.' 'Nie mozna automatycznie sklasyfikowac ustawienia.'
    }
}

$defaultLink = [string](Get-SafeProperty $tenant 'DefaultSharingLinkType' 'Unknown')
$linkStatus = if ($defaultLink -in @('Direct','Internal')) { 'PASS' } elseif ($defaultLink -eq 'AnonymousAccess') { 'FAIL' } else { 'WARN' }
Add-Finding 'Tenant' 'Udostepnianie' 'Domyslny typ linku udostepniania' $linkStatus $defaultLink `
    'Preferuj Specific people (Direct). Organization link stosuj tylko, gdy odpowiada modelowi dostepu.' 'Zbyt szeroki domyslny link moze skutkowac nadmiernym dostepem.'

$defaultPermission = [string](Get-SafeProperty $tenant 'DefaultLinkPermission' 'Unknown')
$permissionStatus = if ($defaultPermission -eq 'View') { 'PASS' } elseif ($defaultPermission -eq 'Edit') { 'WARN' } else { 'INFO' }
Add-Finding 'Tenant' 'Udostepnianie' 'Domyslne uprawnienie linku' $permissionStatus $defaultPermission `
    'Dla srodowiska o profilu bezpiecznym preferuj View; Edit nadaj swiadomie.' 'Domyslna edycja zwieksza ryzyko niezamierzonych zmian.'

$anonExpiry = Get-SafeProperty $tenant 'RequireAnonymousLinksExpireInDays' $null
if ($tenantSharing -eq 'ExternalUserAndGuestSharing') {
    $anonStatus = if ($null -ne $anonExpiry -and [int]$anonExpiry -gt 0 -and [int]$anonExpiry -le 30) { 'PASS' } else { 'FAIL' }
    Add-Finding 'Tenant' 'Udostepnianie' 'Wygasanie anonimowych linkow' $anonStatus $anonExpiry `
        'Jesli linki Anyone sa dozwolone, ustaw maksymalny czas waznosci, np. 30 dni lub krocej.' 'Link bez terminu waznosci moze pozostac aktywny bezterminowo.'
} else {
    Add-Finding 'Tenant' 'Udostepnianie' 'Wygasanie anonimowych linkow' 'INFO' $anonExpiry `
        'Kontrola ma znaczenie przede wszystkim, gdy dozwolone sa linki Anyone.' 'Linki anonimowe sa ograniczone poziomem udostepniania tenantu.'
}

Test-PropertyEqual $tenant 'RequireAcceptingAccountMatchInvitedAccount' $true 'Tenant' 'Goscie' `
    'Zaproszenie musi zostac zaakceptowane przez konto zaproszone' `
    'Wlacz RequireAcceptingAccountMatchInvitedAccount.' `
    'Zmniejsza ryzyko wykorzystania zaproszenia przez inne konto.'

Test-PropertyEqual $tenant 'EmailAttestationRequired' $true 'Tenant' 'Goscie' `
    'Ponowne potwierdzanie dostepu przez gosci' `
    'Rozwaz wymaganie okresowej atestacji gosci, jesli funkcja jest zgodna z przyjetym modelem wspolpracy.' `
    'Nieaktualny dostep goscia moze utrzymywac sie zbyt dlugo.'

$attestationDays = Get-SafeProperty $tenant 'EmailAttestationReAuthDays' $null
if ($null -ne $attestationDays) {
    $st = if ([int]$attestationDays -gt 0 -and [int]$attestationDays -le 90) { 'PASS' } else { 'WARN' }
    Add-Finding 'Tenant' 'Goscie' 'Okres ponownego potwierdzenia goscia' $st $attestationDays `
        'Dla malej organizacji rozwaz 30-90 dni, zależnie od procesu biznesowego.' 'Dlugotrwaly dostep gosci wymaga okresowej walidacji.'
}

Test-PropertyEqual $tenant 'LegacyAuthProtocolsEnabled' $false 'Tenant' 'Uwierzytelnianie' `
    'Starsze protokoly uwierzytelniania dla SharePoint' `
    'Utrzymuj LegacyAuthProtocolsEnabled=False, po potwierdzeniu braku zaleznosci aplikacyjnych.' `
    'Starsze mechanizmy moga omijac nowoczesne zabezpieczenia uwierzytelniania.'

Test-PropertyEqual $tenant 'DisableCustomAppAuthentication' $true 'Tenant' 'Aplikacje' `
    'Wylaczenie starszego modelu uwierzytelniania dodatkow ACS' `
    'Preferuj model aplikacji oparty na Entra ID; przed zmiana zinwentaryzuj dodatki i integracje.' `
    'Starsze dodatki i sekrety aplikacyjne zwiekszaja powierzchnie ataku.'

Test-PropertyEqual $tenant 'ShowEveryoneClaim' $false 'Tenant' 'Uprawnienia' `
    'Ukrycie claim Everyone w selektorze osob' `
    'Utrzymuj ShowEveryoneClaim=False.' `
    'Grupy obejmujace bardzo szeroki zakres odbiorcow ulatwiaja nadmierne nadawanie uprawnien.'

$everyoneExcept = Get-SafeProperty $tenant 'ShowEveryoneExceptExternalUsersClaim' $null
if ($null -ne $everyoneExcept) {
    Add-Finding 'Tenant' 'Uprawnienia' 'Widocznosc Everyone except external users' 'INFO' $everyoneExcept `
        'Nie traktuj samej widocznosci jako podatnosci. Przegladaj faktyczne nadania tej grupy na witrynach.' 'Grupa moze zapewniac dostep wszystkim uzytkownikom wewnetrznym.'
}

$siteCreation = Get-SafeProperty $tenant 'SiteCreationDefaultStorageTier' $null
Add-Finding 'Tenant' 'Lad organizacyjny' 'Konfiguracja tworzenia witryn' 'INFO' (Get-SafeProperty $tenant 'SiteCreationMode' $siteCreation) `
    'Zweryfikuj, kto moze tworzyc witryny i grupy oraz czy istnieje proces nazewnictwa, wlascicieli i cyklu zycia.' 'Niekontrolowane tworzenie witryn prowadzi do rozrostu i niejasnej odpowiedzialnosci.'

# Kontrole site-level
$now = Get-Date
foreach ($site in $sites) {
    $url = [string](Get-SafeProperty $site 'Url' '')
    $title = [string](Get-SafeProperty $site 'Title' '(bez tytulu)')
    $scope = "Witryna: $title"
    $template = [string](Get-SafeProperty $site 'Template' '')
    $sharing = [string](Get-SafeProperty $site 'SharingCapability' 'Unknown')

    if ($url -match '-my\.sharepoint\.com/personal/') { $siteType = 'OneDrive' }
    elseif ($template -match '^GROUP') { $siteType = 'Team site / M365 Group' }
    elseif ($template -match '^SITEPAGEPUBLISHING') { $siteType = 'Communication site' }
    else { $siteType = $template }

    Add-Finding $scope 'Inwentaryzacja' 'Typ / szablon witryny' 'INFO' $siteType `
        'Zweryfikuj, czy typ witryny odpowiada przeznaczeniu biznesowemu.' 'Informacja inwentaryzacyjna.' $url

    $owner = Get-SafeProperty $site 'Owner' $null
    $ownerStatus = if ($null -ne $owner -and -not [string]::IsNullOrWhiteSpace([string]$owner)) { 'PASS' } else { 'FAIL' }
    Add-Finding $scope 'Wlasnosc' 'Wlasciciel witryny' $ownerStatus $owner `
        'Kazda aktywna witryna powinna miec identyfikowalnego wlasciciela biznesowego; dla ciaglosci operacyjnej zalecanych jest co najmniej dwoch odpowiedzialnych wlascicieli w modelu uprawnien.' 'Brak wlasciciela utrudnia przeglad dostepu i cykl zycia.' $url

    $status = if ($sharing -eq 'ExternalUserAndGuestSharing') { 'FAIL' } elseif ($sharing -in @('Disabled','ExistingExternalUserSharingOnly','ExternalUserSharingOnly')) { 'PASS' } else { 'INFO' }
    Add-Finding $scope 'Udostepnianie' 'Poziom udostepniania witryny' $status $sharing `
        'Dla zwyklych witryn preferuj Disabled lub uwierzytelnionych gosci. Anyone pozostaw tylko dla uzasadnionych, udokumentowanych przypadkow.' 'Zbyt szerokie udostepnianie moze ujawnic dane osobom nieuprawnionym.' $url

    $siteDefaultLink = Get-SafeProperty $site 'DefaultSharingLinkType' $null
    if ($null -ne $siteDefaultLink) {
        $st = if ([string]$siteDefaultLink -in @('Direct','Internal')) { 'PASS' } elseif ([string]$siteDefaultLink -eq 'AnonymousAccess') { 'FAIL' } else { 'INFO' }
        Add-Finding $scope 'Udostepnianie' 'Domyslny typ linku witryny' $st $siteDefaultLink `
            'Preferuj Specific people, szczegolnie dla witryn zawierajacych dane klientow lub dane poufne.' 'Szeroki link domyslny zwieksza prawdopodobienstwo nadmiernego dostepu.' $url
    }

    $storageUsed = [double](Get-SafeProperty $site 'StorageUsageCurrent' 0)
    $storageQuota = [double](Get-SafeProperty $site 'StorageQuota' 0)
    if ($storageQuota -gt 0) {
        $pct = [math]::Round(($storageUsed / $storageQuota) * 100, 1)
        $st = if ($pct -ge $StorageWarningPercent) { 'WARN' } else { 'PASS' }
        Add-Finding $scope 'Pojemnosc' 'Wykorzystanie przydzielonego limitu' $st "$pct% ($storageUsed MB / $storageQuota MB)" `
            "Przeanalizuj pojemnosc po przekroczeniu $StorageWarningPercent%; usun zbedne dane lub skoryguj limit." 'Wyczerpanie limitu moze zaklocic prace z dokumentami.' $url
    } else {
        Add-Finding $scope 'Pojemnosc' 'Wykorzystanie miejsca' 'INFO' "$storageUsed MB; limit automatyczny lub niewidoczny" `
            'Monitoruj zuzycie lacznej puli SharePoint.' 'Informacja pojemnosciowa.' $url
    }

    $lastModified = Get-SafeProperty $site 'LastContentModifiedDate' $null
    if ($null -ne $lastModified) {
        $age = [int](New-TimeSpan -Start ([datetime]$lastModified) -End $now).TotalDays
        $st = if ($age -ge $InactiveDays) { 'WARN' } else { 'PASS' }
        Add-Finding $scope 'Cykl zycia' 'Ostatnia modyfikacja zawartosci' $st "$(Get-Date $lastModified -Format 'yyyy-MM-dd') ($age dni temu)" `
            "Witryny bez zmian przez co najmniej $InactiveDays dni skieruj do wlasciciela w celu potwierdzenia potrzeby, archiwizacji albo usuniecia." 'Nieaktywne witryny zwiekszaja ryzyko pozostawienia nieaktualnych uprawnien i danych.' $url
    }

    $lockState = Get-SafeProperty $site 'LockState' $null
    Add-Finding $scope 'Stan' 'Stan blokady witryny' 'INFO' $lockState `
        'Zweryfikuj nietypowe stany ReadOnly, NoAccess lub Unlock zgodnie z przeznaczeniem witryny.' 'Informacja operacyjna.' $url

    $conditionalAccess = Get-SafeProperty $site 'ConditionalAccessPolicy' $null
    if ($null -ne $conditionalAccess) {
        Add-Finding $scope 'Dostep' 'Polityka dla urzadzen niezarzadzanych' 'INFO' $conditionalAccess `
            'Dla witryn wrazliwych rozwaz ograniczenie pobierania lub dostepu z urzadzen niezarzadzanych. Wymaga to oceny licencji i wplywu na uzytkownikow.' 'Pobieranie na urzadzenia niezarzadzane zwieksza ryzyko utraty kontroli nad danymi.' $url
    }

    $label = Get-SafeProperty $site 'SensitivityLabel' $null
    Add-Finding $scope 'Klasyfikacja' 'Etykieta poufnosci witryny' 'INFO' $label `
        'Jesli organizacja korzysta z etykiet kontenerowych, przypisz je zgodnie z klasyfikacja informacji. Brak etykiety nie jest automatycznie niezgodnoscia.' 'Informacja wymaga interpretacji w kontekscie konfiguracji Purview.' $url
}

# Podsumowanie i eksport
$timestamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$tenantName = ($AdminUrl -replace '^https://','' -replace '-admin\.sharepoint\.com/?$','')
$htmlPath = Join-Path $OutputPath "SPO_Audit_${tenantName}_${timestamp}.html"
$csvPath  = Join-Path $OutputPath "SPO_Audit_${tenantName}_${timestamp}.csv"
$Findings | Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8

$counts = @{}
foreach ($s in @('FAIL','WARN','PASS','INFO')) { $counts[$s] = @($Findings | Where-Object Status -eq $s).Count }

$rows = foreach ($f in ($Findings | Sort-Object @{e={switch ($_.Status){'FAIL'{0};'WARN'{1};'PASS'{2};default{3}}}}, Scope, Category, Check)) {
    $urlHtml = if ($f.SiteUrl) { '<a href="' + (Convert-HtmlSafe $f.SiteUrl) + '" target="_blank">Otworz</a>' } else { '' }
    '<tr data-status="{0}"><td><span class="badge {1}">{0}</span></td><td>{2}</td><td>{3}</td><td>{4}</td><td>{5}</td><td>{6}</td><td>{7}</td><td>{8}</td></tr>' -f `
        (Convert-HtmlSafe $f.Status), $f.Status.ToLower(), (Convert-HtmlSafe $f.Scope), `
        (Convert-HtmlSafe $f.Category), (Convert-HtmlSafe $f.Check), `
        (Convert-HtmlSafe $f.CurrentValue), (Convert-HtmlSafe $f.Recommendation), `
        (Convert-HtmlSafe $f.Risk), $urlHtml
}

$generated = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
$moduleVersion = $module.Version.ToString()
$html = @"
<!doctype html>
<html lang="pl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Audyt SharePoint Online - $(Convert-HtmlSafe $tenantName)</title>
<style>
body{font-family:Segoe UI,Arial,sans-serif;margin:0;background:#f5f7fa;color:#1f2937}header{background:#123b63;color:white;padding:28px 34px}main{padding:24px 34px}.cards{display:grid;grid-template-columns:repeat(4,minmax(120px,1fr));gap:14px;margin:18px 0}.card{background:white;border-radius:10px;padding:18px;box-shadow:0 1px 5px #0002}.num{font-size:30px;font-weight:700}.fail{background:#fee2e2;color:#991b1b}.warn{background:#fef3c7;color:#92400e}.pass{background:#dcfce7;color:#166534}.info{background:#dbeafe;color:#1e40af}.badge{display:inline-block;padding:4px 8px;border-radius:999px;font-weight:700;font-size:12px}table{width:100%;border-collapse:collapse;background:white;font-size:13px}th,td{padding:10px;border-bottom:1px solid #e5e7eb;text-align:left;vertical-align:top}th{background:#e8eef5;position:sticky;top:0}.toolbar{margin:16px 0;display:flex;gap:8px;flex-wrap:wrap}button{padding:8px 13px;border:0;border-radius:7px;cursor:pointer}a{color:#075985}.note{background:#fff;border-left:5px solid #3b82f6;padding:14px;margin:16px 0}.meta{opacity:.9;font-size:13px}@media(max-width:900px){.cards{grid-template-columns:repeat(2,1fr)}main{padding:15px}table{display:block;overflow:auto}}
</style></head><body>
<header><h1>Audyt ustawien SharePoint Online</h1><div class="meta">Tenant: $(Convert-HtmlSafe $tenantName) | Wygenerowano: $generated | Modul SPO: $(Convert-HtmlSafe $moduleVersion) | Witryny: $($sites.Count)</div></header>
<main><div class="note"><strong>Wazne:</strong> raport jest technicznym przegladem konfiguracji tylko do odczytu. Statusy sa profilem bazowym dla malej organizacji, a nie automatycznym potwierdzeniem zgodnosci. Ustawienia nalezy zatwierdzic z wlascicielami danych, wymaganiami biznesowymi, licencjami i politykami organizacji.</div>
<div class="cards"><div class="card fail"><div>FAIL</div><div class="num">$($counts.FAIL)</div></div><div class="card warn"><div>WARN</div><div class="num">$($counts.WARN)</div></div><div class="card pass"><div>PASS</div><div class="num">$($counts.PASS)</div></div><div class="card info"><div>INFO</div><div class="num">$($counts.INFO)</div></div></div>
<div class="toolbar"><button onclick="filterRows('ALL')">Wszystkie</button><button onclick="filterRows('FAIL')">FAIL</button><button onclick="filterRows('WARN')">WARN</button><button onclick="filterRows('PASS')">PASS</button><button onclick="filterRows('INFO')">INFO</button></div>
<table><thead><tr><th>Status</th><th>Zakres</th><th>Kategoria</th><th>Kontrola</th><th>Stan biezacy</th><th>Rekomendacja</th><th>Ryzyko / komentarz</th><th>Witryna</th></tr></thead><tbody>
$($rows -join "`n")
</tbody></table></main>
<script>function filterRows(s){document.querySelectorAll('tbody tr').forEach(r=>r.style.display=(s==='ALL'||r.dataset.status===s)?'':'none')}</script>
</body></html>
"@

$html | Set-Content -Path $htmlPath -Encoding UTF8
Write-Host "`nAudyt zakonczony." -ForegroundColor Green
Write-Host "HTML: $htmlPath"
Write-Host "CSV : $csvPath"
Write-Host "Wyniki: FAIL=$($counts.FAIL), WARN=$($counts.WARN), PASS=$($counts.PASS), INFO=$($counts.INFO)"

[pscustomobject]@{
    HtmlReport=$htmlPath; CsvReport=$csvPath; Sites=$sites.Count
    Fail=$counts.FAIL; Warn=$counts.WARN; Pass=$counts.PASS; Info=$counts.INFO
}
