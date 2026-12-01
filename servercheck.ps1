
Clear-Host

Write-Host "===== UNIVERSAL SQL CONNECTION TEST =====" -ForegroundColor Cyan

$Server = Read-Host "SQL Server / IP / Instance"
$Database = Read-Host "Database"
$Username = Read-Host "SQL Username"
$Password = Read-Host "SQL Password" -AsSecureString

$Timeout = Read-Host "Connection timeout [15]"
if (!$Timeout) { $Timeout = "15" }

$AppName = Read-Host "Application name [PowerShell SQL Test]"
if (!$AppName) { $AppName = "PowerShell SQL Test" }

$Pool = Read-Host "Minimum pool size [0]"
if (!$Pool) { $Pool = "0" }

$Connection = $null
$BSTR = [IntPtr]::Zero

try {
    $TimeoutValue = [int]$Timeout
    $PoolValue = [int]$Pool

    if ($TimeoutValue -lt 1 -or $PoolValue -lt 0) {
        throw "Invalid timeout or minimum pool size."
    }

    $BSTR = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Password)
    $PlainPassword = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($BSTR)

    $Builder = New-Object System.Data.SqlClient.SqlConnectionStringBuilder
    $Builder["Data Source"] = $Server
    $Builder["Initial Catalog"] = $Database
    $Builder["User ID"] = $Username
    $Builder["Password"] = $PlainPassword
    $Builder["Connect Timeout"] = $TimeoutValue
    $Builder["Application Name"] = $AppName
    $Builder["Min Pool Size"] = $PoolValue
    $Builder["Pooling"] = $false
    $Builder["Encrypt"] = $true
    $Builder["TrustServerCertificate"] = $true

    $Connection = New-Object System.Data.SqlClient.SqlConnection($Builder.ConnectionString)

    Write-Host "`nConnecting to $Server..." -ForegroundColor Yellow

    $Timer = [System.Diagnostics.Stopwatch]::StartNew()

    $Connection.Open()

    $Timer.Stop()

    Write-Host "`nCONNECTION SUCCESSFUL" -ForegroundColor Green
    Write-Host "Server: $Server"
    Write-Host "Database: $Database"
    Write-Host "Connection time: $($Timer.Elapsed.TotalSeconds) seconds"
}
catch {
    Write-Host "`nCONNECTION FAILED" -ForegroundColor Red
    Write-Host "Error: $($_.Exception.GetBaseException().Message)" -ForegroundColor Red
}
finally {
    if ($Connection) {
        if ($Connection.State -eq 'Open') {
            $Connection.Close()
        }
        $Connection.Dispose()
    }

    if ($BSTR -ne [IntPtr]::Zero) {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($BSTR)
    }

    $PlainPassword = $null
    $Password = $null
}
