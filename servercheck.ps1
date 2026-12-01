
Clear-Host

Write-Host "==========================================" -ForegroundColor Cyan
Write-Host "       SQL SERVER CONNECTION TESTER" -ForegroundColor Cyan
Write-Host "==========================================" -ForegroundColor Cyan
Write-Host ""

# Collect SQL connection details
$Server = Read-Host "SQL Server / IP / Instance"
$Database = Read-Host "Database name"
$Username = Read-Host "SQL Username"
$SecurePassword = Read-Host "SQL Password" -AsSecureString

$ConnectTimeoutInput = Read-Host "Connection timeout in seconds [15]"
$ApplicationName = Read-Host "Application name [PowerShell SQL Test]"
$MinPoolSizeInput = Read-Host "Minimum pool size [0]"

# Apply defaults
if ([string]::IsNullOrWhiteSpace($ConnectTimeoutInput)) {
    $ConnectTimeout = 15
} else {
    $ConnectTimeout = [int]$ConnectTimeoutInput
}

if ([string]::IsNullOrWhiteSpace($ApplicationName)) {
    $ApplicationName = "PowerShell SQL Test"
}

if ([string]::IsNullOrWhiteSpace($MinPoolSizeInput)) {
    $MinPoolSize = 0
} else {
    $MinPoolSize = [int]$MinPoolSizeInput
}

# Convert password for SQL connection
$BSTR = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($SecurePassword)

try {
    $Password = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($BSTR)

    # Build connection string safely
    $Builder = New-Object System.Data.SqlClient.SqlConnectionStringBuilder
    $Builder["Data Source"] = $Server
    $Builder["Initial Catalog"] = $Database
    $Builder["User ID"] = $Username
    $Builder["Password"] = $Password
    $Builder["Connect Timeout"] = $ConnectTimeout
    $Builder["Application Name"] = $ApplicationName
    $Builder["Min Pool Size"] = $MinPoolSize
    $Builder["Pooling"] = $false
    $Builder["Encrypt"] = $true
    $Builder["TrustServerCertificate"] = $true

    $Connection = New-Object System.Data.SqlClient.SqlConnection
    $Connection.ConnectionString = $Builder.ConnectionString

    Write-Host ""
    Write-Host "Testing SQL connection..." -ForegroundColor Yellow
    Write-Host "Server   : $Server"
    Write-Host "Database : $Database"
    Write-Host ""

    $StartTime = Get-Date

    # Connection test only - NO SQL QUERY
    $Connection.Open()

    $Elapsed = ((Get-Date) - $StartTime).TotalSeconds

    Write-Host "==========================================" -ForegroundColor Green
    Write-Host "       CONNECTION SUCCESSFUL" -ForegroundColor Green
    Write-Host "==========================================" -ForegroundColor Green
    Write-Host "Server       : $Server"
    Write-Host "Database     : $Database"
    Write-Host "Time Taken   : $([math]::Round($Elapsed, 2)) seconds"
}
catch {
    Write-Host ""
    Write-Host "==========================================" -ForegroundColor Red
    Write-Host "       CONNECTION FAILED" -ForegroundColor Red
    Write-Host "==========================================" -ForegroundColor Red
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

    $Password = $null
    $SecurePassword = $null
}
