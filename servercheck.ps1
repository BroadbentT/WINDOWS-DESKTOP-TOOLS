
# SQL Server connection test

$Server = Read-Host "SQL Server IP or hostname"
$Database = Read-Host "Database name"
$Username = "VPNUser"
$Password = Read-Host "SQL Password" -AsSecureString
$AppName = "PowerShell-Connection-Test"
$Timeout = 5

# Convert secure password for SQL connection
$BSTR = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Password)

try {
    $PlainPassword = [Runtime.InteropServices.Marshal]::PtrToStringAuto($BSTR)

    $ConnectionString = "Data Source=tcp:$Server,1433;Initial Catalog=$Database;User ID=$Username;Password=$PlainPassword;Application Name=$AppName;Connect Timeout=$Timeout;Min Pool Size=0;"

    $Connection = New-Object System.Data.SqlClient.SqlConnection
    $Connection.ConnectionString = $ConnectionString

    Write-Host "`nTesting SQL Server connection..." -ForegroundColor Cyan

    $Connection.Open()

    Write-Host "`nSUCCESS: SQL Server login successful." -ForegroundColor Green
    Write-Host "Server: $Server"
    Write-Host "Database: $Database"
    Write-Host "Authentication: SQL Login"

    $Connection.Close()
}
catch {
    Write-Host "`nFAILED: SQL Server connection unsuccessful." -ForegroundColor Red
    Write-Host $_.Exception.Message -ForegroundColor Yellow
}
finally {
    if ($Connection) {
        $Connection.Dispose()
    }

    if ($BSTR -ne [IntPtr]::Zero) {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($BSTR)
    }

    $PlainPassword = $null
}
