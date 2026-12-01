# SQL Server connection test

$Server = "GLBDEV"
$Database = "CMSCADEV"
$Username = "VPNUser"
$Password = "password"

$SqlCommandTimeout = 3000
$ApplicationName = "PowerShell-Connectivity-Test"
$ConnectTimeout = 15
$MinPoolSize = 1

Write-Host "Testing SQL Server connection..." -ForegroundColor Cyan
Write-Host "Server   : $Server"
Write-Host "Database : $Database"
Write-Host ""

# Build connection string
$ConnectionString = "Server=$Server;Database=$Database;User ID=$Username;Password=$Password;Application Name=$ApplicationName;Connect Timeout=$ConnectTimeout;Min Pool Size=$MinPoolSize;Encrypt=True;TrustServerCertificate=True;"

try {
    $Connection = New-Object System.Data.SqlClient.SqlConnection($ConnectionString)
    $Connection.Open()

    Write-Host "[SUCCESS] Connection established." -ForegroundColor Green

    # Run test query
    $Command = $Connection.CreateCommand()
    $Command.CommandTimeout = $SqlCommandTimeout
    $Command.CommandText = @"
SELECT
    @@SERVERNAME AS ServerName,
    DB_NAME() AS DatabaseName,
    SYSTEM_USER AS LoginName,
    SUSER_SNAME() AS SQLUser;
"@

    $Result = $Command.ExecuteReader()

    while ($Result.Read()) {
        Write-Host ""
        Write-Host "Server       : $($Result['ServerName'])"
        Write-Host "Database     : $($Result['DatabaseName'])"
        Write-Host "Login        : $($Result['LoginName'])"
        Write-Host "SQL User     : $($Result['SQLUser'])"
    }

    $Result.Close()
    $Connection.Close()

    Write-Host ""
    Write-Host "[SUCCESS] SQL query executed successfully." -ForegroundColor Green
}
catch {
    Write-Host ""
    Write-Host "[FAILED] SQL connection or query failed." -ForegroundColor Red
    Write-Host "Error: $($_.Exception.Message)" -ForegroundColor Red
}
finally {
    if ($Connection -and $Connection.State -ne "Closed") {
        $Connection.Close()
    }
}