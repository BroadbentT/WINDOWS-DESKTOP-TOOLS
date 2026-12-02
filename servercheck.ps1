
# ==========================================
# CMSUAT1 - Database Connectivity Test
# Connection validation ONLY
# No SQL queries or data modifications
# ==========================================

$Server   = "DKATLDBSVCMS004.CDORAV00.CRAWCO.LOCAL"
$Database = "CMSUAT1"
$Username = "VPNUser"
$Port     = 1433

Write-Host "`n=== CMSUAT1 DATABASE ACCESS TEST ===" -ForegroundColor Cyan

# 1. DNS resolution
Write-Host "`n[1] Testing DNS resolution..."

try {
    $Resolved = Resolve-DnsName -Name $Server -ErrorAction Stop
    Write-Host "[PASS] DNS resolution successful" -ForegroundColor Green
}
catch {
    Write-Host "[FAIL] DNS resolution failed: $_" -ForegroundColor Red
    exit 1
}

# 2. TCP connectivity
Write-Host "`n[2] Testing TCP port $Port..."

$TcpTest = Test-NetConnection `
    -ComputerName $Server `
    -Port $Port `
    -WarningAction SilentlyContinue

if (-not $TcpTest.TcpTestSucceeded) {
    Write-Host "[FAIL] Cannot connect to TCP port $Port" -ForegroundColor Red
    exit 1
}

Write-Host "[PASS] TCP connection successful" -ForegroundColor Green

# 3. Secure credential prompt
Write-Host "`n[3] SQL authentication test..."

$SecurePassword = Read-Host "Enter password for $Username" -AsSecureString

$BSTR = [IntPtr]::Zero

try {
    $BSTR = [Runtime.InteropServices.Marshal]::SecureStringToBSTR(
        $SecurePassword
    )

    $PlainPassword = [Runtime.InteropServices.Marshal]::PtrToStringBSTR(
        $BSTR
    )

    # Build connection string
    $Builder = New-Object System.Data.SqlClient.SqlConnectionStringBuilder

    $Builder["Data Source"] = "tcp:$Server,$Port"
    $Builder["Initial Catalog"] = $Database
    $Builder["User ID"] = $Username
    $Builder["Password"] = $PlainPassword
    $Builder["Connect Timeout"] = 5
    $Builder["Pooling"] = $false
    $Builder["Encrypt"] = $true
    $Builder["TrustServerCertificate"] = $false

    $Connection = New-Object System.Data.SqlClient.SqlConnection(
        $Builder.ConnectionString
    )

    try {
        $Connection.Open()

        Write-Host "[PASS] SQL authentication successful" -ForegroundColor Green
        Write-Host "[PASS] Database connection established" -ForegroundColor Green

        $Connection.Close()

        Write-Host "[PASS] Connection closed successfully" -ForegroundColor Green
    }
    catch {
        Write-Host "[FAIL] Database connection failed" -ForegroundColor Red
        Write-Host $_.Exception.Message
    }
    finally {
        if ($Connection.State -ne 'Closed') {
            $Connection.Close()
        }

        $Connection.Dispose()
    }
}
finally {
    if ($BSTR -ne [IntPtr]::Zero) {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($BSTR)
    }

    $PlainPassword = $null
    $SecurePassword.Dispose()
}

Write-Host "`n=== TEST COMPLETE ===" -ForegroundColor Cyan
