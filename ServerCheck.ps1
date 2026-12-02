
# ==========================================================
# SQL SERVER READ-ONLY ACCESS & PRIVILEGE ASSESSMENT
# Target: CMSUAT1
# Account: VPNUser
#
# No SQL writes, schema changes, or configuration changes.
# ==========================================================

$Server   = "DKATLDBSVCMS004.CDORAV00.CRAWCO.LOCAL"
$Database = "CMSUAT1"
$Username = "VPNUser"
$Port     = 1433

Write-Host "`n==========================================" -ForegroundColor Cyan
Write-Host " CMSUAT1 SECURITY ASSESSMENT" -ForegroundColor Cyan
Write-Host "==========================================" -ForegroundColor Cyan

# ----------------------------------------------------------
# 1. DNS
# ----------------------------------------------------------

Write-Host "`n[1] DNS RESOLUTION"

try {
    Resolve-DnsName $Server -ErrorAction Stop | Out-Null
    Write-Host "[PASS] DNS resolution" -ForegroundColor Green
}
catch {
    Write-Host "[FAIL] DNS resolution: $_" -ForegroundColor Red
    exit 1
}

# ----------------------------------------------------------
# 2. TCP
# ----------------------------------------------------------

Write-Host "`n[2] TCP CONNECTIVITY"

$Tcp = Test-NetConnection `
    -ComputerName $Server `
    -Port $Port `
    -WarningAction SilentlyContinue

if (-not $Tcp.TcpTestSucceeded) {
    Write-Host "[FAIL] TCP $Port" -ForegroundColor Red
    exit 1
}

Write-Host "[PASS] TCP $Port" -ForegroundColor Green

# ----------------------------------------------------------
# 3. Credentials
# ----------------------------------------------------------

Write-Host "`n[3] SQL AUTHENTICATION"

$SecurePassword = Read-Host "Password for $Username" -AsSecureString
$BSTR = [IntPtr]::Zero
$PlainPassword = $null
$Connection = $null

# ----------------------------------------------------------
# 4. Read-only SQL query helper
# ----------------------------------------------------------

function Invoke-ReadOnlyQuery {

    param(
        [System.Data.SqlClient.SqlConnection]$Connection,
        [string]$Query
    )

    $Command = $Connection.CreateCommand()
    $Command.CommandText = $Query
    $Command.CommandTimeout = 15

    try {
        $Reader = $Command.ExecuteReader()
        $Table = New-Object System.Data.DataTable
        $Table.Load($Reader)

        $Output = foreach ($Row in $Table.Rows) {
            $Object = [ordered]@{}

            foreach ($Column in $Table.Columns) {
                $Object[$Column.ColumnName] = $Row[$Column]
            }

            [PSCustomObject]$Object
        }

        return $Output
    }
    finally {
        if ($Reader) {
            $Reader.Close()
            $Reader.Dispose()
        }

        $Command.Dispose()
    }
}

function Show-ReadOnlyTest {

    param(
        [string]$Title,
        [string]$Query
    )

    Write-Host "`n------------------------------------------" -ForegroundColor Cyan
    Write-Host $Title -ForegroundColor Cyan
    Write-Host "------------------------------------------"

    try {
        $Results = @(Invoke-ReadOnlyQuery -Connection $Connection -Query $Query)

        if ($Results.Count -eq 0) {
            Write-Host "[INFO] No results returned" -ForegroundColor Yellow
        }
        else {
            $Results | Format-Table -AutoSize | Out-Host
        }
    }
    catch {
        Write-Host "[INFO] Check unavailable: $($_.Exception.Message)" -ForegroundColor Yellow
    }
}

# ----------------------------------------------------------
# 5. Establish connection
# ----------------------------------------------------------

try {

    $BSTR = [Runtime.InteropServices.Marshal]::SecureStringToBSTR(
        $SecurePassword
    )

    $PlainPassword = [Runtime.InteropServices.Marshal]::PtrToStringBSTR(
        $BSTR
    )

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

    $Connection.Open()

    Write-Host "[PASS] SQL authentication" -ForegroundColor Green
    Write-Host "[PASS] Database connection" -ForegroundColor Green

    # ------------------------------------------------------
    # 6. Current login identity
    # ------------------------------------------------------

    Show-ReadOnlyTest "6. CURRENT SQL IDENTITY" @"
SELECT
    SUSER_SNAME() AS LoginName,
    ORIGINAL_LOGIN() AS OriginalLogin,
    USER_NAME() AS DatabaseUser,
    DB_NAME() AS CurrentDatabase,
    SYSTEM_USER AS SystemUser,
    IS_SRVROLEMEMBER('sysadmin') AS IsSysadmin;
"@

    # ------------------------------------------------------
    # 7. SA ACCOUNT STATUS
    # ------------------------------------------------------

    Show-ReadOnlyTest "7. BUILT-IN SA ACCOUNT STATUS" @"
SELECT
    name AS LoginName,
    type_desc AS LoginType,
    is_disabled AS IsDisabled,
    CASE
        WHEN is_disabled = 1 THEN 'DISABLED'
        ELSE 'ENABLED'
    END AS AccountStatus,
    default_database_name AS DefaultDatabase,
    is_policy_checked AS PasswordPolicyEnabled,
    is_expiration_checked AS PasswordExpirationEnabled
FROM sys.server_principals
LEFT JOIN sys.sql_logins
    ON sys.server_principals.sid = sys.sql_logins.sid
WHERE sys.server_principals.sid = 0x01;
"@

    # ------------------------------------------------------
    # 8. SERVER ROLE MEMBERSHIP
    # ------------------------------------------------------

    Show-ReadOnlyTest "8. SERVER ROLE MEMBERSHIP" @"
SELECT
    RoleName,
    CASE IS_SRVROLEMEMBER(RoleName)
        WHEN 1 THEN 'MEMBER'
        WHEN 0 THEN 'NOT MEMBER'
        ELSE 'UNKNOWN'
    END AS Membership
FROM (VALUES
    ('sysadmin'),
    ('serveradmin'),
    ('securityadmin'),
    ('processadmin'),
    ('setupadmin'),
    ('bulkadmin'),
    ('diskadmin'),
    ('dbcreator')
) AS Roles(RoleName);
"@

    # ------------------------------------------------------
    # 9. DATABASE ROLE MEMBERSHIP
    # ------------------------------------------------------

    Show-ReadOnlyTest "9. DATABASE ROLE MEMBERSHIP" @"
SELECT
    USER_NAME(rm.role_principal_id) AS DatabaseRole,
    USER_NAME(rm.member_principal_id) AS DatabaseUser
FROM sys.database_role_members rm
WHERE rm.member_principal_id = DATABASE_PRINCIPAL_ID();
"@

    # ------------------------------------------------------
    # 10. DATABASE EFFECTIVE PERMISSIONS
    # ------------------------------------------------------

    Show-ReadOnlyTest "10. EFFECTIVE DATABASE PERMISSIONS" @"
SELECT
    permission_name AS Permission,
    subentity_name AS SubEntity,
    class_desc AS PermissionScope
FROM sys.fn_my_permissions(NULL, 'DATABASE')
ORDER BY permission_name;
"@

    # ------------------------------------------------------
    # 11. SERVER EFFECTIVE PERMISSIONS
    # ------------------------------------------------------

    Show-ReadOnlyTest "11. EFFECTIVE SERVER PERMISSIONS" @"
SELECT
    permission_name AS Permission,
    subentity_name AS SubEntity
FROM sys.fn_my_permissions(NULL, 'SERVER')
ORDER BY permission_name;
"@

    # ------------------------------------------------------
    # 12. IMPORTANT PRIVILEGES
    # ------------------------------------------------------

    Show-ReadOnlyTest "12. SENSITIVE PERMISSION CHECKS" @"
SELECT
    PermissionName,
    CASE PermissionResult
        WHEN 1 THEN 'GRANTED'
        WHEN 0 THEN 'NOT GRANTED'
        ELSE 'UNKNOWN'
    END AS PermissionStatus
FROM (VALUES
    ('CONTROL SERVER', HAS_PERMS_BY_NAME(NULL, NULL, 'CONTROL SERVER')),
    ('ALTER ANY LOGIN', HAS_PERMS_BY_NAME(NULL, NULL, 'ALTER ANY LOGIN')),
    ('VIEW SERVER STATE', HAS_PERMS_BY_NAME(NULL, NULL, 'VIEW SERVER STATE')),
    ('IMPERSONATE ANY LOGIN', HAS_PERMS_BY_NAME(NULL, NULL, 'IMPERSONATE ANY LOGIN')),
    ('CONTROL DATABASE', HAS_PERMS_BY_NAME(DB_NAME(), 'DATABASE', 'CONTROL')),
    ('ALTER', HAS_PERMS_BY_NAME(DB_NAME(), 'DATABASE', 'ALTER')),
    ('VIEW DEFINITION', HAS_PERMS_BY_NAME(DB_NAME(), 'DATABASE', 'VIEW DEFINITION'))
) AS Checks(PermissionName, PermissionResult);
"@

    # ------------------------------------------------------
    # 13. DATABASE CONNECTION COMPLETE
    # ------------------------------------------------------

    Write-Host "`n==========================================" -ForegroundColor Green
    Write-Host " READ-ONLY ASSESSMENT COMPLETE" -ForegroundColor Green
    Write-Host "==========================================" -ForegroundColor Green

}
catch {
    Write-Host "`n[FAIL] Connection or assessment error:" -ForegroundColor Red
    Write-Host $_.Exception.Message
}
finally {

    if ($Connection) {
        $Connection.Close()
        $Connection.Dispose()
    }

    if ($BSTR -ne [IntPtr]::Zero) {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($BSTR)
    }

    $PlainPassword = $null

    if ($SecurePassword) {
        $SecurePassword.Dispose()
    }
}
