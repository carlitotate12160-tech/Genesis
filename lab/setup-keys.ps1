$ErrorActionPreference = "Stop"

$KeyDir = Join-Path $PSScriptRoot ".keys"
$PrivKey = Join-Path $KeyDir "operator_ed25519"
$PubKey = "$PrivKey.pub"

New-Item -ItemType Directory -Force -Path $KeyDir | Out-Null

if (-not (Test-Path $PrivKey)) {
    $proc = Start-Process -FilePath "ssh-keygen" -ArgumentList @("-t", "ed25519", "-N", '""', "-C", "genesis-lab-operator", "-f", "`"$PrivKey`"") -NoNewWindow -Wait -PassThru
    if ($proc.ExitCode -ne 0) {
        throw "ssh-keygen failed with exit code $($proc.ExitCode)"
    }
    Write-Host "Generated disposable lab SSH keypair at $KeyDir"
} else {
    Write-Host "Lab SSH keypair already exists at $KeyDir"
}

# Restrict private key permissions for OpenSSH on Windows.
icacls $PrivKey /inheritance:r /grant:r "$($env:USERNAME):R" | Out-Null

Write-Host "Public key: $PubKey"
