cd D:\genesis
$env:CC = 'clang-cl'
$env:CXX = 'clang-cl'
$env:PATH = 'C:\Program Files\LLVM\bin;' + $env:PATH
$fail = 0
function Gate($name, $code) {
  if ($code -eq 0) { Write-Output ("GATE {0} OK" -f $name) } else { Write-Output ("GATE {0} FAIL ({1})" -f $name, $code); $script:fail = 1 }
}
rustup run stable cargo fmt
Gate 'fmt' $LASTEXITCODE
rustup run stable cargo fmt -- --check
Gate 'fmt-check' $LASTEXITCODE
rustup run stable cargo clippy --all-targets --locked -- -D warnings 2>&1 | Select-Object -Last 80
Gate 'clippy' $LASTEXITCODE
rustup run stable cargo test --all-targets --locked 2>&1 | Select-Object -Last 100
Gate 'test' $LASTEXITCODE
rustup run stable cargo test --doc --locked 2>&1 | Select-Object -Last 30
Gate 'doctest' $LASTEXITCODE
docker compose -f lab/docker-compose.yml up -d --build 2>&1 | Select-Object -Last 20
Gate 'lab-up' $LASTEXITCODE
for ($i=0; $i -lt 40; $i++) {
  $h = docker inspect --format='{{.State.Health.Status}}' genesis-dmz genesis-internal-svc genesis-target 2>$null
  if (($h | Where-Object { $_ -eq 'healthy' }).Count -eq 3) { break }
  Start-Sleep -Seconds 2
}
Write-Output ("HEALTH: " + ($h -join ','))
$env:GENESIS_LAB_REQUIRED = '1'
rustup run stable cargo test --locked 2>&1 | Select-Object -Last 100
Gate 'lab-test' $LASTEXITCODE
rustup run stable cargo build --release --locked 2>&1 | Select-Object -Last 30
Gate 'build-release' $LASTEXITCODE
Write-Output ("OVERALL fail={0}" -f $script:fail)
echo MARKER_REFGATE_DONE
