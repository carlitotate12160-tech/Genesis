[CmdletBinding()]
param(
    [string]$RepoRoot = '',
    [string]$BaseSha = 'origin/main'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:Fail = 0
$script:LogPath = $null
$tempRoot = $null
$archivePath = $null
$exportDir = $null
$locationPushed = $false
$failureSummaryWritten = $false
$exitCode = 1

function Write-Evidence {
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Message)
    if ($script:LogPath) {
        Add-Content -LiteralPath $script:LogPath -Value $Message -Encoding UTF8
    }
    Write-Host $Message
}

function Get-NormalizedPath {
    param([Parameter(Mandatory = $true)][string]$Path)
    return [IO.Path]::GetFullPath($Path).TrimEnd([char[]]@('\', '/'))
}

function Test-PathWithinRoot {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Root
    )
    $normalizedPath = Get-NormalizedPath $Path
    $normalizedRoot = Get-NormalizedPath $Root
    return $normalizedPath.Equals($normalizedRoot, [StringComparison]::OrdinalIgnoreCase) -or
        $normalizedPath.StartsWith($normalizedRoot + '\', [StringComparison]::OrdinalIgnoreCase)
}

function Invoke-Native {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter(Mandatory = $true)][string[]]$Arguments,
        [switch]$ExcludeError
    )
    try {
        $ErrorActionPreference = 'Continue'
        if ($ExcludeError) {
            $output = @(& $FilePath @Arguments)
        }
        else {
            $output = @(& $FilePath @Arguments 2>&1)
        }
        $code = $LASTEXITCODE
        if ($null -eq $code) { $code = 1 }
    }
    catch {
        $output = @($_.Exception.Message)
        $code = 1
    }
    return @{
        Code = [int]$code
        Output = @($output | ForEach-Object { $_.ToString() })
    }
}

function Get-ResultText {
    param([Parameter(Mandatory = $true)]$Result)
    return (($Result.Output -join "`n") -replace '\x1b\[[0-9;]*m', '')
}

function Show-NativeOutput {
    param(
        [Parameter(Mandatory = $true)]$Result,
        [int]$Tail = 40
    )
    foreach ($line in ($Result.Output | Select-Object -Last $Tail)) {
        Write-Evidence (([string]$line) -replace '\x1b\[[0-9;]*m', '')
    }
}

function Write-GateResult {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][int]$Code
    )
    if ($Code -eq 0) {
        Write-Evidence "GATE $Name OK"
    }
    else {
        Write-Evidence "GATE $Name FAIL ($Code)"
        $script:Fail = 1
    }
}

function Invoke-RequiredGate {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter(Mandatory = $true)][string[]]$Arguments,
        [int]$Tail = 40,
        [switch]$ShowOutput
    )
    $result = Invoke-Native -FilePath $FilePath -Arguments $Arguments
    if ($ShowOutput) { Show-NativeOutput -Result $result -Tail $Tail }
    Write-GateResult -Name $Name -Code $result.Code
    if ($result.Code -ne 0) { throw "GATE_FAIL: $Name ($($result.Code))" }
    return $result
}

function Test-LabPrivateKeyAclCompliant {
    param(
        [Parameter(Mandatory = $true)]$Acl,
        [Parameter(Mandatory = $true)][string]$IdentityUser
    )
    if (-not $Acl.AreAccessRulesProtected) { return $false }
    $rules = @($Acl.Access)
    if ($rules.Count -ne 1) { return $false }
    $only = $rules[0]
    return $only.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Allow -and
        -not $only.IsInherited -and
        $only.FileSystemRights -eq [System.Security.AccessControl.FileSystemRights]::FullControl -and
        $only.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value -eq $IdentityUser
}

function Protect-LabPrivateKeyAcl {
    param([Parameter(Mandatory = $true)][string]$KeyPath)

    if (-not (Test-Path -LiteralPath $KeyPath -PathType Leaf)) {
        throw 'STOP_ENV_BLOCKER: lab private key unavailable'
    }

    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $acl = Get-Acl -LiteralPath $KeyPath -ErrorAction Stop
        if (Test-LabPrivateKeyAclCompliant -Acl $acl -IdentityUser $identity.User.Value) {
            return
        }
        $acl.SetAccessRuleProtection($true, $false)
        foreach ($rule in @($acl.Access)) {
            [void]$acl.RemoveAccessRuleSpecific($rule)
        }
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
            $identity.User,
            [System.Security.AccessControl.FileSystemRights]::FullControl,
            [System.Security.AccessControl.AccessControlType]::Allow
        )))
        Set-Acl -LiteralPath $KeyPath -AclObject $acl -ErrorAction Stop

        $protected = Get-Acl -LiteralPath $KeyPath -ErrorAction Stop
        if (-not (Test-LabPrivateKeyAclCompliant -Acl $protected -IdentityUser $identity.User.Value)) {
            throw 'verification failed'
        }
    }
    catch {
        throw 'STOP_ENV_BLOCKER: unable to restrict lab private key ACL'
    }
}

function Get-DeletionOnlyExemptCount {
    param(
        [Parameter(Mandatory = $true)][string]$RepoRoot,
        [Parameter(Mandatory = $true)][string]$Range
    )
    $list = Invoke-Native -FilePath 'git' -Arguments @('-C', $RepoRoot, 'rev-list', $Range)
    if ($list.Code -ne 0) { throw 'git rev-list range enumeration failed' }
    $exempt = 0
    foreach ($sha in @($list.Output | Where-Object { $_ -match '^[0-9a-fA-F]{40}$' })) {
        $commit = $sha.Trim()
        $parents = Invoke-Native -FilePath 'git' -Arguments @('-C', $RepoRoot, 'rev-list', '--parents', '-n', '1', $commit)
        if ($parents.Code -ne 0 -or $parents.Output.Count -eq 0) { throw 'git parent enumeration failed' }
        $tokens = @($parents.Output[0].Trim() -split '\s+' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        if ($tokens.Count -ne 2) { continue }
        $diff = Invoke-Native -FilePath 'git' -Arguments @('-C', $RepoRoot, 'diff', '--name-status', $tokens[1], $tokens[0])
        if ($diff.Code -ne 0) { throw 'git deletion-only classification failed' }
        $entries = @($diff.Output | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        if ($entries.Count -eq 0) { continue }
        $allDeleted = $true
        foreach ($entry in $entries) {
            $status = ($entry -split "`t")[0].Trim()
            if ($status -cne 'D') { $allDeleted = $false; break }
        }
        if ($allDeleted) { $exempt++ }
    }
    return $exempt
}

function Remove-TemporaryArtifacts {
    if ($archivePath -and (Test-Path -LiteralPath $archivePath)) {
        Remove-Item -LiteralPath $archivePath -Force -ErrorAction Stop
    }
    if ($exportDir -and (Test-Path -LiteralPath $exportDir)) {
        Remove-Item -LiteralPath $exportDir -Recurse -Force -ErrorAction Stop
    }
}

try {
    if ([string]::IsNullOrWhiteSpace($RepoRoot)) {
        $RepoRoot = Join-Path $PSScriptRoot '..'
    }
    $resolvedRoot = (Resolve-Path -LiteralPath $RepoRoot).ProviderPath
    $tempRoot = Join-Path ([IO.Path]::GetTempPath()) ('genesis-refgate-' + [guid]::NewGuid().ToString('N'))
    if (Test-PathWithinRoot -Path $tempRoot -Root $resolvedRoot) {
        throw 'STOP_ENV_BLOCKER: temporary evidence directory must be outside the repository'
    }
    New-Item -ItemType Directory -Path $tempRoot | Out-Null
    $script:LogPath = Join-Path $tempRoot 'refgate.log'
    New-Item -ItemType File -Path $script:LogPath | Out-Null
    $archivePath = Join-Path $tempRoot 'candidate.zip'
    $exportDir = Join-Path $tempRoot 'exported'

    Push-Location -LiteralPath $resolvedRoot
    $locationPushed = $true

    $rootResult = Invoke-Native -FilePath 'git' -Arguments @('rev-parse', '--show-toplevel')
    $rootCode = $rootResult.Code
    if ($rootCode -eq 0) {
        $actualRoot = $rootResult.Output | Select-Object -First 1
        if (-not $actualRoot -or (Get-NormalizedPath $actualRoot) -ne (Get-NormalizedPath $resolvedRoot)) {
            $rootCode = 1
        }
    }
    Write-GateResult -Name 'root' -Code $rootCode
    if ($rootCode -ne 0) { throw 'STOP_DESIGN_DRIFT: RepoRoot is not the Git worktree root' }

    $baseResult = Invoke-Native -FilePath 'git' -Arguments @('rev-parse', '--verify', ($BaseSha + '^{commit}'))
    $candidateResult = Invoke-Native -FilePath 'git' -Arguments @('rev-parse', '--verify', 'HEAD')
    $treeResult = Invoke-Native -FilePath 'git' -Arguments @('rev-parse', '--verify', 'HEAD^{tree}')
    $identityCode = 0
    foreach ($result in @($baseResult, $candidateResult, $treeResult)) {
        if ($result.Code -ne 0) { $identityCode = $result.Code }
    }
    $baseCommit = if ($baseResult.Output.Count -gt 0) { $baseResult.Output[0].Trim() } else { '' }
    $candidateSha = if ($candidateResult.Output.Count -gt 0) { $candidateResult.Output[0].Trim() } else { '' }
    $candidateTree = if ($treeResult.Output.Count -gt 0) { $treeResult.Output[0].Trim() } else { '' }
    foreach ($identity in @($baseCommit, $candidateSha, $candidateTree)) {
        if ($identity -notmatch '^[0-9a-fA-F]{40}$') { $identityCode = 1 }
    }
    Write-GateResult -Name 'identity' -Code $identityCode
    if ($identityCode -ne 0) { throw 'STOP_DESIGN_DRIFT: invalid BASE, candidate SHA, or candidate tree' }
    Write-Evidence "REFGATE_BASE=$baseCommit"
    Write-Evidence "REFGATE_CANDIDATE_SHA=$candidateSha"
    Write-Evidence "REFGATE_CANDIDATE_TREE=$candidateTree"

    $ancestryResult = Invoke-Native -FilePath 'git' -Arguments @('merge-base', '--is-ancestor', $baseCommit, $candidateSha)
    Write-GateResult -Name 'ancestry' -Code $ancestryResult.Code
    if ($ancestryResult.Code -ne 0) { throw 'STOP_DESIGN_DRIFT: BASE is not an ancestor of the candidate' }

    $initialStatus = Invoke-Native -FilePath 'git' -Arguments @('status', '--porcelain=v1', '--untracked-files=all') -ExcludeError
    $initialCode = $initialStatus.Code
    if ($initialCode -eq 0 -and $initialStatus.Output.Count -gt 0) { $initialCode = 1 }
    if ($initialCode -ne 0) { Show-NativeOutput -Result $initialStatus -Tail 40 }
    Write-GateResult -Name 'initial-clean' -Code $initialCode
    if ($initialCode -ne 0) { throw 'STOP_WORKTREE_DIRTY: clean committed candidate required' }

    $llvmDir = 'C:\Program Files\LLVM\bin'
    if (Test-Path -LiteralPath $llvmDir) {
        $env:PATH = $llvmDir + [IO.Path]::PathSeparator + $env:PATH
    }
    $env:CC = 'clang-cl'
    $env:CXX = 'clang-cl'
    if (-not (Get-Command sh -ErrorAction SilentlyContinue)) {
        foreach ($shCandidate in @('C:\Program Files\Git\bin\sh.exe', 'C:\Program Files\Git\usr\bin\sh.exe')) {
            if (Test-Path -LiteralPath $shCandidate) {
                $env:PATH = (Split-Path -Parent $shCandidate) + [IO.Path]::PathSeparator + $env:PATH
                break
            }
        }
    }

    $missing = @()
    foreach ($commandName in @('git', 'rustup', 'docker', 'sh', 'ssh-keygen', 'clang-cl', 'gitleaks')) {
        if (-not (Get-Command $commandName -ErrorAction SilentlyContinue)) { $missing += $commandName }
    }
    $prerequisiteCode = if ($missing.Count -gt 0) { 1 } else { 0 }
    if ($prerequisiteCode -ne 0) {
        Write-GateResult -Name 'prerequisites' -Code $prerequisiteCode
        throw "STOP_ENV_BLOCKER: missing required commands: $($missing -join ', ')"
    }

    $versionCommands = @(
        @{ Name = 'git'; FilePath = 'git'; Arguments = @('--version') },
        @{ Name = 'rustup'; FilePath = 'rustup'; Arguments = @('--version') },
        @{ Name = 'cargo-stable'; FilePath = 'rustup'; Arguments = @('run', 'stable', 'cargo', '--version') },
        @{ Name = 'rustc-stable'; FilePath = 'rustup'; Arguments = @('run', 'stable', 'rustc', '--version') },
        @{ Name = 'docker'; FilePath = 'docker'; Arguments = @('--version') },
        @{ Name = 'docker-compose'; FilePath = 'docker'; Arguments = @('compose', 'version') },
        @{ Name = 'docker-daemon'; FilePath = 'docker'; Arguments = @('info', '--format', '{{.ServerVersion}}') },
        @{ Name = 'sh'; FilePath = 'sh'; Arguments = @('-c', 'echo SH_OK') },
        @{ Name = 'clang-cl'; FilePath = 'clang-cl'; Arguments = @('--version') },
        @{ Name = 'gitleaks'; FilePath = 'gitleaks'; Arguments = @('version') }
    )
    foreach ($command in $versionCommands) {
        $result = Invoke-Native -FilePath $command.FilePath -Arguments $command.Arguments
        Write-Evidence "TOOL_BEGIN $($command.Name)"
        Show-NativeOutput -Result $result -Tail 8
        Write-Evidence "TOOL_END $($command.Name) exit=$($result.Code)"
        if ($result.Code -ne 0 -and $prerequisiteCode -eq 0) { $prerequisiteCode = $result.Code }
        if ($command.Name -eq 'gitleaks' -and (Get-ResultText $result) -notmatch '(?m)^\s*8\.24\.3\s*$') {
            if ($prerequisiteCode -eq 0) { $prerequisiteCode = 1 }
            Write-Evidence 'GITLEAKS_VERSION_MISMATCH: expected 8.24.3'
        }
    }
    Write-Evidence 'TOOL ssh-keygen=available'
    Write-GateResult -Name 'prerequisites' -Code $prerequisiteCode
    if ($prerequisiteCode -ne 0) { throw 'STOP_ENV_BLOCKER: required tool verification failed' }

    $env:GENESIS_F1A_EXPECT = 'HEAD'
    $env:GENESIS_F1A_EXPECT_SHA = $candidateSha
    $env:GENESIS_F1A_TREE_ID = $candidateTree
    Remove-Item Env:GENESIS_F1A_CASE -ErrorAction SilentlyContinue

    $fmtResult = Invoke-Native -FilePath 'rustup' -Arguments @('run', 'stable', 'cargo', 'fmt')
    Show-NativeOutput -Result $fmtResult -Tail 40
    $fmtCode = $fmtResult.Code
    if ($fmtCode -eq 0) {
        $fmtStatus = Invoke-Native -FilePath 'git' -Arguments @('status', '--porcelain=v1', '--untracked-files=all') -ExcludeError
        if ($fmtStatus.Code -ne 0) {
            $fmtCode = $fmtStatus.Code
        }
        elseif ($fmtStatus.Output.Count -gt 0) {
            $fmtCode = 1
            Write-Evidence 'FMT_DELTA_BEGIN'
            Show-NativeOutput -Result $fmtStatus -Tail 40
            Write-Evidence 'FMT_DELTA_END'
        }
    }
    Write-GateResult -Name 'fmt' -Code $fmtCode
    if ($fmtCode -ne 0) { throw 'GATE_FAIL: fmt; classify any formatting delta before amendment and clean rerun' }
    $null = Invoke-RequiredGate -Name 'fmt-check' -FilePath 'rustup' -Arguments @('run', 'stable', 'cargo', 'fmt', '--check') -ShowOutput

    $null = Invoke-RequiredGate -Name 'clippy' -FilePath 'rustup' -Arguments @('run', 'stable', 'cargo', 'clippy', '--all-targets', '--locked', '--', '-D', 'warnings') -Tail 80 -ShowOutput
    $null = Invoke-RequiredGate -Name 'doctest' -FilePath 'rustup' -Arguments @('run', 'stable', 'cargo', 'test', '--doc', '--locked') -Tail 60 -ShowOutput

    $archiveResult = Invoke-Native -FilePath 'git' -Arguments @('archive', '--format=zip', "--output=$archivePath", $candidateSha)
    Show-NativeOutput -Result $archiveResult -Tail 20
    $exportCode = $archiveResult.Code
    $expectedCount = 0
    $actualCount = 0
    if ($exportCode -eq 0) {
        try {
            New-Item -ItemType Directory -Path $exportDir | Out-Null
            Expand-Archive -LiteralPath $archivePath -DestinationPath $exportDir -Force -ErrorAction Stop
            $treeList = Invoke-Native -FilePath 'git' -Arguments @('ls-tree', '-r', '--name-only', $candidateSha)
            if ($treeList.Code -ne 0) {
                $exportCode = $treeList.Code
            }
            else {
                $expectedCount = @($treeList.Output | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }).Count
                $actualCount = @(Get-ChildItem -LiteralPath $exportDir -Recurse -File -Force).Count
                if ($expectedCount -le 0 -or $actualCount -ne $expectedCount) { $exportCode = 1 }
            }
        }
        catch {
            $exportCode = 1
            Write-Evidence "EXPORT_ERROR=$($_.Exception.Message)"
        }
    }
    Write-Evidence "EXPORT.expected=$expectedCount EXPORT.actual=$actualCount"
    Write-GateResult -Name 'export' -Code $exportCode
    if ($exportCode -ne 0) { throw 'GATE_FAIL: candidate export or tracked-file count mismatch' }

    $dirScan = Invoke-Native -FilePath 'gitleaks' -Arguments @('dir', '-v', '--redact', '--exit-code', '1', $exportDir)
    Show-NativeOutput -Result $dirScan -Tail 60
    $dirText = Get-ResultText $dirScan
    $dirCode = $dirScan.Code
    if ($dirCode -eq 0 -and $dirText -notmatch 'scanned .+ in [0-9]') {
        $dirCode = 1
        Write-Evidence 'GITLEAKS_DIR_SUMMARY_MISSING'
    }
    Write-GateResult -Name 'gitleaks-dir' -Code $dirCode
    if ($dirCode -ne 0) { throw 'GATE_FAIL: exported-tree secret scan failed or lacked completion evidence' }
    Write-Evidence 'GITLEAKS_DIR_COMPLETED=1'

    $range = "$baseCommit..$candidateSha"
    $countResult = Invoke-Native -FilePath 'git' -Arguments @('rev-list', '--count', $range)
    $countCode = $countResult.Code
    $expectedCommits = -1
    if ($countCode -eq 0 -and $countResult.Output.Count -gt 0) {
        $countText = $countResult.Output[0].Trim()
        if ($countText -match '^\d+$') { $expectedCommits = [int]$countText } else { $countCode = 1 }
    }
    elseif ($countCode -eq 0) { $countCode = 1 }
    Write-GateResult -Name 'commit-count' -Code $countCode
    if ($countCode -ne 0) { throw 'GATE_FAIL: could not calculate the independent commit count' }
    Write-Evidence "GITLEAKS_GIT_EXPECT=$expectedCommits"

    $exemptCommits = 0
    $expectedScanned = $expectedCommits
    if ($expectedCommits -gt 0) {
        try {
            $exemptCommits = Get-DeletionOnlyExemptCount -RepoRoot $resolvedRoot -Range $range
            $expectedScanned = $expectedCommits - $exemptCommits
        }
        catch {
            Write-GateResult -Name 'gitleaks-git' -Code 1
            throw 'GATE_FAIL: could not classify deletion-only commits'
        }
    }
    Write-Evidence "GITLEAKS_GIT_DELETION_ONLY_EXEMPT=$exemptCommits"
    Write-Evidence "GITLEAKS_GIT_EXPECT_SCANNED=$expectedScanned"

    if ($expectedCommits -gt 0) {
        $gitScan = Invoke-Native -FilePath 'gitleaks' -Arguments @('git', '-v', "--log-opts=$range", '--redact', '--exit-code', '1', $resolvedRoot)
        Show-NativeOutput -Result $gitScan -Tail 60
        $gitText = Get-ResultText $gitScan
        $gitCode = $gitScan.Code
        if ($gitCode -eq 0 -and $gitText -notmatch 'scanned .+ in [0-9]') {
            $gitCode = 1
            Write-Evidence 'GITLEAKS_GIT_SUMMARY_MISSING'
        }
        $countMatches = [regex]::Matches($gitText, '(\d+)\s+commits?\s+scanned', [Text.RegularExpressions.RegexOptions]::IgnoreCase)
        if ($gitCode -eq 0 -and $countMatches.Count -eq 0) {
            $gitCode = 1
            Write-Evidence 'GITLEAKS_GIT_COUNT_MISSING'
        }
        $observedCounts = @()
        foreach ($match in $countMatches) { $observedCounts += [int]$match.Groups[1].Value }
        if ($gitCode -eq 0 -and @($observedCounts | Where-Object { $_ -ne $expectedScanned }).Count -gt 0) {
            $gitCode = 1
            Write-Evidence 'GITLEAKS_GIT_COUNT_MISMATCH'
        }
        if ($observedCounts.Count -gt 0) { Write-Evidence "GITLEAKS_GIT_OBSERVED=$($observedCounts -join ',')" }
        Write-GateResult -Name 'gitleaks-git' -Code $gitCode
        if ($gitCode -ne 0) { throw 'GATE_FAIL: git-range secret scan failed or its evidence did not match the commit count' }
    }
    else {
        Write-Evidence 'GITLEAKS_GIT_RANGE=empty; git mode not invoked'
        Write-Evidence 'GITLEAKS_GIT_OBSERVED=none'
        Write-GateResult -Name 'gitleaks-git' -Code 0
    }

    $labKeys = Invoke-Native -FilePath 'sh' -Arguments @('lab/setup-keys.sh')
    Show-NativeOutput -Result $labKeys -Tail 20
    $labKeysCode = $labKeys.Code
    if ($labKeysCode -eq 0) {
        try {
            Protect-LabPrivateKeyAcl -KeyPath (Join-Path $resolvedRoot 'lab\.keys\operator_ed25519')
            Write-Evidence 'LAB_KEY_ACL=protected'
        }
        catch {
            $labKeysCode = 1
            Write-Evidence "LAB_KEY_ACL=$($_.Exception.Message)"
        }
    }
    Write-GateResult -Name 'lab-keys' -Code $labKeysCode
    if ($labKeysCode -ne 0) { throw "GATE_FAIL: lab-keys ($labKeysCode)" }

    $null = Invoke-RequiredGate -Name 'lab-up' -FilePath 'docker' -Arguments @('compose', '-f', 'lab/docker-compose.yml', 'up', '-d', '--build') -Tail 60 -ShowOutput

    $containerNames = @('genesis-target', 'genesis-internal-svc', 'genesis-dmz', 'genesis-osint-sim')
    $health = @{}
    $healthCode = 1
    for ($poll = 0; $poll -lt 90; $poll++) {
        $allHealthy = $true
        foreach ($containerName in $containerNames) {
            $healthResult = Invoke-Native -FilePath 'docker' -Arguments @('inspect', '--format={{.State.Health.Status}}', $containerName)
            if ($healthResult.Code -eq 0 -and $healthResult.Output.Count -gt 0) {
                $health[$containerName] = $healthResult.Output[0].Trim()
            }
            else {
                $health[$containerName] = 'unavailable'
            }
            if ($health[$containerName] -ne 'healthy') { $allHealthy = $false }
        }
        if ($allHealthy) { $healthCode = 0; break }
        if ($poll -lt 89) { Start-Sleep -Seconds 2 }
    }
    foreach ($containerName in $containerNames) {
        $reportedHealth = if ($health.ContainsKey($containerName)) { $health[$containerName] } else { 'not-checked' }
        Write-Evidence "HEALTH $containerName=$reportedHealth"
    }
    Write-GateResult -Name 'lab-health' -Code $healthCode
    if ($healthCode -ne 0) { throw 'STOP_ENV_BLOCKER: dirty lab did not report four healthy containers within 90 polls' }

    $env:GENESIS_LAB_REQUIRED = '1'
    $null = Invoke-RequiredGate -Name 'lab-test' -FilePath 'rustup' -Arguments @('run', 'stable', 'cargo', 'test', '--locked', '--all-targets') -Tail 100 -ShowOutput
    $null = Invoke-RequiredGate -Name 'build-release' -FilePath 'rustup' -Arguments @('run', 'stable', 'cargo', 'build', '--release', '--locked') -Tail 60 -ShowOutput

    $null = Invoke-RequiredGate -Name 'diff-check' -FilePath 'git' -Arguments @('diff', '--check', $baseCommit, $candidateSha) -ShowOutput

    $finalHead = Invoke-Native -FilePath 'git' -Arguments @('rev-parse', '--verify', 'HEAD')
    $finalTree = Invoke-Native -FilePath 'git' -Arguments @('rev-parse', '--verify', 'HEAD^{tree}')
    $finalIdentityCode = 0
    if ($finalHead.Code -ne 0 -or $finalHead.Output.Count -eq 0 -or $finalHead.Output[0].Trim() -ne $candidateSha) {
        $finalIdentityCode = if ($finalHead.Code -ne 0) { $finalHead.Code } else { 1 }
    }
    if ($finalTree.Code -ne 0 -or $finalTree.Output.Count -eq 0 -or $finalTree.Output[0].Trim() -ne $candidateTree) {
        if ($finalIdentityCode -eq 0) { $finalIdentityCode = if ($finalTree.Code -ne 0) { $finalTree.Code } else { 1 } }
    }
    Write-GateResult -Name 'final-identity' -Code $finalIdentityCode
    if ($finalIdentityCode -ne 0) { throw 'GATE_FAIL: candidate SHA or tree changed during the gate' }

    $finalStatus = Invoke-Native -FilePath 'git' -Arguments @('status', '--porcelain=v1', '--untracked-files=all') -ExcludeError
    $finalCleanCode = $finalStatus.Code
    if ($finalCleanCode -eq 0 -and $finalStatus.Output.Count -gt 0) { $finalCleanCode = 1 }
    if ($finalCleanCode -ne 0) { Show-NativeOutput -Result $finalStatus -Tail 40 }
    Write-GateResult -Name 'final-clean' -Code $finalCleanCode
    if ($finalCleanCode -ne 0) { throw 'GATE_FAIL: final worktree status is not clean' }

    if ($script:Fail -ne 0) { throw 'GATE_FAIL: one or more gates failed' }
    $exitCode = 0
}
catch {
    $script:Fail = 1
    $exitCode = 1
    Write-Evidence "REFGATE_ERROR=$($_.Exception.Message)"
    if ($script:LogPath) { Write-Evidence "EVIDENCE_LOG=$script:LogPath" }
    Write-Evidence 'OVERALL fail=1'
    $failureSummaryWritten = $true
}
finally {
    try { Remove-TemporaryArtifacts }
    catch {
        $script:Fail = 1
        $exitCode = 1
        Write-Evidence "CLEANUP_ERROR=$($_.Exception.Message)"
        if (-not $failureSummaryWritten) {
            if ($script:LogPath) { Write-Evidence "EVIDENCE_LOG=$script:LogPath" }
            Write-Evidence 'OVERALL fail=1'
            $failureSummaryWritten = $true
        }
    }
    if ($locationPushed) { Pop-Location -ErrorAction SilentlyContinue }
}

if ($exitCode -eq 0) {
    Write-Evidence "EVIDENCE_LOG=$script:LogPath"
    Write-Evidence 'OVERALL fail=0'
    Write-Evidence 'MARKER_REFGATE_DONE'
}

exit $exitCode
