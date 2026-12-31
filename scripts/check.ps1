# Runs the checks every change must pass, and stops at the first failure.
Set-Location (Split-Path $PSScriptRoot)
$steps = @(
    @('fmt', '--check'),
    @('clippy', '--locked', '--all-targets', '--', '-D', 'warnings'),
    @('test', '--locked')
)
foreach ($step in $steps) {
    Write-Host "== cargo $step"
    & cargo @step
    if ($LASTEXITCODE -ne 0) {
        Write-Host "FAILED: cargo $step"
        exit $LASTEXITCODE
    }
}
Write-Host 'All checks passed.'
