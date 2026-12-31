param(
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]] $Files
)

try {
    $ErrorActionPreference = 'Stop'
    if (-not (Get-Module -ListAvailable -Name PSScriptAnalyzer)) {
        [Console]::Error.WriteLine('PSScriptAnalyzer is not installed.')
        exit 3
    }
    Import-Module PSScriptAnalyzer -ErrorAction Stop
    $findings = foreach ($file in $Files) {
        Invoke-ScriptAnalyzer -Path $file -Severity Error, Warning
    }
    if ($findings) {
        $findings | Format-Table RuleName, ScriptName, Line, Message -AutoSize | Out-String -Width 240 | Write-Output
        exit 1
    }
} catch {
    [Console]::Error.WriteLine($_)
    exit 2
}
