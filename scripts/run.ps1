# Launcher for the GARBAGE CLI (PowerShell). Requires Python 3.10 or newer.
$ErrorActionPreference = "Stop"

$MinimumMajor = 3
$MinimumMinor = 10
$VersionSnippet = 'import sys; print("%d.%d" % sys.version_info[:2])'

function Write-RunError {
    param([string]$Message)
    [Console]::Error.WriteLine($Message)
}

# Resolve one interpreter. GARBAGE_PYTHON overrides discovery (virtualenvs,
# tests, custom installs) and must name a single executable.
$Override = $env:GARBAGE_PYTHON
if (-not [string]::IsNullOrWhiteSpace($Override)) {
    $PythonCommand = Get-Command -Name $Override -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -ne $PythonCommand) {
        $Python = $PythonCommand.Source
    } elseif (Test-Path -LiteralPath $Override -PathType Leaf) {
        $Python = (Resolve-Path -LiteralPath $Override).Path
    } else {
        Write-RunError "GARBAGE_PYTHON is set to '$Override', but it is not an executable. Fix the variable or unset it."
        exit 127
    }
    $PythonPrefix = @()
} else {
    $PythonCommand = Get-Command -Name py -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -ne $PythonCommand) {
        $Python = $PythonCommand.Source
        $PythonPrefix = @('-3')
    } else {
        $PythonCommand = Get-Command -Name python -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($null -eq $PythonCommand) {
            Write-RunError "GARBAGE requires Python $MinimumMajor.$MinimumMinor or newer. No Python interpreter was found on PATH. Install one or set GARBAGE_PYTHON."
            exit 127
        }
        $Python = $PythonCommand.Source
        $PythonPrefix = @()
    }
}

$VersionText = (& $Python @PythonPrefix -c $VersionSnippet 2>$null | Out-String).Trim()
# A positive -match guarantees $Matches is populated before it is read.
if ($LASTEXITCODE -eq 0 -and $VersionText -match '^\s*(\d+)\.(\d+)') {
    $Major = [int]$Matches[1]
    $Minor = [int]$Matches[2]
} else {
    Write-RunError "Could not determine the Python version with '$Python'. GARBAGE requires Python $MinimumMajor.$MinimumMinor or newer."
    exit 2
}
if ($Major -lt $MinimumMajor -or ($Major -eq $MinimumMajor -and $Minor -lt $MinimumMinor)) {
    Write-RunError "GARBAGE requires Python $MinimumMajor.$MinimumMinor or newer; found $VersionText from '$Python'."
    exit 2
}

# Inspect the user's arguments before adding environment-derived flags.
$UserArgs = @($args)
$DetectedCommand = ''
$SkipNext = $false
$ExplicitDatabase = $false
$ExplicitPort = $false
foreach ($Arg in $UserArgs) {
    $Text = [string]$Arg
    if ($SkipNext) { $SkipNext = $false; continue }
    if ($Text -eq '--database') { $ExplicitDatabase = $true; $SkipNext = $true; continue }
    if ($Text -like '--database=*') { $ExplicitDatabase = $true; continue }
    if ($Text -eq '--port' -or $Text -like '--port=*') { $ExplicitPort = $true; continue }
    if ($Text -eq '-h' -or $Text -eq '--help' -or $Text -eq '--version') { continue }
    if ($Text -like '-*') { continue }
    if ([string]::IsNullOrEmpty($DetectedCommand)) { $DetectedCommand = $Text }
}

# Explicit command-line flags win over the environment.
$ModuleArgs = @()
if (-not [string]::IsNullOrEmpty($env:GARBAGE_DATABASE) -and -not $ExplicitDatabase) {
    $ModuleArgs += @('--database', $env:GARBAGE_DATABASE)
}
$ModuleArgs += $UserArgs
if (-not [string]::IsNullOrEmpty($env:GARBAGE_PORT) -and -not $ExplicitPort -and
    ($DetectedCommand -eq 'serve' -or $DetectedCommand -eq 'app')) {
    $PortNumber = 0
    if (-not [int]::TryParse($env:GARBAGE_PORT, [ref]$PortNumber) -or
        $PortNumber -lt 0 -or $PortNumber -gt 65535) {
        Write-RunError "GARBAGE_PORT must be a number between 0 and 65535; found '$($env:GARBAGE_PORT)'."
        exit 2
    }
    $ModuleArgs += @('--port', $env:GARBAGE_PORT)
}

# Each argument stays a separate element: spaces, quotes and Unicode survive.
$Invocation = @($Python) + @($PythonPrefix) + @('-m', 'garbage_intel') + @($ModuleArgs)

# Test hook: emit the exact argv as NUL-separated tokens without running
# Python or starting a server. GARBAGE_RUN_DEBUG=1 enables it.
if ($env:GARBAGE_RUN_DEBUG -eq '1') {
    foreach ($Arg in $Invocation) { [Console]::Out.Write([string]$Arg + [char]0) }
    exit 0
}

$Executable = [string]$Invocation[0]
$Forward = @()
if ($Invocation.Count -gt 1) { $Forward = $Invocation[1..($Invocation.Count - 1)] }

# PowerShell 7.3+ re-quotes native arguments on Windows by default, which can
# mangle embedded quotes; "Standard" forwards each argument literally.
# Restore the caller's preference when done.
$ArgumentPassing = Get-Variable -Name PSNativeCommandArgumentPassing -ErrorAction SilentlyContinue
if ($null -ne $ArgumentPassing) {
    $PreviousArgumentPassing = $ArgumentPassing.Value
    $ArgumentPassing.Value = 'Standard'
}

Push-Location (Join-Path $PSScriptRoot '..')
try {
    & $Executable @Forward
    $StatusCode = $LASTEXITCODE
} finally {
    Pop-Location
    if ($null -ne $ArgumentPassing) { $ArgumentPassing.Value = $PreviousArgumentPassing }
}
exit $StatusCode
