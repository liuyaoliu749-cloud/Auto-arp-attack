[CmdletBinding()]
param(
    [string]$RepoName = "Auto-arp-attack",
    [string]$Description = "Auto arp attack - Windows-first intranet IP-MAC scanner, device fingerprinting and automated attack validation with Wireshark-assisted packet capture",
    [ValidateSet("public", "private")]
    [string]$Visibility = "public",
    [string]$GitUserName = "",
    [string]$GitEmail = ""
)

$ErrorActionPreference = "Stop"

function Fail([string]$Message) {
    Write-Host "[x] $Message" -ForegroundColor Red
    exit 1
}

Set-Location -LiteralPath $PSScriptRoot

if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    Fail "Git was not found. Install Git for Windows: https://git-scm.com/download/win"
}

$GhExe = (Get-Command gh -ErrorAction SilentlyContinue).Source
if (-not $GhExe) {
    $ghCandidates = @(
        (Join-Path $env:ProgramFiles "GitHub CLI\gh.exe"),
        (Join-Path ${env:ProgramFiles(x86)} "GitHub CLI\gh.exe"),
        (Join-Path $env:LOCALAPPDATA "Programs\GitHub CLI\bin\gh.exe")
    )
    $ghCandidates += Get-ChildItem -Path $env:LOCALAPPDATA -Directory -Filter "copilot-desktop-gh-*" -ErrorAction SilentlyContinue |
        ForEach-Object { Join-Path $_.FullName "gh.exe" }
    foreach ($candidate in $ghCandidates) {
        if ($candidate -and (Test-Path -LiteralPath $candidate)) {
            $GhExe = $candidate
            break
        }
    }
}
if (-not $GhExe) {
    Write-Host "[!] GitHub CLI (gh) was not found." -ForegroundColor Yellow
    Write-Host "    Install it from https://cli.github.com/ and reopen the terminal."
    Write-Host "    Then run this script again."
    exit 1
}
Write-Host "[*] GitHub CLI: $GhExe"

& $GhExe auth status *> $null
if ($LASTEXITCODE -ne 0) {
    Write-Host "[*] GitHub CLI is not signed in. Starting browser login..." -ForegroundColor Cyan
    & $GhExe auth login --hostname github.com --git-protocol https --web
    if ($LASTEXITCODE -ne 0) {
        Fail "GitHub login failed. Run 'gh auth login' manually and try again."
    }
}

$owner = (& $GhExe api user --jq .login 2>$null).Trim()
if (-not $owner) {
    Fail "Could not determine the GitHub account. Run 'gh auth status'."
}
Write-Host "[*] GitHub account: $owner"

if (-not $GitUserName) {
    $GitUserName = (git config --global --get user.name 2>$null)
}
if (-not $GitEmail) {
    $GitEmail = (git config --global --get user.email 2>$null)
}
if (-not $GitUserName) {
    $GitUserName = Read-Host "Git commit author name (for example: your GitHub username)"
}
if (-not $GitEmail) {
    $GitEmail = Read-Host "Git commit author email (for example: 12345+user@users.noreply.github.com)"
}
if (-not $GitUserName -or -not $GitEmail) {
    Fail "Git author name/email is required for the initial commit."
}
git config user.name $GitUserName
git config user.email $GitEmail

if (-not (Test-Path -LiteralPath (Join-Path $PSScriptRoot ".git"))) {
    Write-Host "[*] Initializing local Git repository..." -ForegroundColor Cyan
    git init -b main
    if ($LASTEXITCODE -ne 0) {
        git init
        git checkout -b main
    }
}

git add -A
if ($LASTEXITCODE -ne 0) {
    Fail "git add failed."
}

git rev-parse --verify HEAD *> $null
if ($LASTEXITCODE -ne 0) {
    Write-Host "[*] Creating the initial commit..." -ForegroundColor Cyan
    git commit -m "Initial commit: Auto arp attack intranet scanner and auto attack toolkit"
    if ($LASTEXITCODE -ne 0) {
        Fail "Initial commit failed."
    }
} else {
    $dirty = git status --porcelain
    if ($dirty) {
        Write-Host "[*] Committing local changes..." -ForegroundColor Cyan
        git commit -m "chore: sync repository files"
        if ($LASTEXITCODE -ne 0) {
            Fail "Commit failed."
        }
    }
}

$existingRemote = (git remote get-url origin 2>$null)
if ($LASTEXITCODE -ne 0 -or -not $existingRemote) {
    $null = & $GhExe repo view "$owner/$RepoName" --json name --jq .name 2>$null
    if ($LASTEXITCODE -eq 0) {
        Write-Host "[*] GitHub repository already exists; adding origin and pushing..." -ForegroundColor Cyan
        git remote add origin "https://github.com/$owner/$RepoName.git"
        if ($LASTEXITCODE -ne 0) {
            Fail "git remote add failed."
        }
    } else {
        $visibilityFlag = if ($Visibility -eq "public") { "--public" } else { "--private" }
        Write-Host "[*] Creating GitHub repository $owner/$RepoName ($Visibility) and pushing..." -ForegroundColor Cyan
        & $GhExe repo create $RepoName $visibilityFlag --source . --remote origin --push --description $Description
        if ($LASTEXITCODE -ne 0) {
            Fail "gh repo create failed. Check whether the repository name is available."
        }
        Write-Host "[OK] Repository created: https://github.com/$owner/$RepoName" -ForegroundColor Green
        Write-Host "     Anyone can view, fork and open pull requests on a public repository." -ForegroundColor Green
        exit 0
    }
}

git push -u origin HEAD
if ($LASTEXITCODE -ne 0) {
    Fail "git push failed. If the remote already has commits, pull/rebase first or create an empty repository."
}

Write-Host "[OK] Pushed successfully: https://github.com/$owner/$RepoName" -ForegroundColor Green
Write-Host "     Anyone can view, fork and open pull requests on a public repository." -ForegroundColor Green
