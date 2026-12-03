# Build, sign and (optionally) publish a Mail Insite release from Windows.
# The PowerShell twin of scripts/sign-release.sh; makes the same three files.
#   .\scripts\sign-release.ps1 v1.5.0 [-Publish] [-Key $HOME\.ssh\mail-insite-release]
# Needs Git for Windows (2.40 or later), the Windows OpenSSH client (ssh-keygen) and,
# for -Publish, the GitHub CLI (gh) signed in. Run it on the computer that holds the
# private signing key (see deploy/keys/README.md).
param(
    [Parameter(Mandatory = $true, Position = 0)][string]$Tag,
    [switch]$Publish,
    [string]$Key = $(if ($env:MAIL_INSITE_SIGNING_KEY) { $env:MAIL_INSITE_SIGNING_KEY } else { Join-Path $HOME ".ssh\mail-insite-release" })
)
$ErrorActionPreference = "Stop"

function Fail($msg) { Write-Host $msg -ForegroundColor Red; exit 1 }
function Run($exe, [string[]]$argv) {
    & $exe @argv
    if ($LASTEXITCODE -ne 0) { Fail "$exe failed (exit $LASTEXITCODE)." }
}
$noBom = New-Object System.Text.UTF8Encoding($false)

Set-Location (git rev-parse --show-toplevel)
if ($Tag -notmatch '^v\d+\.\d+\.\d+$') { Fail "Use a tag like v1.5.0." }
$ver = $Tag.Substring(1)
$fileVer = (Get-Content VERSION -Raw).Trim()
if ($fileVer -ne $ver) { Fail "VERSION says $fileVer, not $ver." }
if (-not (Test-Path deploy/keys/allowed_signers) -or (Get-Item deploy/keys/allowed_signers).Length -eq 0) { Fail "deploy/keys/allowed_signers is missing." }
if (git status --porcelain) { Fail "Commit your changes first." }
if (-not (Test-Path $Key)) { Fail "Signing key not found at $Key." }

$commit = (git rev-parse HEAD).Trim()
$name = "mail-insite-$ver"
$out = "dist/$Tag"
if (Test-Path $out) { Remove-Item -Recurse -Force $out }
New-Item -ItemType Directory -Force $out | Out-Null

# Source tarball with a COMMIT file (the installer reads it), gzipped by git itself.
# autocrlf off so Windows line endings never reach the Linux installer.
Run git @("-c", "core.autocrlf=false", "-c", "core.eol=lf", "archive", "--format=tar.gz", "--prefix=$name/", "--add-virtual-file=$name/COMMIT:$commit", "-o", "$out/$name.tar.gz", "HEAD")

# SHA256SUMS in sha256sum format: lowercase hash, two spaces, name, LF, no BOM.
$hash = (Get-FileHash -Algorithm SHA256 "$out/$name.tar.gz").Hash.ToLower()
$sums = (Resolve-Path $out).Path + "\SHA256SUMS"
[System.IO.File]::WriteAllText($sums, "$hash  $name.tar.gz`n", $noBom)

Run ssh-keygen @("-Y", "sign", "-f", $Key, "-n", "mail-insite-release", $sums)
# Verify the way the installer will (cmd for a byte-exact stdin redirect).
cmd /c "ssh-keygen -Y verify -f deploy\keys\allowed_signers -I releases@mail-insite -n mail-insite-release -s `"$sums.sig`" < `"$sums`""
if ($LASTEXITCODE -ne 0) { Fail "The signature did not verify against deploy/keys/allowed_signers. Is the public key there the one for $Key?" }
Write-Host "Signed release files are in $out" -ForegroundColor Green

if ($Publish) {
    # Reuse an existing tag only if it is on this commit.
    $existing = git rev-parse -q --verify "refs/tags/$Tag^{commit}"
    if ($existing) {
        if ($existing.Trim() -ne $commit) { Fail "Tag $Tag already exists on another commit ($($existing.Trim().Substring(0,7))). Bump VERSION for a new release, or delete the tag with: git tag -d $Tag; git push origin :refs/tags/$Tag" }
    } else {
        Run git @("tag", "-a", $Tag, "-m", "Mail Insite $ver", $commit)
    }
    Run git @("push", "origin", $Tag)
    Run gh @("release", "create", $Tag, "--title", "Mail Insite $ver", "--notes", "See CHANGELOG.md",
        "$out/$name.tar.gz", "$out/SHA256SUMS", "$out/SHA256SUMS.sig")
}
