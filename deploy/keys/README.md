# Release signing keys

Native (LXC) installs only install **signed releases** when updating, from the web or with
`install.sh --update`. Each release carries three files:

| File | What it is |
|---|---|
| `mail-insite-X.Y.Z.tar.gz` | the source of that version |
| `SHA256SUMS` | the SHA-256 of the tarball |
| `SHA256SUMS.sig` | an SSH signature over `SHA256SUMS` (namespace `mail-insite-release`) |

The installer checks the signature against `/opt/mail-insite/trust/allowed_signers` and the
tarball against the signed SHA-256 before anything is installed. HTTPS alone is not trusted.

`allowed_signers` in this folder holds the public key(s). It is copied to new installs, and on
an existing install it is only replaced by a release that was itself verified with the old key,
so keys can be rotated by publishing one release that lists both keys.

Until this folder has an `allowed_signers` file, web updates stay switched off.

## One-time setup

Make a key on your own computer (keep the private key off the server and out of git):

```sh
ssh-keygen -t ed25519 -C releases@mail-insite -f ~/.ssh/mail-insite-release
# or, with a hardware key such as a YubiKey:
ssh-keygen -t ed25519-sk -C releases@mail-insite -f ~/.ssh/mail-insite-release
```

Add the public key here and commit it:

```sh
printf 'releases@mail-insite namespaces="mail-insite-release" %s\n' \
  "$(cut -d' ' -f1,2 ~/.ssh/mail-insite-release.pub)" > deploy/keys/allowed_signers
git add deploy/keys/allowed_signers && git commit -m "Add release signing key" && git push
```

### On Windows (PowerShell)

Needs the built-in OpenSSH client (`ssh-keygen`), Git for Windows and, to publish, the GitHub CLI (`gh auth login`).

```powershell
ssh-keygen -t ed25519 -C releases@mail-insite -f $HOME\.ssh\mail-insite-release
$pub = (Get-Content $HOME\.ssh\mail-insite-release.pub -Raw).Split(' ')[0..1] -join ' '
[IO.File]::WriteAllText("$PWD\deploy\keys\allowed_signers", "releases@mail-insite namespaces=`"mail-insite-release`" $pub`n")
git add deploy/keys/allowed_signers; git commit -m "Add release signing key"; git push
```

Then sign with `.\scripts\sign-release.ps1 v1.4.0 -Publish` (if scripts are blocked, run
`Set-ExecutionPolicy -Scope Process Bypass` first).

## Publishing a release

Bump `VERSION`, commit and push, then:

```sh
scripts/sign-release.sh v1.4.0             # builds, signs and verifies into dist/
scripts/sign-release.sh v1.4.0 --publish   # also tags and uploads the release with gh
```

## Rotating the key

1. Make the new key and **add** its line to `allowed_signers` (keep the old line).
2. Publish a release signed with the **old** key. Installs pick up both keys.
3. Remove the old line and sign from then on with the new key.

If the key is lost or leaked, existing installs must be moved to a new key by hand:
replace `/opt/mail-insite/trust/allowed_signers` on each server.
