# Releasing

One maintainer, best effort. Every push is a normal fast-forward: no `--force`, `--mirror`, `--tags` or
deletion refspec. Rulesets block force-pushes and deletions on `1.1.1*-carry`, `OpenSSL_1_1_1-continued`
and `tools`, and any move or deletion of `carry/*` and `tarball/*` tags; `1.1.1*-carry` and `tools`
require signed commits.

## The weekly watcher

`upstream-watch.yml` (on the default branch) runs `tools/watch.py` every Monday and on demand.

- **Green:** nothing changed.
- **Red, exit 1 (a change):** read the report in the run log. Run it locally with
  `python3 -I tools/watch.py --state watch-state.json --write-state /tmp/new.json`, review
  `diff watch-state.json /tmp/new.json`, act on it (below), then commit the reviewed state to `tools`
  (signed). The commit is the acknowledgement; the next run is green.
- **Red, exit 2 (a fetch error):** a source was unreachable or its format changed. Re-run; if it
  persists, fix the parser.
- The first committed `watch-state.json` (9 Oct 2026) already expects the signed `carry/1.1.1zi-jz2` tag
  (peeled `d952ab0f`), so the first run after the release push is green. The `1.1.1*-carry`, `ci` and
  `tools` heads move with ordinary pushes and are reported, not compared; every tag and
  `OpenSSL_1_1_1-continued` are compared.
- GitHub disables a scheduled workflow after 60 days without repository activity. Re-enable it in the
  Actions tab; meanwhile run the same script by hand.

| Change | Action |
|---|---|
| `al2`: a new `openssl11` version (newer than every reviewed one; next 1.1.1zk) | A new release: the next section. |
| `al2`: a rebuild of a known version (`1.1.1zj-1.amzn2.0.2` after `…0.1`) | Not a new OpenSSL release: "A fix between two OpenSSL releases" below. |
| `secadv` / `vulns111` | Read the advisory. If it affects 1.1.1, decide: wait for the AL2 source, or backport from OpenSSL's public 3.x commit (labelled "unreviewed 1.1.1 backport", with a test). A backport is released as in "A fix between two OpenSSL releases". |
| `cpanel` | Compare their new patches with ours (`tools/ports_audit.py`); a semantic difference is a review item. |
| `kzalewski` | Informational. |
| `fork` | Expected after our own pushes: update the state with the push. Unexpected: investigate first. |

## A new OpenSSL 1.1.1 release (for example 1.1.1zj in Amazon Linux 2)

1. Resolve `mirror.list`, read `repodata/repomd.xml` and `primary.xml.gz`, and take the new SRPM's sha256
   (its pkgid) and blobstore location. Download it from
   `https://cdn.amazonlinux.com/blobstore/<sha256>/<name>`.
2. `tools/import_release.py rpm-verify SRPM --key keys/amazon-linux-2-….asc --expect-sha256 …`, then
   `rpm-extract` the tarball. Add both hashes to `releases.json`.
3. Check that it is OpenSSL's release: CHANGES has the new section, `opensslv.h` the new version, the
   member owner is root/root (a repack is noted), and the diff against the previous release matches the
   new CHANGES entries and advisories.
4. Import it (add the version to `tools/build_mirror.py` and its pins), twice into empty repositories;
   the ids must agree. Push the new import commit to `OpenSSL_1_1_1-continued` and its `tarball/1.1.1zX`
   tag (signed tag from this release on: `git tag -s tarball/1.1.1zX <import>` before its first push, as the
   tag ruleset forbids moving it later). The import's tree holds OpenSSL's six upstream workflows, which run on
   any push (`on: push`, tags included), and `actions/checkout` is on the actions allowlist: disable Actions
   for this push (Settings → Actions → General) and re-enable it, with the same allowlist (`JohnsterID/*`,
   `actions/checkout@*`), before step 7.
5. Reconcile the carry: diff the previous release plus the carried fixes against the new tarball, limited to the
   files the fixes touch. For each fix: keep OpenSSL's code where it differs, drop our backport once
   OpenSSL's release contains the fix, and record the comparison (a semantic difference from our port is
   worth a note to openssl-security@openssl.org). Never write "fixed in 1.1.1zX" for our own backports.
6. Create `1.1.1zX-carry` from the new import: the remaining fixes (signed, `cherry-pick -x -S`), then
   cherry-pick the `.github` commits from the current carry branch (README, SECURITY.md, carry-ci, the
   watcher, and the removal of the six upstream workflows), then the version commit
   `OPENSSL_VERSION_TEXT "OpenSSL 1.1.1zX-jz1  <date>"` (made when it will be published, never dated ahead),
   then the README update for the release. The version commit is the tag target, so it comes after the
   `.github` commits, as in jz3: its tree then holds no upstream workflow, whose `on: push` would start
   OpenSSL's dead jobs (168 per pushed ref) for the tag push. Rulesets and CI use `1.1.1*-carry`, so they
   apply unchanged. The date is the publication day, the day of steps 8–9. A carry branch prepared earlier
   is re-made that day: the version text, the CHANGES heading and the README's version line, test date and
   asset hash change, nothing else (a correction made at the same time is reviewed as such), and step 7's
   tests run again on the re-made tree. The asset hash is known only then (`git archive` records the version
   commit's id and time).
7. CI green on the new branch. A new `1.1.1zX-carry` is a new branch, so push it directly (carry-ci runs on
   `1.1.1*-carry`); `ci` holds the previous carry and moving it to a new base is not a fast-forward. A later
   release on the same carry branch (jz2 after jz1) is pushed to that branch in two parts: the fix commits and
   the version commit first, then, once carry-ci is green and the tag is pushed (step 8), the README commit
   that names the tag and the asset hash. `ci` can stand in for the first part only while it is an ancestor
   of the carry branch. Push step 4's import before the branch, so that the branch
   push adds only signed commits (`1.1.1*-carry` requires them; the import commit is unsigned and its branch
   is outside that rule). Native and ARM `make test`, abidiff and the export tables against the previous
   carry.
8. Sign and push the tag (`git tag -s carry/1.1.1zX-jz1 <version commit>`), build the release asset with
   `git archive --format=tar --prefix=openssl-1.1.1zX-jz1/ <tag> | gzip -n -9`, write SHA256SUMS, sign it
   (`ssh-keygen -Y sign -n file`), create a draft release, check it, publish it. Add the tag and the asset
   hash to `releases.json` (`fork.refs`: the peeled tag and every ref this release moved), commit the reviewed
   `watch-state.json` with them, and push `tools` last: tools CI compares `fork.refs` with the published refs
   and re-archives each carry tag, so it fails until steps 4–8 are pushed.
9. Switch the default branch to `1.1.1zX-carry` (Settings → General). Update the README's ref table.

## A fix between two OpenSSL releases (jz2, jz3, … on the same base)

OpenSSL's version stays the same, so the base does too. `OpenSSL_1_1_1-continued` gets one commit per new OpenSSL
release tarball and nothing else: **it, `tarball/1.1.1zX` and `releases` in `releases.json` do not change**. There is no
import, no new carry branch and no new default branch (steps 3-5 and 9 above). The fix goes on the existing `1.1.1zX-carry` branch and becomes the next `carry/1.1.1zX-jzN`. The
letter in the version is OpenSSL's; only the `jzN` is ours.

1. **Where the fix comes from:**
   - *An Amazon rebuild* (the RPM release changes, the version doesn't). Verify the source RPM as in steps 1 and 2 above
     and compare its tarball with `releases.json`.
     - The same tarball: the change is in the RPM's patches. Read the spec changelog and compare every new patch with the
       carried changes: already carried (compare the library code, note the result in the README), not carried (a
       candidate), or packaging only (ignore).
     - Another tarball: compare the content. If only the archive bytes differ, note it in `releases.json`. If the content
       differs, stop and decide: the published import and its tag never move.
   - *An OpenSSL advisory* without public 1.1.1 source: backport the public 3.x commit.
   - An advisory's "1.1.1 is not affected" is about OpenSSL's own assessment. Check our source too: 1.1.1zj has the code
     of CVE-2026-121482, and Amazon fixed it.
2. **The commits** on the carry branch, signed: the fix with its upstream author, saying where the 1.1.1 code comes from
   and that OpenSSL has not reviewed it; a test that fails without the fix (ours in its own commit); the version commit
   (`-jzN`, CHANGES), dated the publication day as in step 6; then the README. The other `.github`
   commits are on the branch already.
3. **Test and publish** as in steps 7 and 8, in the order for a later release on the same carry branch: the fixes and the
   version commit, carry-ci green, the tag and the release, the README commit, `tools` last. If the 1.1.1 code was taken
   from an Amazon patch, the carry's entry in `releases.json` pins the source RPM and the patch (`patch_sources`).
4. **If nothing needs carrying,** commit only the reviewed `watch-state.json` to `tools`.

When OpenSSL's next release has public source, step 5 above decides for each carried fix whether OpenSSL's code replaces it.

## Signing

- SSH signing key `~/.ssh/id_ed25519_sign`, added to GitHub as a Signing key, offline backup. Its public
  key is in `keys/allowed_signers` with `namespaces="git,file"`.
- `git config gpg.format ssh`, `user.signingkey`, `commit.gpgSign true`, `tag.gpgSign true`.
- Release tags are signed annotated tags. The tag message repeats the base release, the carried fixes and
  the asset's sha256.
- The 1.1.1zi-jz2 version commit `d952ab0f` stays unsigned: it is the hardware-tested object, and re-making it
  would change its id and the asset hash. The signed tag covers it.
- A rotated or compromised key: remove it on GitHub, publish the revocation and the new key in
  `keys/allowed_signers`, and re-sign the current release tags under new names only if needed (tags never
  move).
