# kk

> knock knock, who's there?

`kk` encrypts a file or a directory into a single self-contained `.kk` asset using OpenSSL. It is a security-oriented tool for accessing, decrypting, and encrypting assets using advanced techniques. It was developed to support long-term intellectual property preservation and retrieval using public or private sources. The primary objectives are to preserve confidentiality in a portable, reliable, and self-contained format that will still be valid decades from now.

There are two scripts:

| script | version | what it is |
| --- | --- | --- |
| `kk.sh` | 0.2.9 | the archive: encrypt, decrypt, inspect, verify |
| `kk-provenance.sh` | 0.1.0 | the provenance: seal an archive using git signing keys, timestamp it with OpenTimestamps, push it |

`kk.sh` is the tool. `kk-provenance.sh` is how you prove *when* you had it.

---

# Basic Usage

`kk` takes a path. If no asset exists for that path yet, it encrypts. If one does, it tells you and stops.

```bash
kk project/            # encrypt a directory
kk document.pdf        # encrypt a file
```

Both create one asset in the vault, for example:

```text
.kk/20260923191228.385322-6c07a94e07.kk
```

Get it back:

```bash
kk -d project/         # decrypt (restores the original path)
kk -d project/ /tmp/x  # decrypt to somewhere else
```

Look before you leap:

```bash
kk ls                  # list assets
kk -i project/         # show one asset's metadata
kk --check             # compare stored hashes against what is on disk now
kk --dry-run project/  # say what would happen, change nothing
```

If you would rather not be prompted for a passphrase every time:

```bash
kk --ppfile ~/.kk-pass project/
```

**Exit codes matter.** `0` success, non-zero failure. `--check` returns non-zero when it finds a problem, so it is safe to put in a script.

---

# Example Workflow

## 1. Encrypt

```bash
cd ~/prj/my-project
kk .
```

```text
kk: created .kk/20260923191228.385322-6c07a94e07.kk  (dir: ., payload 12018 bytes)
```

The vault `.kk/` is created `0700`, the asset is `0600`. The passphrase is never written anywhere.

## 2. Verify

```bash
kk --check
```

```text
#   asset                                result     path
1   20260923191228.385322-6c07a94e07.kk  OK         .
kk: all assets verified OK
```

## 3. Recover

```bash
rm -rf my-project
kk -d .
```

Decryption verifies the authentication tag *before* it decrypts anything. A wrong passphrase or a modified asset is refused, and nothing is written.

## 4. Prove when you had it

This is what `kk-provenance.sh` adds.

```bash
cd ~/prj/my-project

# one time: point .kk at a git repo that will hold the evidence
echo '~/prj/provenance/my-project.kk' > .kk
kk-provenance.sh . --init

# every time you want to seal a moment
kk-provenance.sh . --seal
```

`--seal` does four things:

1. runs `kk .` to make a fresh asset
2. writes `<asset>.sha256` so the ciphertext can be checked later
3. runs `ots stamp <asset>` - the hash goes to public OpenTimestamps calendars and, in a later Bitcoin block, is anchored in the blockchain
4. commits the asset, its hash, and its `.ots` receipt to the provenance repo, signed, and pushes

The result is a chain anyone can check without trusting you:

```text
the asset exists  ->  sha256sum -c <asset>.sha256
it existed then   ->  ots verify <asset>.ots -f <asset>
you committed it  ->  git verify-commit <sha>
```

**A fresh `.ots` is pending** until a Bitcoin block confirms it - usually a few hours. Until then `ots verify` says `Pending confirmation in Bitcoin blockchain`, which is the correct and expected state. Run `--seal` again later, or `--resync`, to upgrade pending receipts.

## 5. The recovery kit

The point of an archive is that it opens later. A `.kk` asset needs **openssl, tar, gzip and base64** - not `kk.sh`.

```text
the .kk asset
the passphrase          (not in the asset; kk never stores it)
openssl, tar, gzip      (ubiquitous, decades old)
```

So a `.kk` asset plus its passphrase on a USB stick in a safe is a complete, self-contained recovery kit. The asset header carries its own parameters:

```text
magic=49084249083  version=0.2.9  auth_scheme=etm-hmac-sha512-kk-0.1
cipher=aes-256-cbc  kdf=pbkdf2-sha512-v1  iter=1000000
```

A reader who has never heard of `kk` can see exactly what algorithm to use. That is deliberate.

---

# Install

`kk.sh` is one script. There is nothing to build.

```bash
git clone git@github.com:josephtingiris/kk.git
cd kk
install -m 755 kk.sh ~/bin/kk          # or anywhere on your PATH
```

Requires **bash 4+** and the tools listed under [Requirements](#requirements).

`kk-provenance.sh` additionally needs `ots`, `bitcoin-cli`, a working blockchain, and a git remote you can push to:

```bash
pip install --user opentimestamps-client
```

Optional, for `--bitcoin-watch-blockchaininfo`:

```bash
sudo dnf install bitcoin-core          # provides bitcoin-cli
```

Check your install:

```bash
kk --selftest
```

```text
kk: selftest: round-trip OK, wrong-passphrase rejected, tamper rejected
kk: selftest PASSED
```

---

# Features

**Archiving**

- file encryption, directory encryption
- one asset, one file - no sidecar parts to lose
- encrypted metadata as well as encrypted payload
- deterministic archive ordering, so the same tree hashes the same way twice
- collision-resistant asset names; multiple generations of the same path coexist
- timestamp and permission preservation on restore

**Verification**

- authentication tags verified *before* decryption (encrypt-then-MAC)
- payload integrity checked against a hash recorded in the metadata
- `--check` compares recorded hashes against the files on disk now
- `--selftest` proves round-trip, wrong-passphrase rejection, and tamper rejection in one command

**Working with a vault**

- `ls` with `--json` for scripts
- `search` across asset metadata
- `unlock` / `lock` for a short-lived metadata session, so you are not retyping a passphrase
- `--rm` for removing an asset, always by numbered selection, never silently
- orphan detection and `--gc-assembly`

**Provenance** (via `kk-provenance.sh`)

- seal an archive into a git repo with a signed commit
- OpenTimestamps receipts, so existence-before-a-date is provable
- private/public publishing modes: in `private`, the `.kk` asset stays on `origin` and
  only the `.ots` and `.sha256` receipts are pushed to other remotes; in `public`,
  everything goes everywhere
- witness remotes: push the receipts to more than one host

**Operational**

- a self-checksum: the script carries its own hash and refuses to run if it has been edited
- `--dry-run` on destructive actions
- fails closed: no partial restores, no silent overwrites

---

# Philosophy

Most encryption tools answer:

> How can a file be encrypted?

`kk` tries to answer:

> How can a file, a directory, or a project be encrypted, authenticated, preserved, recovered, and verified decades later?

Those are different questions and they pull in different directions. A tool optimized for encrypting a message today can afford a format that changes next year. A tool meant to open a file in 2049 cannot.

Three consequences shape everything else:

**Ubiquity beats cleverness.** `kk` uses openssl, tar, gzip, and base64 - tools that have been present on every Unix-like system for decades and will not disappear. The archive depends on them, not on `kk`.

**The tool is disposable; the format is not.** `kk.sh` is a convenience. A `.kk` asset opens with the four tools above and the passphrase, using parameters written in its own header.

**Nothing is hidden that should not be hidden, and nothing is trusted that cannot be checked.** File contents and internal metadata are encrypted. The algorithm parameters and the authentication tags are in the clear, because a reader needs them and an attacker gains nothing from them.

---

# Security Model

A `.kk` asset contains, in order:

```text
line 1            a base64 text header - algorithm parameters and authentication tags
next N bytes      the encrypted metadata block
the remainder     the encrypted payload (a gzip'd tar)
```

Neither file contents nor internal metadata are readable without the passphrase.

**Authentication is verified before decryption.** Both the metadata block and the payload carry an HMAC over the canonical header plus their ciphertext. If either tag does not match, `kk` refuses and writes nothing. This is encrypt-then-MAC, and the order matters: a forged or corrupted asset is rejected before a single byte of plaintext is produced.

Decryption is refused when:

- the metadata authentication tag does not match
- the payload authentication tag does not match
- the decrypted payload does not match the `payload_sha512` recorded in the metadata
- the archive contains a member that would escape the restore directory
- the archive contains a hardlink or an unsupported member type

**The default is to fail closed.** There is no "decrypt anyway" path.

## What `kk` protects against

```text
casual observation
unauthorized disclosure
silent corruption
accidental modification
tampering with the ciphertext
long-term archival degradation
```

## What `kk` does not protect against

```text
a weak passphrase
a compromised endpoint
malware on the machine doing the encrypting
physical compromise of an unlocked system
future cryptanalytic advances
```

The last one is real and unavoidable. The mitigation is not a better cipher today; it is a format whose parameters are written down, so that when AES-256-CBC or PBKDF2-SHA512 is no longer enough, a new reader can be written and the old assets can still be identified, opened, and re-encrypted.

## A note on what cryptography can and cannot prove

A hash plus an OpenTimestamps receipt proves the bytes existed at or before a Bitcoin block time. It does not prove who wrote them, and it is not automatic courtroom admissibility.

So `kk-provenance.sh` produces evidence for three separate claims, and they are worth keeping separate:

| claim | what proves it |
| --- | --- |
| **origin** - where the bytes came from | a manifest: URL, commit, per-file blob ids; check by comparing to upstream |
| **existence** - the archive existed before date T | an `.ots` receipt over the asset's sha256; check with `ots verify` |
| **lineage** - today's files trace to that archive | recorded hashes; check by recomputing them |

A human note saying who ran the capture, when, and from where fills the gap a hash cannot.

---

# Cryptographic Design

Current implementation, all of it recorded in every asset header:

```text
Cipher               AES-256-CBC
KDF                  PBKDF2-HMAC-SHA512
Iterations           1,000,000
Authentication       HMAC-SHA512 (encrypt-then-MAC)
Payload integrity    SHA-512
Content identity     SHA-256
Header encoding      base64 text, line 1
```

**Why CBC and not GCM:** `openssl enc` does not support AEAD modes. Rather than pretend, `kk` uses AES-256-CBC for confidentiality and a separate HMAC-SHA512 for authentication - encrypt-then-MAC - and verifies the MAC before decrypting. That is a sound composition when done in that order.

**Key derivation.** Every key comes from the passphrase. The payload cipher key and IV come from PBKDF2 with the random salt openssl embeds in the ciphertext. The two authentication keys come from PBKDF2 with *separate, independently random salts* recorded in the header. The payload key and the metadata key are therefore independent of each other.

**Iteration count.** 1,000,000 for new assets. Measured on a modest machine: 200,000 derives in 0.09s, 1,000,000 in 0.43s. Seconds do not matter here, and PBKDF2 is cheap to run on a GPU, so the count is raised to make a guessing attack expensive.

**The count is written into every asset.** Decryption reads `iter` from the asset's own header rather than using the current default, so raising it never strands an older archive. A 200,000-iteration asset and a 1,000,000-iteration asset open with the same `kk`.

**No passphrase is stored. No passphrase is written to disk.** It arrives on stdin, is held in a shell variable for the duration, and is gone when the process exits.

---

# Asset Naming

```text
20260923191228.385322-6c07a94e07.kk
└─────┬──────┘ └──┬─┘ └───┬────┘
YYYYMMDDHHMMSS    µs   random id
```

Assets sort chronologically as plain text. The microsecond field plus a random identifier makes a collision implausible even for two encrypts in the same second; `kk` retries rather than clobbering.

**Multiple generations of the same path may coexist.** `kk --force --encrypt` makes another. They are all listed by `kk ls`, and you choose which to restore.

---

# Where the vault lives

`KK_DIR` is the vault. `kk` resolves it in this order, most explicit first:

```text
1  --kk-dir <directory>     kk --kk-dir /tmp/mykk ...
2  ./.kk                    a file in the current directory containing the path
3  $KK_DIR                  exported in the environment
4  .kk                      the default
```

**The `./.kk` file beats an exported `KK_DIR` on purpose.** A `.kk` file is the tree's own statement about where its vault lives, and a tree that has one expects every invocation in that tree to use it. The environment variable is ambient shell state; the file is a property of the directory you are standing in.

To override a tree, say so: `--kk-dir /somewhere/else`.

The lookup reads only `./.kk`. It does not walk up parent directories.

An external vault is recommended for anything you care about - it keeps assets out of the tree being archived:

```bash
echo '~/prj/provenance/my-project.kk' > .kk
```

---

# Asset Inventory and Sessions

```bash
kk ls                  # numbered list: asset, kind, path, size, created
kk ls --json           # same, for scripts; prints [] when the vault is empty
kk search pattern      # search recorded original paths
```

If you are inspecting a large vault, `unlock` creates a short-lived session cache so metadata can be read without retyping the passphrase:

```bash
kk unlock              # prints shell export lines
kk lock                # removes the cache
```

---

# Verification

`kk --check` compares what the asset recorded against what is on disk now, and reports per asset:

```text
OK            stored hash matches the file on disk
MISMATCH      the file changed since it was archived
MISSING       the original path is gone
MTIME_DIFF    content matches but the modification time does not
TAR_FAILED    a directory asset could not be re-read
```

Exit code is non-zero if any asset is not `OK`, so it composes with `set -e` and CI.

**Note on directory assets:** `content_sha256` for a directory is the hash of a re-made tarball, so it is sensitive to entry order. `kk` archives with `tar --sort=name` so the same tree hashes the same way twice. It deliberately does *not* normalize mtimes or ownership - a restore should give you your real timestamps, not 1970.

---

# Recovery

```bash
kk -d                    # decrypt the only asset in the vault
kk -d project/           # decrypt a specific path
kk -d project/ /tmp/out  # decrypt somewhere else
```

Recovery runs, in order:

1. read and parse the header
2. verify the metadata HMAC
3. verify the payload HMAC
4. decrypt the metadata
5. decrypt the payload
6. verify the payload against `payload_sha512`
7. validate every archive member (no escaping paths, no hardlinks)
8. extract

Any failure at any step stops the process and leaves the destination untouched. `kk` refuses to restore into a non-empty directory unless you say `--force`.

**`--cat`** streams decrypted content to stdout without touching disk. For a single-file asset that is the file's content. For a directory asset it runs `tar -xzOf`, which concatenates the member contents - useful for a quick look, not a restore path.

---

# Symlinks

`kk` treats symlinks differently depending on what is being archived, and the rule is that **the archive and `content_sha256` must describe the same bytes.**

- **Directories** are archived without following symlinks. A symlink inside the tree is stored as a symlink and restores as one.
- **Single files** are archived following the link. A symlink target is stored as its *contents* and restores as a regular file, and `content_sha256` is computed the same way - so hash and payload agree.

This matters in practice: a tree containing `kk -> kk.sh` used to produce an asset that could be created but never restored, because following the link made tar record a hardlink member. Directory archives no longer follow links, and that tree round-trips byte-identical.

---

# Testing

One bats file, tagged hierarchically.

```bash
bats tests/kk.tests.bats                      # everything
bats --filter-tags quick tests/kk.tests.bats  # fast
bats --filter-tags full  tests/kk.tests.bats  # quick + full
bats --filter-tags stress tests/kk.tests.bats # + stress
```

**A note on timing:** at 1,000,000 PBKDF2 iterations the full suite takes on the order of fifteen minutes, because every encrypt and decrypt derives a key. That is the cost of the iteration count, not a bug.

**A note on editing `kk.sh`:** the script carries its own checksum. After any edit, run:

```bash
kk.sh --checksum-update
```

Otherwise every invocation refuses to start with `runtime checksum check failed`. That is the guard working as intended.

---

# Requirements

```text
bash 4+
openssl 3+
tar, gzip
coreutils (GNU)
awk, sed, base64, grep, sort
```

`kk` checks for every external command it uses at startup and names the one that is missing, rather than failing later mid-operation.

Platform: Linux. Primary development environment: Fedora.

`kk-provenance.sh` additionally needs `ots` and git; `--bitcoin-watch-blockchaininfo` needs `bitcoin-cli`.

---

# Planned Features

```text
TCP/IP port knocking
network-aware workflows
distributed asset operations
remote recovery mechanisms
```

Feature planning remains subject to change. The socket mode (`kk <host:port>`) is stubbed and does nothing yet.

---

# License

BSD 3-Clause. See `LICENSE.md`.

Copyright (c) 2026 Joseph Tingiris. The full text is in that file, and it is the
only license that applies to this repository.

---

# Closing Notes

`kk` exists because security is often treated as a binary property - encrypted or not, safe or unsafe.

In practice security is a feeling, assembled from many small things that hold up: the file opens when you need it, the hash still matches, the timestamp is provable, and nothing was quietly changed along the way.

The objective of `kk` is not perfection. It is to make archival storage, recovery, verification, and provenance practical enough that you actually do them - now, next year, and in five years, which is when the habit either exists or does not.

The 25-year question is real. Today's answer is that the asset depends on four tools that are older than most of the software running on this machine, and that its parameters are written in its own header so a future reader can be written against them. Revisit that in five years; the archive will still be there.
