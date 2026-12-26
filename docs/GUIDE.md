# The `cardanowall` CLI handbook

Task-oriented guide to everything the CLI can do. Every command shown here is
runnable as written (substitute your own values for `<placeholders>`); every
capability links back to the same five ideas:

- **A proof of existence (PoE)** is a Cardano transaction carrying a Label 309
  record — a hash of your content, anchored at a block time nobody can move.
- **Your content never has to leave your machine.** Hash-only anchoring is the
  default everywhere.
- **Anyone can verify a proof** with only the transaction hash and a public
  blockchain explorer. No account, no API key, no trust in whoever published it.
- **A gateway** is a server that builds and pays for the Cardano transaction on
  your behalf and bills your prepaid balance. The CLI works with any server
  implementing the Label 309 gateway API.
- **An identity is a 32-byte seed.** It derives your signing key and your
  encrypted-delivery addresses. Seeds are cheap — mint one per purpose.

Contents:

1. [Getting set up](#1-getting-set-up)
2. [Anchor one file](#2-anchor-one-file)
3. [Prove authorship: identities and signing](#3-prove-authorship-identities-and-signing)
4. [Anchor many things at once: `attest`](#4-anchor-many-things-at-once-attest)
5. [Sealed delivery: encrypt to recipients](#5-sealed-delivery-encrypt-to-recipients)
6. [Public attachments: `--store`](#6-public-attachments---store)
7. [Superseding a record](#7-superseding-a-record)
8. [Air-gapped and KMS signing](#8-air-gapped-and-kms-signing)
9. [Verify everything](#9-verify-everything)
10. [Reference](#10-reference)

---

## 1. Getting set up

### 1.1 A gateway and an API key

Verification needs nothing. Skip to [§9](#9-verify-everything) if you only
want to check proofs. Publishing needs the address of a gateway, and an API
key if that gateway asks for one:

- **Hosted:** create a key at `https://cardanowall.com/developers`. The base
  URL is `https://cardanowall.com/api/v1`.
- **Self-hosted:** run your own
  [`label-309-gateway`](https://github.com/cardanowall/label-309-gateway) and
  mint a key on its control plane. The CLI treats both the same way. The key
  is an opaque bearer token and is never inspected.

The base URL is always the **full** base including the API version segment
(`…/api/v1`); the CLI appends only resource paths to it.

The address must start with `https://`. Plain `http://` is accepted for this
machine only: the host `localhost`, an address in `127.0.0.0/8`, or `[::1]`.
A name below `.localhost` is refused, because an ordinary DNS server may
answer it and the key would then cross the network unencrypted. An address
that carries a user name, a password, a `?query` or a `#fragment` is refused
too. No option switches these checks off. They apply wherever an address is
given: on the command line, in the environment and in a saved profile.

The key is optional for every command. A gateway that needs one answers
HTTP 401, and the command stops with exit `4`.

Publishing also draws on a **funded prepaid balance**: the gateway builds and
pays for the Cardano transaction, then debits your balance, so the first
`submit` fails until the account behind your key holds credit. On the hosted
service you top up through the operator; on `cardanowall.com`, that is the
account page. On a gateway you run yourself, credit the account from its control
plane (see [`label-309-gateway`](https://github.com/cardanowall/label-309-gateway)).
Verification needs no balance at all.

### 1.2 Save a gateway profile

Type the address once, use it everywhere. Profiles live in
`~/.cardanowall/config.toml` (mode `0600` on Unix). `gateway add` asks for the API
key with a hidden prompt, or reads it from stdin with `--api-key-stdin`. It
never takes the key on the command line. An address the CLI would refuse to
use is not saved:

```bash
cardanowall gateway add prod --base-url https://cardanowall.com/api/v1
cardanowall gateway use prod
cardanowall gateway list
```

Two more manage a saved profile: `gateway show <name>` prints one profile with
its key masked, and `gateway remove <name>` deletes it. `gateway show <name>
--reveal` prints the full API key to stdout (an explicit opt-in, since the key
is already stored plaintext in the config file) and writes a one-line caution to
stderr so capturing it in a log is a conscious act.

`gateway show <name> --json` prints `name`, `base_url`, `is_default` and
`has_api_key`. The `api_key` field is present only with `--reveal`. It then
holds the key, or `null` when the profile has none.

```bash
cardanowall gateway show prod
cardanowall gateway remove staging
```

From here on, every publishing command in this guide finds the gateway by
itself. The address comes from `--base-url`, then from `CARDANOWALL_BASE_URL`,
then from the active profile. `--gateway-profile <name>` picks another saved
profile for one command.

**A saved key belongs to the address of its profile.** It is sent only when
the address in use is that address. Spelling does not matter: a trailing
slash, upper case in the host name and the default port are ignored. When
`--base-url` or `CARDANOWALL_BASE_URL` names any other address, the command
goes on without the saved key and prints one note on stderr:

```text
cardanowall: warning: the saved API key of gateway profile "prod" belongs to https://cardanowall.com/api/v1 and is not sent to https://staging.example/api/v1
```

To send a key to that other address, give one for this run (see
[§1.3](#13-environment-variables-and-scripting)). `--gateway-profile <name>`
together with an address that is not the address of that profile stops the
command with exit `4`.

### 1.3 Environment variables and scripting

CI environments usually skip profiles and use environment variables:

```bash
export CARDANOWALL_BASE_URL=https://cardanowall.com/api/v1
export CARDANOWALL_API_KEY=…        # from your CI secret store
```

A key for one run can come from four places. Such a key goes with whatever
address the command uses:

- `--api-key-file <path>`
- `--api-key-stdin`
- `CARDANOWALL_API_KEY`
- `--api-key <key>`. The command line is visible in shell history, `ps` and
  CI logs, so the CLI prints a warning.

An option wins over the variable, and both win over a saved profile. When the
gateway answers HTTP 401 or 403, the message says where the key came from
(the option, the variable, or the profile by name). It never repeats the key.

`HTTPS_PROXY`, `ALL_PROXY` and `NO_PROXY` are honoured for requests to the
gateway, to the Cardano explorers and to the Arweave and IPFS gateways. A
gateway on this machine (`localhost`, `127.0.0.0/8`, `::1`) is always contacted
directly.

Add `--json` to any command for a machine-readable summary. The rules a script
can rely on:

- Stdout carries exactly one JSON document, or nothing at all. A command that
  fails before it has a result prints no document. Two kinds of result are
  printed whatever the exit code. A verdict: `verify`, `certificate verify`
  and `inbox decrypt` print theirs also when it is negative or not confirmed,
  so read the document and not only the exit code. And the outcome of a
  publish: once a record is published, `submit`, `attest` and `seal` print it,
  so a publish that was paid for is never without its record id
  ([§2.4](#24-price-confirmation-and-what-is-kept)).
- A failure is reported as one
  `{"error":{"code":…,"message":…,"command":…}}` object, and that object is the
  last line of stderr. `code` equals the exit code. After a verdict, `message`
  names it with the codes of the findings, such as
  `verify: unverifiable: TX_NOT_FOUND`.
- Notes and warnings come before it on stderr and are plain text, also in JSON
  mode. Read the last line for the error, not the whole stream.
- A mistake in the arguments (an unknown flag, a missing value) is reported the
  same way whenever `--json` is among the arguments.

`--quiet` (`-q`) leaves out the progress lines on stderr: what was written
where, what is stored already, which check passed. Everything else stays, on
stderr and on stdout: warnings, errors, and every line that says something was
not checked, not compared, left out or taken on the caller's word, such as a
record nobody signed or the files of a continued `seal` that were not compared.

An option that would change nothing about a run is refused with exit `4`
before a file, a key or the network is touched, and the message names it:
`--timeout` on a `submit` that does not wait, `--pretty` without `--json`, an
explorer option on a command that asks no explorer. Whoever gave the option
expected something of it, and a run that silently ignores it would leave that
belief standing.

Text that comes from outside (a record, a gateway answer, a file name) is shown
with its control and direction-changing characters written out as `\u{…}`, so a
record cannot repaint your terminal or fake a line of the report. In JSON
output the same characters appear as `\uXXXX` escapes. A JSON parser returns
the original string.

A reader that closes the pipe early, as in `cardanowall completion bash | head
-1`, is not an error: the rest of the output is dropped and the command keeps
its own exit code. The outcome of a publish is the exception, because it cannot
be produced again: when it cannot be written, `submit`, `attest` and `seal` end
with exit `2` and name the record and its transaction on stderr.

The full variable list is in [§10.2](#102-environment-variables).

### 1.4 Shell completion

`completion` prints a completion script for your shell (`bash`, `zsh`, `fish`,
or `powershell`). Source it from your shell's startup file so command and flag
names complete as you type:

```bash
# zsh: write the script somewhere on your $fpath, e.g.
cardanowall completion zsh > ~/.zfunc/_cardanowall

# bash: source it from ~/.bashrc
cardanowall completion bash > ~/.local/share/bash-completion/completions/cardanowall
```

---

## 2. Anchor one file

### 2.1 Hash-only (the default)

This is the bread-and-butter operation: prove a file existed now, without
revealing it. The CLI hashes the file locally, and only the 32-byte digest
goes on-chain — the bytes never leave your machine.

```bash
cardanowall submit --file ./contract.pdf --wait confirmed
```

You get back the record id, the Cardano transaction hash, what the publish
cost, and your remaining balance. `--wait confirmed` blocks until the transaction crosses the
confirmation threshold (typically 5–6 minutes on mainnet); use
`--wait submitted` to return as soon as it reaches the network, or omit
`--wait` to return immediately after the gateway accepts it.

Re-running the same command is safe: the gateway deduplicates byte-identical
records of one account, reports the original transaction, and does not debit
again.

`--file` is read in one pass of bounded memory, whatever its size.

### 2.2 From a precomputed digest

When the hashing already happened elsewhere (a build system, a checksum file),
anchor the digest directly — no file I/O at all. `--hash` is repeatable: each
`--hash` publishes one content item. A bare digest takes `--hash-alg` (default
`sha2-256`); an `alg:digest` spec, or a comma-separated list of them, co-hashes
one item under several algorithms.

```bash
cardanowall submit --hash 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
cardanowall submit --hash <digest-one> --hash <digest-two> --hash-alg sha2-256
cardanowall submit --hash sha2-256:<digest>,blake2b-256:<digest>
```

`--hash-alg` selects `sha2-256` (default) or `blake2b-256`; it is repeatable, so
`--file --hash-alg sha2-256 --hash-alg blake2b-256` co-hashes the file under
both. The two algorithms are the only ones the registry defines.

### 2.3 What you get back, and how anyone checks it

Every publish prints the transaction hash. That hash IS the proof handle —
give it to anyone and they can verify without trusting you or the gateway:

```bash
cardanowall verify <tx-hash> --cardano-gateway https://api.koios.rest/api/v1
```

To bind the proof to actual content, the verifier hashes their copy of the
file and compares against the record — see [§9](#9-verify-everything).

### 2.4 Price, confirmation and what is kept

`submit`, `attest` and `seal` spend money, and all three do it in the same
order:

1. Everything local: hashing, sealing, signing.
2. Every place the run will write to is checked
   ([§4.6](#46-receipts-and-inclusion-certificates)).
3. With a wait: the key is checked for the permission to follow a record.
4. The gateway is asked for a quote. It prices the publish and, when content is
   stored, forecasts the storage.
5. The price is held against the limit and shown.
6. Content is stored, when there is any. Storage is charged here, at the price
   of that moment.
7. The record is published.
8. The outcome is printed, the wait runs, the receipt is written.

**`--quote`** stops after step 5. It prints the price and the length of the
record, and uploads, publishes and writes nothing. Where the record is finished
only after its content is stored (`--store`, a full-tree `attest`, a `seal`),
that length is an upper bound. With `--json` the price is `price_usd_micros`,
beside the `quote` as the gateway gave it. A continued `seal` for which storage
was already charged adds `charged_usd_micros`, the part of the price that is
paid.

**`--max-usd <x>`** is the limit the run is held to. Before anything is
stored, the quote is held against it: the price of the publish plus the
forecast of the storage. Before each further upload of a `seal` with several
files, and before every publish, what storage was charged so far plus what is
still to be paid is held against it, and a file that is not stored yet counts
with its share of the forecast. Without `--max-usd` the limit is the price that
was shown. A run that would exceed the limit ends with exit `1`.

The limit cannot take back a storage charge. Content is charged when its
bytes arrive, at the price of that moment, and no client can undo that. When
storage costs more than the forecast, the limit stops what comes next and not
the charge: the run ends with exit `1`, the stored bytes are paid for, and
the message names their `ar://` address, which stays valid. So a run can
spend more on storage than the limit, never on a publish above it.

A quote that is not in US dollars is refused with exit `1`, with and
without `--max-usd`: there is no price to show or to agree to.

At a terminal, with neither `--max-usd` nor `--yes`, the command shows the
price and asks before it spends anything. `--yes` (`-y`) skips the question. A
script is never asked: when stdin or stderr is not a terminal, the run goes on.

**`--wait`** follows the record after the publish, which needs the `poe:read`
permission besides `poe:create`. Step 3 asks the event stream the wait itself
reads, since the list of records is public and answers any key. A key without
the permission is refused there with exit `4`, and a gateway that does not
answer the question within 20 seconds ends the run with exit `2`. Either way
nothing has been published. `attest` and `seal` wait by default; `submit`
waits only when asked.

**The record file.** Just before the publish request, the exact bytes of the
record are written to `<16 hex characters>.l309-record.cbor` in the current
directory (the characters are the start of the SHA-256 of the bytes). The file
is removed once the outcome of the publish is out: printed, with the receipt
and the other files of the command written. A refusal of the request removes
it too, unless an earlier run left it there, whose request may have been
taken. A file of that name with other content is never replaced: the run ends
with exit `4` before the publish request and names the file.

The file stays in three cases. It is not known whether the gateway took the
record (a dropped connection, a redirect, HTTP 408, 499 or 5xx, an answer that
cannot be read or is too long to read): the command ends with exit `2`. The
process is killed, also
while it waits for the record. Or the outcome, the receipt or another file of
the run could not be written. In each case, send the same bytes again:

```bash
cardanowall submit --record 3f1c9a0d5be27184.l309-record.cbor
```

The gateway recognises byte-identical record bytes. If the first request did
arrive, it answers with that record (`replayed` in the outcome) and charges
nothing; if it did not, the record is published now. No seed is needed, since
a signature is part of the bytes. Use an API key of the account that sent the
record first: a gateway recognises a record per account, and another account
pays for it again. The command an error prints names the gateway of the run
(`--base-url`, `--gateway-profile`), wherever its address came from, and never
the key. It sends the record and nothing more: it writes no receipt and no
certificates, and the message says so when the run was asked for them. A record
that failed for good is the exception: the gateway does not take its bytes for
the same record again, so sending them is a new publish, which is charged.

`seal` writes no record file. Its resume file
([§5.9](#59-continuing-a-sealed-publish)) gives the same record bytes again,
so `seal --resume` is the command that sends them once more.

**The price in the outcome** (`price_usd_micros` with `--json`, `price:`
without) is what the publish cost: what storage was charged when the content
arrived, plus what the publish itself charged, which is the network and
service parts of its quote. It is not the total of the quote, which holds a
forecast of the storage instead of the charge. Where a gateway names no charge
for a stored file, the storage part of the quote stands in for it. Amounts are
shown exactly, with two to six decimals (`$1.50`, `$0.004`). The receipt of
`attest` and `seal` holds the quote that was consumed, as the gateway gave it.
A replayed publish charges nothing and shows no price.

**After the publish** the outcome is printed and the receipt written whatever
happens next. Exit `3` then means the record is published and its wait ended
early: the time limit passed (`wait.timed_out` in the receipt), or the record
could not be followed (`wait_error` in the `--json` outcome says why). In both
cases the gateway keeps working on the record.

No command sends an idempotency key. Running `submit` or `attest` again over
the same input produces the same record bytes, and that is what the gateway
recognises. `seal` is different: every run seals with new keys, so a second
`seal` of the same files is a second record. Only `seal --resume` sends the
bytes of an earlier run again.

---

## 3. Prove authorship: identities and signing

A PoE is complete without any signature — the standard is issuer-agnostic.
Signing is what makes your anchors **addressable and attributable**: all
records signed by one key can be listed together, and anyone can check the
signature independently.

### 3.1 Generate an identity

An identity is a 32-byte seed. Mint one per purpose (a release pipeline, a
project, a personal notary) — never reuse a personal identity in CI:

```bash
cardanowall identity --generate
```

This prints the seed once — in checksummed `L309-SEED-1…` form and raw hex —
plus everything it derives: the Ed25519 signing key, and your two
encrypted-delivery addresses (`age1…` classical and `age1pqc…` post-quantum;
see [§5](#5-sealed-delivery-encrypt-to-recipients)). **Store the seed
immediately** (a password manager or offline backup); it cannot be recovered,
and whoever holds it controls the identity.

To re-inspect an identity later, feed the stored seed back:

```bash
printf '%s' "$SEED" | cardanowall identity --seed-stdin
```

### 3.2 Sign what you anchor

Every publishing command takes the same seed flags. Provide the seed via
stdin, a file, or the `CARDANOWALL_SEED` environment variable — never on the
command line (argv leaks into shell history and CI logs):

```bash
printf '%s' "$SEED" | cardanowall submit --file ./contract.pdf --seed-stdin
cardanowall attest --paths "dist/**/*" --seed-file /run/secrets/release-seed
```

On `seal`, signing is a separate explicit opt-in (`--sign`), because
encrypting **to** someone and claiming authorship are independent decisions —
see [§5.6](#56-authorship-of-sealed-records).

### 3.3 Verify a signature independently

`verify` checks record signatures as part of its normal run and reports the
signer's public key. To assert a specific expected signer, use the `signed`
profile and compare the reported key against the identity's
`ed25519_pubkey_hex` (from `cardanowall identity`):

```bash
cardanowall verify <tx-hash> --profile signed --json
```

A leaked seed exposes that identity's signature (and its sealed inbox) —
never funds. Rotate by minting a new identity.

---

## 4. Anchor many things at once: `attest`

`attest` anchors a whole set — release artifacts, a dataset, a commit range —
as **one** record with **one** on-chain fee, using a Merkle tree: each thing
becomes a leaf, the tree's root goes on-chain, and every leaf remains
individually provable. Built for CI, equally usable locally.

### 4.1 Files and globs

```bash
cardanowall attest \
  --paths "dist/**/*" --paths "SHA256SUMS" \
  --max-usd 1.00 \
  --receipt-out poe-receipt.json \
  --certificates-dir poe-certificates \
  --json
```

`--paths` takes literal paths and glob patterns. The selection is
deduplicated and byte-sorted by normalized relative path, and each leaf is
the streamed SHA-256 of the file bytes — so two runs over identical trees
produce the identical root, on any operating system. File bytes never leave
the machine; only hashes do.

One selected file publishes a plain single-item record; two or more build the
tree.

In a pattern, `*` and `?` stay within one name and `**` stands for any number
of directories. `**` matches directories only, so the files below `dist` are
`"dist/**/*"`, not `"dist/**"`. A pattern that selects no file ends the run
with exit `4` and is named in the message, also when other patterns select
some: whoever wrote it believes its files are under the root. So does a pattern
that selects nothing but the two kinds of path below. A literal path that is no
file is refused the same way. The selection is made before the seed, the key and
the gateway are looked at.

Two kinds of path are never part of a selection:

- **Files this program writes.** The manifest and the receipt of the run, the
  certificates in its `--certificates-dir`, and in the current directory a
  record file ([§2.4](#24-price-confirmation-and-what-is-kept)) and a resume
  file of `seal` ([§5.9](#59-continuing-a-sealed-publish)) under its default
  name. Hashing them would make the root
  depend on an earlier run. The last three are recognised by their name and
  their content together, so a file that merely carries such a name is hashed
  like any other. A wildcard leaves these files out and says so on stderr;
  naming one literally ends the run with exit `2`. So does a selected file
  that a certificate of this run would overwrite.
- **Symbolic links.** A link is neither followed nor hashed, because it would
  make the root depend on what lies outside the selection. A wildcard leaves
  out the links it meets, with a note on stderr; a path that names a link, or
  leads through one below the current directory, is refused with exit `4`,
  whether it is written from the current directory or in full.

### 4.2 Git commit ranges

Anchor the commits themselves — each leaf is the SHA-256 of the raw commit
object bytes, ordered oldest-first:

```bash
cardanowall attest --commits v1.0..v1.1
cardanowall attest --commits HEAD --publish root
```

The receipt attributes every leaf to its commit hash.

A shallow clone holds only part of the history, so a range in it would select
fewer commits than the repository has. `attest --commits` refuses to run in one
(exit `4`): fetch the full history first (`git fetch --unshallow`, or
`fetch-depth: 0` on GitHub Actions, `GIT_DEPTH: 0` on GitLab CI). Commits are
read as they are stored, without replacement objects, and `git` is started
without any of the `CARDANOWALL_*` variables.

### 4.3 Pre-hashed digests

When the hashes come from elsewhere — container image digests, Git LFS
object hashes, another system's exports — pass them straight through, in
argument order:

```bash
cardanowall attest --leaf <hex32> --leaf <hex32> --leaf <hex32>
```

### 4.4 The manifest, and `--anchor-manifest`

Files mode always writes a deterministic **`poe-manifest.json`**
(`--manifest-out` to relocate): byte-sorted `{path, size, sha2_256}` rows, no
timestamps. It is the human-readable companion — the wire record carries bare
digests, names live off-chain by design. The manifest is written once the price
is agreed and before anything is spent; `--quote` and a run that is refused for
its price write none.

By default the manifest is NOT itself a leaf, so anyone can recompute the
root from the files alone. When the name↔hash binding itself must be
anchored, opt in:

```bash
cardanowall attest --paths "dist/**/*" --anchor-manifest
```

This appends SHA-256(manifest) as the final leaf. Projects that already ship
a `SHA256SUMS` file get the same effect by including it in `--paths`.

### 4.5 `full-tree` vs `root`-only

`--publish full-tree` (the default) uploads the canonical leaves-list to
permanent storage and binds its `ar://` address on-chain — anyone can verify
any leaf with no out-of-band data. `--publish root` publishes only the root
and the leaf count: the leaf set stays private, and you hand out inclusion
proofs selectively.

### 4.6 Receipts and inclusion certificates

`--receipt-out` writes a versioned JSON receipt (`label-309-attest-receipt-v1`)
capturing the whole run: the exact record bytes, the price breakdown, the
transaction, and the confirmation snapshot — your audit artifact
([§10.5](#105-file-formats)).

`--certificates-dir` (requires `--wait confirmed`, the default) writes one
**inclusion certificate** per leaf: a standalone JSON file with the full
Merkle proof of that leaf. `certificate verify` checks its arithmetic and
reads the transaction from public explorers to confirm that the blockchain
carries the root ([§9.2](#92-an-inclusion-certificate-certificate-verify)):

```bash
cardanowall certificate verify poe-certificates/0.certificate.json
```

Before the first request to the gateway, `submit`, `attest` and `seal` check
that every place they will write to can be written, and create a missing
directory: the receipt, the manifest, the certificates directory, the resume
file of a new `seal`, and for `submit` and `attest` the current directory for
the record file ([§2.4](#24-price-confirmation-and-what-is-kept)). If one cannot be
written, the command stops with exit `2` and nothing has been sent or paid for.

Every file a run writes must be a file of its own, and none may be a file the
run reads. Two options that name one file end the run with exit `4` at the same
point, before the first request: `--receipt-out` and `--manifest-out`, the
receipt and the resume file of a `seal`, the receipt and a file that is sealed
or hashed, or a file with a name the run itself gives to a certificate
(`<position>.certificate.json` in `--certificates-dir`). The files of
`--seed-file`, `--passphrase-file` and `--api-key-file` and the configuration
file are files the run reads too. An output cannot take the name of a directory
that another output of the run needs either. Two names are one file
when they lead to the same place, also through a link, and when they differ
only in upper and lower case, because the usual file systems of macOS and
Windows keep no such difference. `certificate build` holds `--out`,
`--cbor-dir`, `--leaves-list` and `--file` to the same rule.

A file that takes the place of an older one does so in one step: a run that is
interrupted leaves the previous file, never half of a new one. A file that must
be new (the record file, the resume file, a decrypted file) gets its name only
once it is complete. The one exception is a file system without hard links:
there such a file is filled under its own name, and a run that is killed in the
middle leaves the part it wrote.

### 4.7 CI: safe re-runs, price caps, exit codes

- **Re-runs are free and safe.** The root is a pure function of the file
  bytes, and the gateway deduplicates byte-identical records — a retried job
  reports the original anchor (`replayed` in the summary) with no second
  debit.
- **`--max-usd <x>`** refuses (exit `1`) before any upload or publish when the
  quoted price exceeds the cap, and once more before the publish when storage
  was charged more than the quote forecast. Storage that is charged by then
  stays charged ([§2.4](#24-price-confirmation-and-what-is-kept)).
- **Exit `3` means "published, not confirmed yet", not failure.** When the
  `--timeout` (default 600 s) passes, or the record cannot be followed, the
  receipt and summary are still written and the publish continues
  server-side; treat `3` as a warning in release jobs. Full code table in
  [§10.1](#101-exit-codes).
- **Exit `2` after the publish request** means that no answer came, or that
  the record is published and its outcome, its receipt or another file of the
  run could not be written. Either way the record bytes are in a file, and a
  retried job publishes the same bytes anyway and is answered with the same
  record.
- **Exit `1` after the publish request** means the gateway refused the
  record, or the record failed for good. A failed record is `1` also when its
  outcome could not be written.
- The key needs `poe:read` besides `poe:create`, because `attest` waits.

---

## 5. Sealed delivery: encrypt to recipients

### 5.1 What "sealed" means

A **sealed** PoE is an encrypted delivery with a public proof: the content
hash is on-chain (so existence and timing are provable by anyone), the
content itself is encrypted and stored as ciphertext. The content is encrypted
either **to the recipients you name** ([§5.4](#54-seal-to-others)) or **to a
shared passphrase** ([§5.5](#55-seal-to-a-passphrase)) — never both in one
record. Only the intended reader can open it; everyone else — including the
gateway and the storage network — sees random bytes.

### 5.2 Addresses: yours and your peer's

Every identity has two delivery addresses, both printed by
`cardanowall identity`:

- `age1…` — classical X25519. Compact: roughly **144 recipients** fit one
  record.
- `age1pqc…` — hybrid X-Wing (ML-KEM-768 + X25519), the **post-quantum**
  form. Bigger slots: roughly **11 recipients** per record.

Ask your peer for either address (they run `cardanowall identity --generate`
if they have none, or read theirs from the CardanoWall web app). Addresses
are public — share them freely.

### 5.3 Seal to yourself

Encrypted personal archival: provable existence, content readable by you
alone. Sealing only to yourself defaults to the post-quantum form:

```bash
printf '%s' "$SEED" | cardanowall seal --file ./diary-2026.pdf --to-self --seed-stdin
```

### 5.4 Seal to others

`$RECIPIENT` in the examples is the address your peer gave you: the `age1…` or
`age1pqc…` line that `cardanowall identity` prints for them
([§5.2](#52-addresses-yours-and-your-peers)).

```bash
RECIPIENT=…   # the address your peer sent you
printf '%s' "$SEED" | cardanowall seal --file ./draft.pdf \
  --to "$RECIPIENT" \
  --to-self --seed-stdin --max-usd 2.00 --receipt-out seal-receipt.json
```

`--to` is repeatable and auto-detects the address kind by prefix. One seal
uses ONE kind: mixing `age1…` and `age1pqc…` recipients in a single record is
refused — a classical slot alongside post-quantum slots would silently void
the post-quantum protection for every recipient, so the standard forbids it.
Since every identity has both address forms, simply use the matching one.
`--to-self` adds your own decryption slot under the same kind, so you can
always re-open what you sent.

`--file` is repeatable too: each file becomes one item of a single record —
one anchor, one debit, every item sealed to the same recipients. Seal a
cover letter and its contract together, readable by the same keys:

```bash
printf '%s' "$SEED" | cardanowall seal \
  --file ./cover.pdf --file ./contract.pdf \
  --to "$RECIPIENT" \
  --seed-stdin
```

Should the publish fail after a ciphertext upload succeeded, the error lists
the completed uploads (storage URI, byte count, ciphertext hash) and names
the command that goes on from there. That storage is paid for and is not lost:
see [§5.9](#59-continuing-a-sealed-publish).

Running `seal` on the same files again, without `--resume`, publishes a NEW
record and debits again. Every run seals with new keys, so the ciphertext,
its storage address and the record bytes differ, and the gateway recognises
nothing. The content hashes do not differ: they are the digests of the
plaintext and are public in the record. Anyone who compares two records sees
that they carry the same content, and anyone who holds a file can test it
against the hash. A sealed record hides what the content is, not that it is
the same content as somewhere else.

By default each item is hashed under `sha2-256`. `--hash-alg` selects
`sha2-256` (default) or `blake2b-256` and is repeatable, so co-hashing an item
under both binds two digests into the sealed record — the same content-hash
choice `submit` offers ([§2.2](#22-from-a-precomputed-digest)). The two
algorithms are the only ones the registry defines, and they behave identically
in every seal mode (recipients, `--to-self`, or `--passphrase`):

```bash
printf '%s' "$SEED" | cardanowall seal --file ./draft.pdf \
  --to "$RECIPIENT" \
  --hash-alg sha2-256 --hash-alg blake2b-256 --seed-stdin
```

### 5.5 Seal to a passphrase

Not everyone you deliver to has a Label 309 identity. `--passphrase` seals the
record to a **shared secret** instead of a recipient key: anyone who knows the
passphrase can open it, and no delivery address is involved at all. Sealing to
a passphrase and sealing to recipients are mutually exclusive — a record is
sealed one way or the other, and combining `--passphrase` with `--to` /
`--to-self` is refused before any file is read.

Pass the secret out-of-band, never on the command line (argv leaks into shell
history, `ps`, and CI logs): from stdin, from a file, or the
`CARDANOWALL_PASSPHRASE` environment variable.

```bash
printf '%s' "$PASSPHRASE" | cardanowall seal --file ./report.pdf --passphrase-stdin
# …or from a file:
cardanowall seal --file ./report.pdf --passphrase-file ./secret.txt
```

The recipient opens it with the same passphrase — no key and no inbox scan (a
passphrase record is addressed to no identity, so `inbox sync` never matches
it). Hand them the transaction hash and the passphrase out-of-band; they
decrypt directly:

```bash
cardanowall inbox decrypt <tx-hash> --passphrase-file ./secret.txt --out ./report.pdf

# `verify` opens it too, and re-checks the plaintext against the on-chain hash:
cardanowall verify <tx-hash> --passphrase-file ./secret.txt
```

Everything else works exactly as with recipient sealing: `--file` is
repeatable (one record, many items), `--sign` and `--supersedes` behave
identically, and re-running produces a new record with a new Argon2id salt
and new ciphertext. Its content hashes are the same as before, because they
are the digests of the plaintext: the two records are visibly about the same
content ([§5.4](#54-seal-to-others)). A
passphrase record carries no recipient slots, so the recipient-capacity limit
of [§5.8](#58-capacity) never binds. A run that stopped is continued with
`seal --resume`, which needs no passphrase
([§5.9](#59-continuing-a-sealed-publish)).

The strength of a passphrase seal is the strength of the passphrase: choose a
long, high-entropy one. Argon2id (memory-hard) raises the cost of guessing,
but a weak passphrase is still weak.

The Argon2id work factors default to the registry floor (`m` = 65536 KiB,
`t` = 3, `p` = 4). `--passphrase-m` (memory KiB), `--passphrase-t` (iterations),
and `--passphrase-p` (parallelism) raise them for a stronger KDF at more work
per open; a value below the floor is refused, and the flags apply only to a
passphrase seal. The effective parameters are recorded in the `--receipt-out`
JSON.

```bash
cardanowall seal --file ./report.pdf --passphrase-file ./secret.txt \
  --passphrase-m 131072 --passphrase-t 4
```

### 5.6 Authorship of sealed records

`--sign` additionally signs the record with the seed's identity key. It is a
separate opt-in because the questions are independent: _who can read this_
(the `--to` list) versus _who claims to have sent it_ (the signature). An
unsigned sealed record is deliberately sender-anonymous.

```bash
printf '%s' "$SEED" | cardanowall seal --file ./draft.pdf --to <address> --sign --seed-stdin
```

### 5.7 Receiving: the inbox cycle

The recipient side is three commands. `sync` reads the public records feed of
a service gateway and tries your keys on every sealed record locally, so the
gateway never learns which records are yours. `list` shows what `sync` found.
`decrypt` verifies one record against the blockchain, the way `verify` does,
and writes the content it could open:

```bash
printf '%s' "$SEED" | cardanowall inbox sync --seed-stdin
printf '%s' "$SEED" | cardanowall inbox list --seed-stdin --json
printf '%s' "$SEED" | cardanowall inbox decrypt <tx-hash> --seed-stdin --out ./received.pdf
```

`sync` and `list` match **recipient-key** slots only. A record sealed to a
passphrase is addressed to no identity, so it never appears in the inbox. Open a
passphrase record directly by its transaction reference instead (see
[§5.5](#55-seal-to-a-passphrase)):

```bash
cardanowall inbox decrypt <tx-hash> --passphrase-file ./secret.txt --out ./received.pdf
```

Instead of a seed, `decrypt` also takes the raw recipient secret with
`--secret-key` (or `CARDANOWALL_RECIPIENT_KEY`): a 32-byte value as 64-char
hex. It is **KEM-agnostic**, so the same flag carries an X25519 private key or
an X-Wing decapsulation seed, and the CLI dispatches on the sealed record's
KEM. As with every secret, prefer `--secret-key-file` / `--secret-key-stdin`
over the bare flag. `sync` and `list` need the seed: the bookmark belongs to
the identity the seed gives.

#### What `sync` scans and keeps

`sync` keeps one bookmark file per identity,
`~/.cardanowall/<identity>/inbox.json` (mode `0600` on Unix), where
`<identity>` is the first 16 hex digits of the identity's Ed25519 public key.
The file holds one entry per feed, named by the address of the gateway, so the
same identity can follow several gateways. Scans of two gateways can run at
the same time: each takes a lock on `inbox.lock`, an empty file next to the
bookmark, while it puts its result into the file, so neither drops what the
other found. Of two scans of one gateway the one that got further keeps its
result, whichever ends last: the other says so on stderr, and `saved` in its
`--json` outcome is `false`. The lock file stays where it is.

The first scan of a feed reads it from its start. Every later scan starts
`max(2160, threshold)` blocks below the block the last complete scan reached,
because the blocks near the tip can still be replaced. A match in that window
that the feed no longer has is removed from the bookmark, and the outcome
counts it as `rolled_back`.

A match is listed as **confirmed** once it is at least `--threshold` blocks
deep (default 15, the same option and default as `verify`), and as
**pending** before that. A pending match is read again by the next scan,
however far below the tip it lies by then:

```bash
printf '%s' "$SEED" | cardanowall inbox sync --seed-stdin --threshold 30 --json
```

A scan either completes or changes nothing. When the gateway stops answering,
or sends an answer that cannot be right (a record without a transaction, a
block above the tip the feed itself states, the same page twice), the command
ends with exit `2`, says how many pages and records it had read, and leaves
the bookmark of the last complete scan as it was. The feed is taken as
untrusted input: what `sync` records is only where to look, and `decrypt`
checks every record against the blockchain before it opens anything.

`list` shows the matches of every feed, each row with the address of its
feed. `--base-url <address>` or `--gateway-profile <name>` narrows it to one
feed. The depth in a row is the one the feed stated when the match was first
seen. To see the depth now, ask the blockchain with `--refresh`: it takes the
explorer options of `verify` (`--network`, `--cardano-gateway`, `--blockfrost`,
`--min-explorers`, `--timeout`, `--deny-host`) and asks the explorers, never
the service gateway:

```bash
printf '%s' "$SEED" | cardanowall inbox list --seed-stdin --refresh --network preprod
```

In `--json` output `num_confirmations` is the refreshed depth, or `null`
without `--refresh` and for a transaction no explorer gave;
`num_confirmations_at_first_seen` is the feed's figure. A bookmark does not
record a network: `--network` says which one the explorers are asked about.
Without `--refresh` nobody is asked, so each of these options on the command
line is refused (exit `4`).

#### What `decrypt` checks before it writes

`inbox decrypt` is a recipient verifier. It takes the options of `verify`
with the same defaults (`--network`, `--cardano-gateway`, `--blockfrost`,
`--min-explorers`, `--threshold`, `--timeout`, `--arweave-gateway`,
`--ipfs-gateway`, `--max-fetch-bytes`, `--max-total-fetch-bytes`,
`--ciphertext`, `--deny-host`), and no service gateway takes part: there is no
`--base-url` and no API key. It reads the transaction from the explorers,
checks the record and its signatures, fetches the ciphertext, opens it and
compares the content with the hash on chain. Content is written only after
that comparison held.

A record with a wrong signature hands out no content at all, neither to a
file nor to stdout: whoever signed it did not sign these bytes, so nothing in
it is taken on trust. Every item your credentials open is then `failed` with
the code of the signature (`SIGNATURE_INVALID`, `WALLET_ADDRESS_MISMATCH`, …),
and the exit code is `1`. A record without signatures opens as before, and so
does one whose signatures are in an algorithm the CLI does not check.

```bash
printf '%s' "$SEED" | cardanowall inbox decrypt <tx-hash> --seed-stdin \
  --network preprod --min-explorers 2 --blockfrost "$BLOCKFROST_PROJECT_ID" \
  --out ./received.pdf
```

A transaction that is not `--threshold` blocks deep yet is not opened: the
command ends with exit `3`, writes nothing and names `--threshold`. One fetch
may bring up to 1 GiB here (`--max-fetch-bytes`; `verify` stops at 64 MiB),
because the content of a sealed item is the point of the command. Decryption
holds the ciphertext and the content in memory, so plan for about twice the
size of the largest item.

#### Decrypting a record with more than one item

One record can carry several items, and a record can seal **each item to a
different recipient**: three files where only two are addressed to you.
`inbox decrypt <tx-hash>` opens **every item your key or passphrase opens**,
writes each one, and skips the items sealed to someone else. Whether a key is
a recipient of an item is read from the slots on chain. The ciphertext of
every sealed item of the record is fetched all the same, so a record with
large items for other recipients takes its time.

With more than one item in the record, `--out` is a filename **prefix**: each
opened item lands at `<prefix>.item-<N>.bin`, where `N` is its index in the
record.

```bash
# A 3-item record where items 0 and 2 are sealed to you and item 1 is not:
printf '%s' "$SEED" | cardanowall inbox decrypt <tx-hash> --seed-stdin --out ./received
#   → writes ./received.item-0.bin and ./received.item-2.bin
#   → skips item 1 (sealed to another recipient) and still exits 0
```

Without `--out` the content goes to stdout, and stdout takes exactly one item.
If more than one item could be opened, the command stops with exit `4` before
anything is fetched. Every passphrase-sealed item counts when you gave a
passphrase: which of them it opens is known only after the fetch. Pass
`--out <prefix>`, or pick one item with `--item <N>`. When stdout is a
terminal, the content is printed only if it is plain text: UTF-8, no control
characters other than line breaks and tabs, and none of the characters that
reorder or hide text (the direction controls U+202A to U+202E and U+2066 to
U+2069, and the tag characters U+E0000 to U+E007F). Anything else stops with
exit `4` and asks for `--out`. A pipe or a redirect always gets the bytes as
they are.

`decrypt` never replaces a file. If the target of `--out` already exists, the
command stops with exit `4` and the existing file is untouched. On Unix,
decrypted files are created readable by your user only (`0600`); on other
systems the CLI sets no access rights, so they are as readable as their
directory makes them.

Each item is judged on its own digests. An item whose content matches the
hashes on chain is written also when another item of the record fails: the
files stay, the outcome names them, and the exit code is that of the worst
item. Only a wrong signature of the record holds back every item.

To open exactly one item, name it with `--item <N>`. Only that item is
written. An `N` beyond the items of the record is exit `4`, also for a record
that has no items. A record that is wrong stays wrong whichever item you ask
for: when the verifier calls the record `failed`, every error is printed, also
one about another item, and the exit code is `1`.

```bash
printf '%s' "$SEED" | cardanowall inbox decrypt <tx-hash> --seed-stdin --item 2 --out ./just-that-one.bin
```

#### Exit codes of `decrypt`

The exit code follows the findings of the verifier, as in `verify`, and the
worst item decides:

| Exit | When                                                                                                                                                                                                                                     |
| ---- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `0`  | Every item your credentials open was verified and written. Also when no item is sealed to your key: the command says `0 of N item(s) … are sealed to your key`.                                                                          |
| `1`  | The record or an item you could open is wrong: an invalid record or signature (no content is written then), content that does not match the hash on chain, a ciphertext that does not open although a slot of the item accepts your key. |
| `2`  | It could not be found out: no explorer or storage gateway answered, a fetch reached a limit, the passphrase opened no item, `--item N` names an item your key is no recipient of (`WRONG_RECIPIENT_KEY`, nothing is fetched).            |
| `3`  | The transaction is not `--threshold` blocks deep yet. Nothing was decrypted.                                                                                                                                                             |
| `4`  | Wrong input: no credential, a combination of options that cannot work, a file that already exists, more than one item for stdout, `--item N` beyond the items of the record.                                                             |

A wrong passphrase and a damaged ciphertext cannot be told apart, so a
passphrase that opens nothing is `2`: a statement about this run, not about
the record.

#### What `decrypt` reports

Next to the content, `decrypt` says who signed the record, since a recipient
usually wants to know who sent what they just opened. On a terminal it prints
`authorship: the record is unsigned`, or one line per signature with its
verdict and signer.

In `--json` mode `--out` is **required**: the JSON document owns stdout, so the
content must go to a file. The document is
`{"tx_hash", "items", "authorship", "report"}`. `items` has one entry per item
of the record (with `--item`, that item alone) with `item_idx`, `status`
(`decrypted`, `skipped` or `failed`), `bytes_written_to`, `byte_count`, and
for an item that was not decrypted the `reason`: the error code of the
verifier where it gave one. `authorship` is
`unsigned` (the record carries no signature), `checked` (it carries
signatures, and the verdict of each is in `report.signatures`), or
`not_checked` (the run ended before the signatures, for example below the
threshold). `report` is the verification report `verify --json` prints.

### 5.8 Capacity

| Address kind        | Security            | Recipients per record |
| ------------------- | ------------------- | --------------------- |
| `age1…` (X25519)    | classical           | ~144                  |
| `age1pqc…` (X-Wing) | post-quantum hybrid | ~11                   |

An over-capacity recipient set is refused up front, before any quote or
upload, with a clear error. Larger audiences: split across records.

### 5.9 Continuing a sealed publish

A seal encrypts every file, stores each ciphertext, and then publishes the
record. Storage is paid for as the bytes arrive. So that nothing paid for is
lost when a run stops in between, `seal` keeps a **resume file**. It is written
once the price is agreed and before the first upload. Each finished upload is
added to it before the next one starts. It is removed last, after the outcome
is printed and the receipt written. A seal to recipients and a seal to a
passphrase work the same way.

The file is `<16 hex characters>.l309-seal-resume.jsonl` in the current
directory. The characters are the start of the fingerprint of the sealed
content. `--resume-state <path>` names another place. A file that is already
there is never replaced: the run stops with exit `4` and nothing is uploaded. If
the file cannot be written, nothing is uploaded and the run ends with exit
`2`. If an upload is stored and cannot be added to the file, the run stops
there with exit `2` and spends nothing more.

When a run fails, is interrupted or is killed, the file stays. The error names
it and the command that goes on, with the gateway of the run (`--base-url`,
`--gateway-profile`):

```bash
cardanowall seal --resume 3f1c9a0d5be27184.l309-seal-resume.jsonl
```

Use an API key of the account that started the publish: a gateway recognises a
record, and the bytes it has stored, per account, and another account pays for
them again.

A continued run seals nothing again. It asks for the price again, stores only
the items that are not stored yet, and publishes. The record is the same
record: the sealed content, the storage addresses, the supersedes link and the
seed give the same bytes every time. So when a publish request got no answer,
the continued run sends the same bytes. A gateway that already has the record
answers with it (`replayed` in the outcome) and charges nothing more.

What a continued run takes and needs:

- **None of the input options** (`--file`, `--to`, `--to-self`, the passphrase
  options, `--hash-alg`, `--supersedes`, `--sign`, `--resume-state`). The
  content is sealed already, and giving one of them is exit `4`.
- **No passphrase.** The sealed content holds none, and publishing needs none.
- **The seed, when the record is signed.** A continued publish keeps its
  signer. The seed is never written to the file, so give it again the same
  way. Without it, or with a seed that owns another key, the run ends with
  exit `4`. A seed that only served `--to-self` is not needed again.
- **The gateway** comes from your options, environment or profile, as on any
  run, and never from the file. It must be the gateway the publish was
  started on. Otherwise the run ends with exit `4` and your key goes nowhere.
- **The price** follows the rules of a new run
  ([§2.4](#24-price-confirmation-and-what-is-kept)): `--quote` shows it, the
  question is asked at a terminal, `--yes` skips it. It is the price of the
  whole publish, what storage was already charged included, and the text says
  how much of it that is. A `--max-usd` of the first run still holds as the
  limit, but it does not answer the question. A `--max-usd` on the continued
  run replaces it for that run. Without either the limit is the price shown.

Before it sends anything, `seal --resume` prints what it is about to do: the
gateway, the number of recipients and their kind (or that the content is
sealed to a passphrase), the supersedes link, the signer, the limit it keeps,
and for each file its digests and whether it is stored already. An upload that
is continued is named with its session, also with `--quiet`.

**What the file holds.** No seed, no private key, no passphrase, no API key and
no plaintext. It does hold the names of your files, the number of recipients,
the address of the gateway, the public key of the signer, and the complete
ciphertext, so it is about a third larger than the files together. On Unix it
is written with mode `0600`. One run works on a file at a time: a second
`seal --resume` on the same file ends with exit `4`, and so does one that
starts just as the first finishes and removes the file. A run that only asks
for the price (`--quote`) changes nothing in the file.

**Continue only a file of your own**, never one you received from somebody
else. The file decides what is published under your account and, for a signed
record, under your signature. The check against your files is this: every file
named in it is hashed again and must still have the digests the record will
claim. That shows the record is about your files, for both kinds of seal. It
cannot show that the ciphertext in the file is the encryption of those files:
opening it takes a key of a recipient or the passphrase, and neither is at
hand. When the files are not there any more (a later CI stage),
`--skip-plaintext-recheck` goes on without the check. Then nothing ties the
record to your files, so use it only on a file that never left your hands.

**What a run that stopped can still lose.** A ciphertext of up to 48 MiB is
sent in one request, and a larger one in chunks. An upload in one request that
was under way when the run stopped starts again from its beginning. An upload in
chunks goes on where it stopped, also after the process was killed, as long as
the gateway still has it. If the gateway had stored the bytes, and the run
stopped before their line was written, that ciphertext is sent once more. A
gateway that recognises bytes the account has stored before charges nothing for
them; the reference gateway does. Its answer then names no charge, so the price
of that file is the one of the quote. No item is published twice and no second
record appears.

**When it ends.** After a successful publish the file is removed. It stays
after a record that failed for good (exit `1`), as the account of what was
sealed and stored. It also stays when the outcome or the receipt could not be
written (exit `2`); the same command then asks the gateway again. A resume
file you will not continue can be deleted. What is stored stays stored and
stays paid for.

A resume file that an earlier version of the program wrote is not continued:
`--resume` ends with exit `4`.

**Memory.** `seal` holds the content in memory. At its peak a new seal needs
about six times the total size of its files, and a continued seal about eight
times, because the sealed content is written and read as one text. A
passphrase seal needs the Argon2id memory besides (64 MiB by default). Plan
for that with large files.

---

## 6. Public attachments: `--store`

A record's `ar://` addresses can point at three kinds of bytes, and it helps
to keep them apart:

| What is stored                   | Produced by        | Who can read it                   |
| -------------------------------- | ------------------ | --------------------------------- |
| Ciphertext (sealed content)      | `seal`             | Only the named recipients         |
| A Merkle leaves list             | `attest` full-tree | Anyone (bare digests, no content) |
| The content itself, in the clear | `submit --store`   | **Anyone, forever**               |

The third form exists for content that SHOULD travel with the proof — a public
whitepaper, an open dataset, a press release. The standard is storage-agnostic
by design: a plain record may carry `uris` next to its hashes, and when there
is no encryption envelope those URIs point at the original bytes. `--store`
uploads the content to permanent storage and binds its `ar://` address into
the record:

```bash
cardanowall submit --file ./whitepaper.pdf --store --wait confirmed
```

Anyone can now fetch the content from the address in the record and check it
against the anchored hash — `verify --tx` does exactly that automatically.

The file is hashed first, and the upload is given that digest: if the file
changed in between, nothing is stored and the command ends with exit `2`. A
file of any size is read in bounded memory and sent in chunks. Storage is
charged when the bytes arrive, so the publish that follows is held against the
price limit once more ([§2.4](#24-price-confirmation-and-what-is-kept)). An
upload that is interrupted cannot be continued by `submit` or `attest`: the
command closes it on the gateway and a new run starts it again.

**This is deliberate, irreversible publication.** Permanent storage cannot be
taken down; never `--store` anything private, personal, or licensed for
limited distribution — seal it ([§5](#5-sealed-delivery)) or anchor the hash
alone instead. The default without `--store` is always hash-only
([§2.1](#21-hash-only-the-default)): the bytes never leave your machine, and
you can still publish them elsewhere later — the anchored hash binds them
regardless of where they live.

### 6.1 Attaching an already-pinned mirror: `--uri`

`--store` uploads the bytes and mints a fresh `ar://` address for them. When
the content is **already** pinned somewhere — you uploaded it to Arweave or
IPFS yourself, or it lives at a known content address — attach that address
directly with `--uri` and skip the upload:

```bash
cardanowall submit --file ./whitepaper.pdf \
  --uri ar://<43-char-txid> \
  --uri ipfs://<cid>
```

`--uri` is repeatable, takes `ar://` or `ipfs://` addresses, and attaches them
to every `--hash` / `--file` item. It is independent of `--store`: use
`--store` to upload-and-bind, `--uri` to bind an existing mirror, or both
together (the freshly uploaded `ar://` follows your explicit mirrors in the
record). A verifier fetches from these addresses and checks the bytes against
the anchored hash, exactly as it does for `--store`. Mirrors attach to content
items only — not to `--merkle` (which carries its own leaves-list address) or
`--record` (published verbatim).

`attest` accepts `--uri` too, on the same terms, when it anchors a **single**
leaf (one `--paths` file, one `--commits` commit, or one `--leaf`) — the case
that publishes a plain `items[]` record, the direct analog of `submit`. It does
not apply to a Merkle record (2+ leaves): that shape binds its leaves-list
address through `--publish full-tree` ([§4.5](#45-full-tree-vs-root-only)), and
passing `--uri` there is refused.

---

## 7. Superseding a record

Content evolves. `--supersedes` publishes a new record that names the
transaction of the one it replaces, building a verifiable revision chain —
the old proof stays on-chain (nothing is ever deleted), but tooling can
follow the chain to the newest version:

```bash
cardanowall submit --file ./contract-v2.pdf \
  --supersedes 4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b \
  --wait confirmed
```

Available on every anchoring command: `submit` (`--hash`, `--file`, and
`--merkle` modes), `attest` (all leaf sources), and `seal` — a superseding
record can be public or sealed. A pre-built `submit --record` carries its own
supersedes field inside its bytes, so it takes no `--supersedes` flag.

```bash
# Supersede an earlier sealed record with an updated one:
printf '%s' "$SEED" | cardanowall seal --file ./contract-v2.pdf --to <address> \
  --supersedes 4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b \
  --seed-stdin
```

---

## 8. Air-gapped and KMS signing

When the signing key must never touch a networked machine (an offline laptop,
an HSM, a cloud KMS), split the flow: build the exact bytes to sign, sign them
externally, assemble the signed record, and publish it byte-for-byte. The
`--hash` form builds the record for you from a content digest, so nothing but
the hash and the public key crosses each boundary:

```bash
# 1. On any machine: build the record from a content digest and emit the
#    signing envelope (the bytes to sign, plus the record they belong to).
cardanowall sign prepare --hash <hex32> --signer-pubkey <ed25519-pubkey-hex> > prepared.json

#    The signer is named by its public key here. Without --signer-pubkey the
#    key is derived from a seed (a seed option, or CARDANOWALL_SEED); both at
#    once is refused, and beside --signer-pubkey the variable is not read.

# 2. On the isolated signer: produce a raw 64-byte Ed25519 signature over the
#    envelope's `sig_structure_hex` (any KMS/HSM that signs Ed25519 works).

# 3. Back online: attach the signature. `assemble` reads the record and the
#    prepare mode from prepared.json; the output is byte-identical to
#    in-process signing.
cardanowall sign assemble --signer-pubkey <ed25519-pubkey-hex> \
  --signature <64-byte-signature-hex> --in prepared.json > signed-record.hex

# 4. Publish the finished record verbatim.
cardanowall submit --record signed-record.hex --wait confirmed
```

To sign a record you have **already built** (a multi-item or sealed record, or
one produced by another Label 309 tool), pass it to `prepare` and `assemble`
with `--in <record>` in place of `--hash`; the flow is otherwise identical. Both
accept CBOR hex, raw CBOR, or JSON, from a file or stdin.

`submit --record` is also the general escape hatch: ANY structurally valid
Label 309 record — however you built it — publishes byte-for-byte (hex text
or raw CBOR, from a file or `-` for stdin). It is checked locally before a
quote is asked for. A malformed record, a signature entry that carries private
key material, and a signature no verifier would accept each stop the command
with exit `4` and the error code, and nothing is quoted or paid. A signature
in an algorithm this tool does not check is no reason to refuse: the record is
sent as it is, with a note on stderr.

A wallet signature is bound to the stake address of its key on one network,
and a verifier holds every signature of a record against the network of its
transaction. The gateway decides which network that is, so a record whose
wallet signatures all fit one network is sent with a note that names it. A
record with one signature bound to mainnet and another bound to preprod would
be valid in no transaction, and is refused with exit `4`.

### 8.1 Hardware signers: CIP-8 hashed mode

Some hardware and KMS signers cannot sign a payload larger than a fixed internal
buffer. For those, `--hashed` makes the bytes to sign short: the COSE
`Sig_structure` then carries the 28-byte BLAKE2b-224 digest of the payload in
the place of the payload itself. The signer signs `sig_structure_hex` of the
prepare envelope in both modes. `to_sign_hash_hex` is that digest, one field
of the structure, shown so that a signer that displays what it signs can be
checked against it; it is not what is signed. Software signers should leave
`--hashed` off.

Pass `--hashed` to **both** steps. `prepare --hashed` marks its envelope;
`assemble --hashed` attaches the signature and stamps the record's `hashed`
header so any verifier reconstructs the same payload the signer saw. The flag
must match on both sides: `assemble` refuses (exit `4`) a `--hashed` that
disagrees with what `prepare` recorded, rather than emit a signature that will
never verify.

```bash
cardanowall sign prepare --hash <hex32> --signer-pubkey <pub> --hashed > prepared.json
# … the signer signs prepared.json's sig_structure_hex, as in the default mode …
cardanowall sign assemble --signer-pubkey <pub> \
  --signature <64-byte-signature-hex> --hashed --in prepared.json > signed-record.hex
```

For one-machine signing without the ceremony, `sign record` signs in-process,
from a content digest with `--hash` or from a pre-built record with `--in`:

```bash
printf '%s' "$SEED" | cardanowall sign record --seed-stdin --hash <hex32> --json
```

---

## 9. Verify everything

Verification is the point of the standard: **no server run by the publisher
is involved, ever.** Three verifiers cover every artifact this CLI produces.

### 9.1 A published record: `verify`

Fetches the transaction from a public Cardano explorer (Koios-compatible, or
Blockfrost as a fallback), validates the record's structure, checks
signatures, fetches referenced content and recomputes hashes:

```bash
cardanowall verify <tx-hash> --cardano-gateway https://api.koios.rest/api/v1

# Assert a stronger profile, machine-readable:
cardanowall verify <tx-hash> --profile signed --json

# A sealed record you are a recipient of — also decrypts and re-hashes:
printf '%s' "$KEY_HEX" | cardanowall verify <tx-hash> --secret-key-stdin
```

The default-mode transcript includes a **`Record:`** section that echoes the
record's own committed claims (the per-item digest map, any storage `uris`, the
Merkle commitments, and the `supersedes` pointer), so you read the values on
chain, not only each check's pass/fail. Add `--pretty` to pretty-print `--json`.
`--no-fetch` skips every content fetch (item URIs, sealed ciphertext, Merkle
leaves-lists) while still reading the transaction. Verification defaults to
Cardano mainnet; add `--network preprod` for a record anchored on the preprod
test network.

Four options bound a run. A fetch or a run that reaches its bound is given up
and reported as a statement about this run (exit `2`, for content
`CONTENT_FETCH_LIMIT_EXCEEDED`), never about the record:

| Option                        | Bounds                                                            | Default           |
| ----------------------------- | ----------------------------------------------------------------- | ----------------- |
| `--max-fetch-bytes <n>`       | the bytes of one fetch, an explorer's answer included             | 64 MiB            |
| `--max-total-fetch-bytes <n>` | the content bytes of the whole run                                | 8 × the one above |
| `--timeout <seconds>`         | the whole run, every request included                             | 600               |
| `--min-explorers <n>`         | how many different explorers must serve the transaction and agree | 1                 |

```bash
# Two independent explorers must agree on the transaction and its block,
# the run may take two minutes and fetch 200 MB in all:
cardanowall verify <tx-hash> \
  --cardano-gateway https://api.koios.rest/api/v1 --blockfrost "$BLOCKFROST_PROJECT_ID" \
  --min-explorers 2 --timeout 120 --max-total-fetch-bytes 200000000
```

`--min-explorers` above the number of explorers the run has is wrong input
(exit `4`), and so is a bound of zero.

The exit code IS the verdict: `0` valid, `1` invalid, `2` could not be
determined, `3` below the confirmation threshold. With `3` only the depth was
looked at: signatures and content are **not checked yet**, so a `3` says
nothing about them. Run the command again once the transaction is
`--threshold` blocks deep (default 15). A deny-list prevents the verifier
from being silently steered back to a single operator's infrastructure.

The deny list guards every outbound fetch the verifier makes: the record
`uris` and the explorer / Arweave / IPFS resolver hops taken to reach them.
`verify` has no service gateway of its own, so the resolvers you point it at
are checked against the same list. `--deny-host` entries are APPENDED to the
built-in defaults, so naming an extra host can never silently drop the
loopback/metadata protection. `--deny-hosts-replace` makes your entries the
whole list instead — the expert escape hatch for a private-network resolver
(an internal Arweave mirror, arlocal on loopback) the defaults would block;
replacing with no entries at all disables the deny list entirely.

By default `verify` resolves public data sources with no configuration: the
Cardano transaction comes from the Koios mainnet API, and `ar://` content is
fetched from a built-in rotation of public Arweave gateways (`turbo-gateway.com`,
`arweave.net`, `permagate.io`). There is **no** default IPFS gateway: an
`ipfs://` URI is fetched only when you supply `--ipfs-gateway`, and declined
otherwise. `--cardano-gateway`, `--arweave-gateway`, and `--ipfs-gateway` (each
repeatable) override these; point them at your own infrastructure to keep every
hop under your control.

#### Checking a record without the chain

`--record <path>` checks a Label 309 record straight from a file (raw
canonical CBOR or its hex text), with no transaction and no explorer. It runs
the structural, signature and content checks over the bytes, which makes it a
check **before you publish** (is the record I am about to send well-formed and
correctly signed?) or a check of a conformance vector. It cannot be combined
with a `<tx-hash>`, and the explorer options (`--cardano-gateway`,
`--blockfrost`, `--min-explorers`) are refused with it.

The answer is never `valid`, because the blockchain was not asked. A record
without a finding ends with **exit `3`** and the disposition `record_only`:
"the record is well-formed, the blockchain was not checked". A record with a
finding keeps `1`, and one that could not be judged keeps `2`. In a script,
accept `3` as the clean answer of this mode:

```bash
# Before publishing, in CI: 3 is the clean answer, anything else stops the job.
cardanowall verify --record ./record.cbor --no-fetch
[ "$?" -eq 3 ] || exit 1
```

With `--json` the document is the verification report without its `verdict`
and without any field about a transaction, plus the command's own answer:
`{"disposition": "record_only", "exitCode": 3, "issues": [], …}`. `disposition`
is `record_only`, `failed`, `unverifiable` or `pending`.

A record file is on no network, so neither form names one. The one exception
is a wallet signature: it holds only when its address is the stake address of
its key on the network of the transaction, so the check needs a network and
takes `--network` (mainnet by default). When such a signature was judged, the
transcript says `Network used for signatures: cardano:mainnet` and the JSON
carries `networkUsedForSignatures`. Check a record meant for preprod with
`--network preprod`.

If you hold the block time, the slot or the depth of the transaction from
somewhere else, state them with `--block-time`, `--slot` and
`--confirmations`. They are your claims: nothing checks them, the transcript
shows them under "Claimed by the caller, not checked", and `--json` repeats
them under `claimed`. A claimed `--confirmations` below `--threshold` answers
`pending` and skips the later checks, as a transaction that shallow would.
Without `--confirmations` there is no depth to hold it against, and
`--threshold` is refused (exit `4`).

```bash
cardanowall verify --record ./record.cbor --confirmations 40 --block-time 1718539200 --json
```

#### Supplying content out of band

When you already hold a sealed item's ciphertext or a commitment's leaves-list
locally, hand it to the verifier directly instead of having it fetched.
`--ciphertext <item-index>=<path>` supplies the ciphertext for a sealed item and
`--merkle-leaves <merkle-index>=<path>` supplies a leaves-list, each keyed by the
claim's index in the record, each repeatable. So a recipient who saved the
ciphertext can re-verify a sealed delivery with no storage fetch at all:

```bash
printf '%s' "$KEY_HEX" | cardanowall verify <tx-hash> \
  --secret-key-stdin \
  --ciphertext 0=./item-0.ciphertext
```

### 9.2 An inclusion certificate: `certificate verify`

A certificate from [`attest --certificates-dir`](#46-receipts-and-inclusion-certificates)
or from `certificate build` makes two claims. That each leaf is in a tree
with the root the file names is arithmetic, and the file alone settles it.
That this root is in the transaction the file names, and when, is only the
file's word: a file can name any transaction and any time. So
`certificate verify` checks the arithmetic and then reads the transaction
from public explorers, the way `verify` does and with the same options
(`--network`, `--cardano-gateway`, `--blockfrost`, `--min-explorers`,
`--threshold`, `--timeout`, `--deny-host`):

```bash
cardanowall certificate verify poe-certificates/0.certificate.json
cardanowall certificate verify ./report.certificate.json \
  --min-explorers 2 --blockfrost "$BLOCKFROST_PROJECT_ID" --threshold 30 --json
```

| Answer        | Exit | Meaning                                                                                                                                                                                                               |
| ------------- | ---- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `confirmed`   | `0`  | The arithmetic holds, and the record of the transaction commits to the root with the same tree size, at least `--threshold` blocks deep, at the block time the file states.                                           |
| `rejected`    | `1`  | The arithmetic fails, the file is not a certificate, or the blockchain contradicts it: `NETWORK_MISMATCH`, `METADATA_NOT_FOUND`, `RECORD_INVALID`, `ROOT_NOT_IN_RECORD`, `TREE_SIZE_MISMATCH`, `BLOCK_TIME_MISMATCH`. |
| `unconfirmed` | `3`  | `INSUFFICIENT_CONFIRMATIONS`: the transaction is not deep enough yet. Run again later.                                                                                                                                |
| `unconfirmed` | `2`  | This run could not find out: `TX_NOT_FOUND`, `PROVIDER_UNAVAILABLE`, `TX_INTEGRITY_MISMATCH`.                                                                                                                         |
| `math_only`   | `3`  | With `--offline`: the arithmetic holds, and nobody was asked whether the blockchain carries the root.                                                                                                                 |

A file that is not JSON is wrong input (exit `4`). The certificate of a
preprod transaction needs `--network preprod`: asked on mainnet, the
transaction is not found.

The block time, the slot and the depth that are shown come from the
explorers of this run (`From the blockchain:`, or `chain` with `--json`).
What the file says about itself is never shown as a fact: the anchor it
states stands under `Stated by the file` (`stated_by_file` with `--json`),
its explorer links are not followed, and its own `verified` flags and times
are not shown at all.

`--offline` asks no explorer and checks the arithmetic alone. It can reject
a certificate and never confirm one, so a certificate whose arithmetic holds
ends with exit `3`. The explorer options, `--network`, `--deny-host`,
`--deny-hosts-replace`, `--threshold` and `--timeout` have nothing to act on
then and are refused (exit `4`):

```bash
cardanowall certificate verify ./report.certificate.json --offline
```

Certificates can also be built after the fact from any anchored Merkle record
with `certificate build`. Given the transaction alone, it reads the
transaction from the explorers the way `verify` does, takes the block time,
the slot and the depth from them, and fetches the leaves-list from the URIs of
the record's Merkle commitment. It takes the explorer and content options of
`verify` (`--network`, `--cardano-gateway`, `--blockfrost`, `--min-explorers`,
`--timeout`, `--arweave-gateway`, `--ipfs-gateway`, `--max-fetch-bytes`,
`--max-total-fetch-bytes`, `--deny-host`):

```bash
cardanowall certificate build --tx <tx-hash> --file ./report.pdf \
  --min-explorers 2 --blockfrost "$BLOCKFROST_PROJECT_ID" --timeout 120 \
  --out ./report.certificate.json
```

A record can carry several Merkle commitments. The build takes the first one
whose leaves-list holds every `--leaf` and `--file` you name. When no list
holds them all, it takes the first list it could fetch, and the certificate
says which of your leaves that tree does not hold (exit `1`). A record
without a Merkle commitment gives no certificate, with or without
`--leaves-list`: there is no root a certificate could name.

Whenever the build reads the transaction, the anchor of the certificate is
the chain's, and the outcome says `anchor_source: "chain"`. The block time and
the slot are those of the block, and the record has to commit to the list.
What you state against the chain ends the build with exit `1` before anything
is written: a `--leaves-list` whose root and leaf count are not one of the
record's Merkle commitments, a `--block-time` or a `--slot` other than the
block's, or `--confirmations` above the depth the explorers give (a smaller
depth stands as you state it, since it is a snapshot).

With `--leaves-list <file>` nothing is fetched from storage, so
`--arweave-gateway` and `--ipfs-gateway` are refused (exit `4`).

With `--leaves-list <file>` and `--block-time <seconds>` the build asks
nobody: no explorer, no storage gateway, and the configuration file is not
read. The whole anchor is then your word: the block time, the slot, and the
claim that the transaction carries this root. The outcome says so
(`anchor_source: "caller"` with `--json`, a line on stderr otherwise), and
[`certificate verify`](#92-an-inclusion-certificate-certificate-verify) is
what tells whether the blockchain agrees. The options about asking have
nothing to act on in such a build and are refused (exit `4`): the explorer
options, `--min-explorers`, `--timeout`, `--deny-host`, and the gateway and
fetch limits of content. `--network` stays, because it is written into the
anchor.

```bash
cardanowall certificate build --tx <tx-hash> --leaf <sha256-hex> \
  --leaves-list ./leaves.cbor --block-time 1718539200 --out ./cert.json --json
```

`certificate build` prints the certificate to stdout, or writes it to
`--out <file>`. With `--json` the build summary is the one document on stdout,
so `--out` is required (exit `4` without it). A target that is not a leaf of
the tree is recorded in the certificate as not verified, and the command ends
with exit `1`.

`--cbor-dir <dir>` also writes the COSE / RFC 9162 proof of every verified
item as `<index>.cbor`. The index is the position of the target on the command
line, every `--leaf` before every `--file`, counted from 0. A file of that
name is replaced, and every other file in the directory stays: a build with
fewer targets leaves the higher-numbered files of an earlier build next to its
own, so give each build a directory of its own.

```bash
cardanowall certificate build --tx <tx-hash> --file ./report.pdf \
  --out ./report.certificate.json --cbor-dir ./report-proofs
```

### 9.3 A raw Merkle proof: `merkle verify`

The lowest-level check, for proofs produced by any Label 309 tool:

```bash
cardanowall merkle verify --root <hex32> --leaf <hex32> --proof proof.json
```

The exit code separates the three ways this can go wrong: a proof that is
well-formed but does **not** recompute to the root is an inclusion failure
(exit `1`); a proof file that is missing or unreadable is a network/IO error
(exit `2`); and a proof file that is present but malformed (bad JSON, bad hex,
a schema-invalid field) is an input error (exit `4`). Only exit `1` is a
verdict about the proof itself.

`merkle build` is the offline counterpart — it derives the root and the
canonical leaves-list from a digest list (or from files to hash, with
`--file`) without publishing anything. Its `--leaf-alg` tags the leaves-list
with an advisory algorithm; the emitted artifact feeds `submit --merkle`
directly, and that `leaf_alg` is carried into the published leaves-list:

```bash
# Build the canonical leaves-list (hex), tagging the leaf algorithm:
cardanowall merkle build --file a.bin --file b.bin --leaf-alg sha2-256 --json \
  | jq -r .leaves_list_cbor_hex > leaves-list.hex

# Anchor the Merkle root; the leaf_alg is carried into the uploaded list:
cardanowall submit --merkle leaves-list.hex --wait confirmed
```

`submit --merkle` also takes the raw leaves-list CBOR bytes, or a plain text
file with one 64-hex leaf per line (which carries no `leaf_alg`).

---

## 10. Reference

### 10.1 Exit codes

The same for every command. `cardanowall --help` prints this table too.

| Code | Meaning                                                                                                                                                                                |
| ---- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `0`  | Done. For a verification: the record is valid and the blockchain confirms it.                                                                                                          |
| `1`  | A negative answer: an invalid record, a wrong proof, a request the gateway refused, a price above the limit, a publish that failed for good.                                           |
| `2`  | Could not be determined or done now: a network failure, a gateway that answers HTTP 408, 425, 429 or 5xx, a file that cannot be read or written, output that cannot be written.        |
| `3`  | Nothing wrong was found, but the blockchain does not confirm it: not deep enough yet, a wait after a publish that timed out or could not be followed, or the blockchain was not asked. |
| `4`  | Wrong input or setup: arguments, malformed files, configuration, an API key the gateway does not accept (HTTP 401 or 403).                                                             |

For a script: `2` means the same command may work later, `1` and `4` mean it
will not until something changes. `verify --record` never asks the blockchain,
so its clean answer is `3` and never `0`: a check before publishing has to
accept `3` ([§9.1](#checking-a-record-without-the-chain)). After `submit`,
`attest` or `seal`, `3` means the record is published and paid for. A `2`
that leaves a record file means that the publish request got no answer, or
that the record is published and its outcome, its receipt or another file of
the run could not be written. A record that failed for good is `1`, also when
its outcome could not be written
([§2.4](#24-price-confirmation-and-what-is-kept)). A gateway answer in the 4xx
range other than 401, 403, 408, 425 and 429 is a refusal (`1`).

### 10.2 Environment variables

The same on every command. An option always wins over the variable, and the
variable wins over the configuration file.

| Variable                                   | Flag                   | Meaning                                                                |
| ------------------------------------------ | ---------------------- | ---------------------------------------------------------------------- |
| `CARDANOWALL_BASE_URL`                     | `--base-url`           | service gateway base URL ([§1.1](#11-a-gateway-and-an-api-key))        |
| `CARDANOWALL_API_KEY`                      | `--api-key`            | API key for this run ([§1.3](#13-environment-variables-and-scripting)) |
| `CARDANOWALL_SEED`                         | `--seed`               | seed (hex or `L309-SEED-1…`)                                           |
| `CARDANOWALL_RECIPIENT_KEY`                | `--secret-key`         | recipient secret key(s): X25519 private key or X-Wing decap seed       |
| `CARDANOWALL_PASSPHRASE`                   | `--passphrase`         | shared-secret passphrase for a passphrase seal or open                 |
| `CARDANOWALL_CARDANO_GATEWAY`              | `--cardano-gateway`    | Koios-compatible explorer URL(s)                                       |
| `CARDANOWALL_ARWEAVE_GATEWAY`              | `--arweave-gateway`    | Arweave gateway URL(s)                                                 |
| `CARDANOWALL_IPFS_GATEWAY`                 | `--ipfs-gateway`       | IPFS gateway URL(s)                                                    |
| `CARDANOWALL_BLOCKFROST_PROJECT_ID`        | `--blockfrost`         | Blockfrost fallback                                                    |
| `CARDANOWALL_CONFIRMATION_DEPTH_THRESHOLD` | `--threshold`          | confirmation depth                                                     |
| `CARDANOWALL_DENY_HOST`                    | `--deny-host`          | extra egress deny-list entries, appended to the built-in defaults      |
| `CARDANOWALL_DENY_HOSTS_REPLACE`           | `--deny-hosts-replace` | the entries REPLACE the built-in list (none listed ⇒ nothing refused)  |
| `CARDANOWALL_CONFIG_PATH`                  | none                   | override the config file path                                          |
| `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`     | none                   | proxy for outgoing requests                                            |

### 10.3 Secrets: sources and precedence

Each secret (a seed, a recipient key, or a **passphrase**) must come from
**exactly one** source; two at once is a hard error naming the conflict. All
three resolve in the same order:

1. `--seed-file` / `--secret-key-file` / `--passphrase-file <path>`
2. `--seed-stdin` / `--secret-key-stdin` / `--passphrase-stdin` (or the value `-`)
3. the raw `--seed` / `--secret-key` / `--passphrase` flag, which is
   **insecure** (argv leaks into shell history, `ps`, and CI logs) and prints a
   stderr warning
4. the matching environment variable (`CARDANOWALL_SEED`,
   `CARDANOWALL_RECIPIENT_KEY`, `CARDANOWALL_PASSPHRASE`)
5. a hidden interactive prompt (TTY only, when the secret is required)

Seeds are accepted as 64-digit hex or the checksummed `L309-SEED-1…` form.
Errors about malformed secrets report only length/offset — never the value.
A seed or a key may have whitespace around it, such as the line break at the
end of a file.

A passphrase is used exactly as it was given. The standard normalizes it
(Unicode NFKC, runs of whitespace become one space, whitespace at both ends
is dropped), so a line break at the end of a passphrase file changes nothing
about the key. Its limit of 4096 bytes is held against the text before that,
line break included, in every implementation. `seal` refuses a passphrase the
standard does not accept (too long, empty once normalized, or with characters
Unicode has not assigned) with exit `4` before it reads a file.

**How much is read.** A seed, a key, a passphrase, an API key, the
configuration file, a record and a signing envelope are read up to 1 MiB; a
certificate, a Merkle proof and the inbox bookmark up to 64 MiB. That holds
for a file and for standard input alike, and a longer input is exit `4`: it
is a mistake in the path. Content, ciphertexts and leaves-lists are as long
as they are. Where text is expected, bytes that are not UTF-8 are exit `4`
too, from a file and from standard input.

The API key has its own, shorter list: `--api-key-file`, `--api-key-stdin` or
`--api-key` (one of them at most), then `CARDANOWALL_API_KEY`, then the key
saved in the profile, under the rule of
[§1.2](#12-save-a-gateway-profile). There is no prompt for it outside
`gateway add`. `--api-key` and `--blockfrost` on the command line print the
same warning a seed there does.

**Standard input has one reader.** At most one option of a command may read
stdin. The readers are: a `*-stdin` option, a secret given as `-`,
`--record -`, `--leaves-list -`, `certificate verify -`, the record that
`sign` reads when neither `--in` nor `--hash` is given, and the leaves that
`merkle build` reads when neither `--in` nor `--file` is given. Two readers
stop the command with exit `4` before anything is read, and the message names
both. Give one of them a file or an environment variable instead.

### 10.4 Configuration file

`~/.cardanowall/config.toml` (override with `CARDANOWALL_CONFIG_PATH`),
written `0600`. A directory the CLI creates for it is `0700`. The inbox
bookmark (`~/.cardanowall/<identity>/inbox.json`, one entry per feed) and the
resume file of `seal` are written `0600` as well. These modes are set on Unix.
On other systems the CLI sets no access rights: a file is as readable as its
directory makes it, so keep these files in a directory only you can read.

```toml
default_gateway = "prod"
cardano_gateway = ["https://api.koios.rest/api/v1"]
arweave_gateway = "https://arweave.net"
ipfs_gateway = "https://ipfs.io"

[gateways.prod]
base_url = "https://cardanowall.com/api/v1"
api_key = "…"
```

Top-level keys stand above the first `[section]` header. In TOML, a key
written below `[gateways.prod]` belongs to that profile.

The file is read strictly. A key the CLI does not know, at the top level or
inside a profile, stops every command with exit `4` and its full path, for
example `gateways.prod.arweave_gateway`. A profile holds `base_url` and
`api_key` and nothing else.

When the file holds an API key or a Blockfrost project id and other users of
the machine can read it, every command that reads the file prints a warning
with the `chmod 600` that fixes it.

The service gateway address resolves **option → variable → active profile**
(no built-in default); the key follows the rule of
[§1.2](#12-save-a-gateway-profile). Public data sources (`--cardano-gateway`
and friends) resolve **option → variable → top-level key → built-in
default**.

### 10.5 File formats

The formats are versioned JSON with a `format` discriminator, except the
record file (CBOR) and the resume file of `seal` (JSON Lines). None ever
carries key material.

**`poe-manifest.json`** (`label-309-poe-manifest-v1`) — written by
`attest --paths`; deterministic (byte-sorted, no timestamps).

| Field              | Meaning                                |
| ------------------ | -------------------------------------- |
| `files[].path`     | normalized relative path (byte-sorted) |
| `files[].size`     | byte count                             |
| `files[].sha2_256` | content hash = the record's leaf       |

**Attest receipt** (`label-309-attest-receipt-v1`) — written by
`attest --receipt-out`.

| Field                                                                           | Meaning                                                                   |
| ------------------------------------------------------------------------------- | ------------------------------------------------------------------------- |
| `mode`                                                                          | `paths` / `commits` / `leaves`                                            |
| `record_hex`                                                                    | the exact canonical record bytes published                                |
| `signed`, `signer_ed25519`                                                      | authorship facts                                                          |
| `items[]` or `merkle{root, leaf_count, publish, ar_uri}`                        | the record's content claim                                                |
| `commits[]`                                                                     | per-leaf commit attribution (git mode)                                    |
| `supersedes`                                                                    | the replaced transaction, when set                                        |
| `poe_id`, `tx_hash`, `status`, `gateway_base_url`                               | the anchor (and the gateway it was published through)                     |
| `quote{…}`                                                                      | the consumed price lock (omitted on a replayed run — nothing was debited) |
| `replayed`                                                                      | whether the gateway had this record already                               |
| `manifest{path, sha2_256, anchored}`                                            | the companion manifest                                                    |
| `wait{target, reached, timed_out, block_height, block_time, num_confirmations}` | the confirmation snapshot                                                 |
| `certificates_dir`, `certificates_written`                                      | certificate output                                                        |

A receipt states facts about the record. What the account holds afterwards is
not one of them: `balance_after_usd_micros` is in the `--json` outcome only.

**Seal receipt** (`label-309-seal-receipt-v1`) — written by
`seal --receipt-out`.

| Field                                                                                | Meaning                                                                                                                                                                                            |
| ------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `sealed{recipient_count, kem, to_self}`                                              | the envelope facts                                                                                                                                                                                 |
| `items[]{hashes, sha2_256?, ar_uri, ciphertext_bytes}`                               | per sealed file: `hashes` is the `alg`→digest map (the on-chain claim); `sha2_256` is a legacy convenience copy present ONLY when the item carries a sha2-256 digest; plus the ciphertext location |
| `record_hex`                                                                         | the exact published canonical-CBOR record bytes                                                                                                                                                    |
| `signed`, `signer_ed25519`                                                           | authorship facts                                                                                                                                                                                   |
| `passphrase_kdf{m, t, p}`                                                            | the Argon2id work factors (present ONLY for a passphrase seal)                                                                                                                                     |
| `poe_id`, `tx_hash`, `status`, `gateway_base_url`, `quote{…}`, `replayed`, `wait{…}` | as in the attest receipt                                                                                                                                                                           |

**Record file** (`<16 hex characters>.l309-record.cbor`): the canonical CBOR
bytes of one record, exactly as they were sent, kept while a publish request
has no answer ([§2.4](#24-price-confirmation-and-what-is-kept)). It is not
JSON and has no `format` field: it is the record itself, and `submit --record`
takes it as it is.

**Resume file of `seal`** (`label-309-seal-resume`, version 2;
`<16 hex characters>.l309-seal-resume.jsonl`): JSON Lines, one JSON object per
line ([§5.9](#59-continuing-a-sealed-publish)).

| Line      | Content                                                                                                                                                                                                                            |
| --------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1         | `format`, `version`, `files[]`, `supersedes?`, `signer_ed25519?`, `to_self`, `gateway_base_url`, `max_usd_micros?`, `hash_algs[]`                                                                                                  |
| 2         | the sealed content: the portable document of the SDK (`prepared_seal_json_v1` or `prepared_passphrase_seal_json_v1`), unchanged                                                                                                    |
| 3 onwards | one line per event, added as it happens: `{"upload_session":{item_id, session_id}}` before the first chunk of an upload in chunks, `{"uploaded":{item_id, uri, ciphertext_sha256, bytes, charged_usd_micros?}}` after every upload |

A last line without a line break is ignored and cut off before anything is
added. Any other line that cannot be read makes the file unusable (exit `4`).

**Leaves list** — canonical CBOR (`cardano-poe-merkle-leaves-v1`), produced
by `merkle build` and uploaded by full-tree publishes; carries the leaf
digests, the root, the leaf count, and the advisory `leaf_alg`. Any
Label 309 tool decodes it.

**Inclusion certificate** (`label-309-inclusion-certificate-v1`) — JSON from
`attest --certificates-dir` or `certificate build`: the anchor (chain,
network, transaction, block time, explorer links), the tree facts
(`tree_alg`, `root`, `tree_size`), and per-item Merkle proofs with optional
labels. Its arithmetic is checked from the file alone; that the blockchain
carries the root is confirmed by `certificate verify`, which reads the
transaction ([§9.2](#92-an-inclusion-certificate-certificate-verify)).
