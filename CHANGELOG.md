# Changelog

All notable changes to the Label 309 CLI are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

> **Pre-1.0 notice.** `cardanowall` (the CLI) is pre-1.0. The command surface,
> flags, and output may change in backward-incompatible ways until a 1.0 release.
> Pre-1.0 versions do not carry the stability guarantees of
> [Semantic Versioning](https://semver.org/).

## [0.13.0] - 2026-12-26

Built and tested against the `cardanowall` SDK 0.13.0.

### Security

- A deeply nested record is reported as malformed. It used to overflow the stack and abort the process, and a record small enough to fit in a transaction could cause it.
- `attest --commits` starts `git` without the `CARDANOWALL_*` variables, so the API key and the seed do not reach the programs a git configuration names.
- Text that comes from a record, a gateway, or a file is shown with its control and direction characters escaped, so it cannot rewrite the terminal. In JSON output the same characters are written as escapes and read back as they were.
- On Unix, files that hold keys, decrypted content, or the state of an unfinished `seal` are readable by their owner only, and so are the directories the CLI creates for its configuration. On other systems the CLI sets no access rights.
- `sign assemble` refuses a signature that does not hold for the record and the key.
- An API key saved in a gateway profile is sent only to the address of that profile. With another address in `--base-url` or `CARDANOWALL_BASE_URL` the command runs without the saved key and says so. The key used to go to whatever address was given.
- `http://` addresses are refused except for `localhost` and loopback IP addresses, for gateways and explorers alike. An address with a user name, a password, a query or a fragment is refused too.
- A gateway on this machine is contacted directly, never through a proxy from the environment.
- `certificate verify` no longer calls a certificate good on the word of its own file. It checks the arithmetic and then reads the transaction from explorers, never from an address in the file. Only a certificate whose root is in the record of that transaction, deep enough and at the stated block time, is `confirmed` and ends with exit code 0.
- `inbox decrypt` checks the transaction, the record and its signatures against the blockchain before it opens anything, and writes content only after its hash matched. It used to take the record from the service gateway.
- `inbox decrypt` writes no content of a record with a wrong signature, neither to a file nor to stdout. Each item it could have opened is `failed` with the code of the signature, and the exit code is 1. An unsigned record, and a signature in an algorithm the CLI does not check, change nothing.
- An API key that a gateway repeats in its answer is not printed: in every error text made from an answer of the gateway it reads `[the API key]`, in text and in JSON, and in the receipt.
- `seal --resume` on another gateway than the one in the resume file names that gateway only when the file holds a usable address. Other text from the file is not repeated.
- Decrypted text is printed to a terminal only when it holds none of the characters that reorder or hide text: the direction controls U+202A to U+202E and U+2066 to U+2069, and the tag characters. A pipe, a redirect and `--out` get the bytes as they are.

### Changed

- With `--json`, stdout carries one JSON document or nothing, and an error is a JSON object on the last line of stderr. That includes a mistake in the arguments. An answer other than yes is named in its `message` too, with the codes of the findings, so a job that keeps only stderr sees why it stopped.
- `gateway show --json` prints `has_api_key` instead of a masked key. The key itself appears only with `--reveal`.
- `certificate build --json` needs `--out`, and says so before any request.
- `inbox decrypt` without `--out` writes one item. When your credentials could open more than one, it needs `--item` or `--out`, and content that is not plain text is not written to a terminal. A file that exists is never replaced.
- `submit`, `attest` and `seal` spend money in one order: everything local, the places the run will write to, the permission to follow the record, the quote, the price limit, the upload, the publish. At a terminal they ask before they spend, unless `--max-usd` or `--yes` is given. A script is never asked.
- `--max-usd` is checked again before each further upload of a `seal` with several files and before every publish, against what storage was charged so far plus what is still to be paid, the files still to be stored included. Without it the limit is the price that was shown. A quote that is not in US dollars is refused, with and without `--max-usd`.
- `--wait` needs a key with `poe:read` besides `poe:create`. Before anything is paid, the event stream the wait reads is asked whether the key may follow a record. A key without the permission is refused (exit code 4), and a gateway that does not answer within 20 seconds ends the run (exit code 2). `attest` and `seal` always wait.
- Once the gateway has answered a publish, the outcome is printed and the receipt written whatever happens next. A wait that cannot be followed is exit code 3 with `wait_error` in the outcome, a record that failed for good is 1, and an outcome that cannot be written to stdout is 2 with the record named on stderr.
- The option `--idempotency-key` is gone, and so is `idempotency_key` from outcomes and receipts. The gateway recognises the same record bytes without it. Receipts no longer hold `balance_after_usd_micros`; the outcome on stdout still does.
- `attest --paths` leaves out the files the CLI itself writes, and names them in a note, so two runs over one directory give the same root. A pattern that selects nothing else ends with exit code 4. A file that only carries the name of one is hashed like any other, and one that a certificate of the run would overwrite ends the run before anything is spent. Symbolic links are neither followed nor hashed.
- `attest --commits` refuses a shallow clone, in which a range selects fewer commits than the repository has, and reads commits as they are stored, without replacement objects.
- `attest` writes the manifest once the price is agreed. It used to write it before the quote.
- `attest --paths` with a pattern that selects no file ends with exit code 4 and names the pattern, also when other patterns select some. `"dist/**"` is such a pattern, because `**` matches directories only, and the message names `"dist/**/*"`. The pattern used to be ignored, and its files were missing from the root.
- A configuration or bookmark file that cannot be written is exit code 2. It was 4.
- Uploads carry no idempotency key derived from the content. Such a key made a gateway repeat its first answer for a day, a passing refusal included.
- Exit codes: HTTP 401 and 403 are 4, and the message says where the refused key came from. HTTP 408, 425, 429 and 5xx, and a secret, configuration or state file that cannot be read, are 2. `--help` of every command lists the codes.
- `--gateway-profile` together with a different address is an error.
- The API key is optional for every command. A gateway that needs one answers 401.
- `certificate verify` answers `confirmed` (exit code 0), `rejected` (1) or `unconfirmed` (3 when the transaction is not deep enough, 2 when it could not be found out). It takes `--network`, `--cardano-gateway`, `--blockfrost`, `--min-explorers`, `--threshold`, `--timeout` and `--deny-host` as `verify` does. A file that is not JSON is exit code 4, and JSON that is not a certificate is `rejected` with the first defect named.
- `certificate verify --json` prints `state`, `reason`, `rejection`, `items`, `network`, `confirmation_threshold`, `chain` and `stated_by_file`. `ok`, `anchor_to_confirm` and `anchoring_confirmed` are gone. What the explorers gave is under `chain`, and what the file says about itself is under `stated_by_file`.
- `certificate build` that reads the transaction takes the block time and the slot from its block. It writes nothing and ends with exit code 1 when `--leaves-list` is not a list the record commits to, when `--block-time` or `--slot` is not that of the block, and when `--confirmations` is more than the explorers give. With `--leaves-list` and `--block-time` it asks nobody. `anchor_source` in the outcome says whose word the anchor is, `chain` or `caller`.
- `verify --record` ends a clean check with `record_only` and exit code 3. It answered `valid` and 0, although no blockchain was asked. `--block-time`, `--slot` and `--confirmations` are shown as claims of the caller, and the explorer options are refused with it (exit code 4).
- `inbox decrypt` asks no service gateway, so it takes neither `--base-url` nor an API key. Its options, defaults and exit codes are those of `verify`: a passphrase or a key that opens nothing asked for is 2, a transaction that is not deep enough is 3. `--max-fetch-bytes` is 1 GiB here.
- `inbox sync` keeps one bookmark per identity and gateway. It saves a scan only when the scan was complete, reads the last 2160 blocks again each time, keeps matches that are not deep enough as `pending`, and removes the ones the feed no longer has. When another scan of the same feed got further meanwhile, its result stays, and `saved` in the outcome is `false`. An answer that cannot be right ends it with exit code 2. A bookmark of an earlier version is replaced by the next full scan.
- `inbox list` shows the matches of every gateway, each with its address. `num_confirmations` is the depth now and is `null` without `--refresh`, and the figure from the feed is `num_confirmations_at_first_seen`.
- `submit --record` checks the signatures of the record before the quote. One that no verifier accepts is refused (exit code 4), and one in an algorithm the CLI does not check is sent with a note. A record whose wallet signatures are bound to addresses of different networks is refused too: no transaction would make it valid.
- A seed, a key, a passphrase, an API key, the configuration file, a record and a signing envelope are read up to 1 MiB, and a certificate, a Merkle proof and the inbox bookmark up to 64 MiB, from a file and from standard input alike. A longer one is exit code 4. Content, ciphertexts and leaves-lists have no limit.
- A passphrase is used as it was given. The CLI trimmed it before the standard saw it, so a passphrase of more than 4096 bytes with whitespace around it was accepted here and refused by every other implementation. `seal` refuses a passphrase the standard does not accept with exit code 4 before it reads a file. It was 2.
- Standard input that is not UTF-8 is exit code 4 where text is read, as the same bytes in a file are. It was 2. A Merkle proof file that is not UTF-8 is 4 as well.
- An option that has no effect on a run is refused with exit code 4 before a file, a key or the network is touched: a seed option of `sign prepare` beside `--signer-pubkey`; the explorer options, `--min-explorers`, `--timeout`, `--deny-host` and the content options of a `certificate build` with `--leaves-list` and `--block-time`; `--hash-alg` of `submit --record` and of `sign` without `--hash`; `--chunk-bytes` of a `submit` that stores nothing; a seed option of `submit --record`; `--threshold` of `verify --record` without `--confirmations`; the storage gateways of a `certificate build` with `--leaves-list`; `--timeout` of `submit` without `--wait`; `--network` and the deny-host options of `inbox list` without `--refresh` and of `certificate verify --offline`; `--pretty` without `--json`.
- The line about a saved API key that is not sent to another address is a warning (`cardanowall: warning: …`). It was labelled a note.
- `verify --record` names no network: `network` is gone from its JSON and `Network:` from its text. When a wallet signature was held against the network of the run, the text says `Network used for signatures:` and the JSON carries `networkUsedForSignatures`.
- `inbox decrypt --item N` with an `N` beyond the items of the record is exit code 4, also for a record without items. When the record is `failed`, every error is printed, also one about an item that was not asked for.
- `certificate build` without `--leaves-list`, on a record with several Merkle commitments, takes the first one whose list holds the leaves it was asked about. It took the first commitment whatever it held.
- An unknown key in the configuration file is an error that names its full path. It was a warning.
- Only one option may read standard input. A second one is an error before anything is read.
- `seal` with several files asks for a price that counts each file on its own, as the gateway charges them. The price shown, and the one held against `--max-usd`, used to be too high when a gateway stores small files free of charge.
- Content that opens but is not the content the record names is `URI_INTEGRITY_MISMATCH`, exit code 1, wherever it is opened.
- A record whose passphrase parameters go beyond 2 GiB of memory, 16 passes or 8 lanes is refused before any memory is taken for it.
- `seal` writes its resume file before the first upload, once the price is agreed, and removes it after the outcome and the receipt are out. It used to write one only after a failure, so a killed run lost what it had paid for. The file is `<16 hex characters>.l309-seal-resume.jsonl` in the current directory, or where `--resume-state` says. When it cannot be written, nothing is uploaded (exit code 2), and a file that exists is never replaced (exit code 4).
- `seal --resume` does not continue a `*.l309-seal-resume.json` file of an earlier version (exit code 4). Seal those files anew.
- `seal --resume` keeps the price limit of the first run. `--max-usd` names another one for the continued run.
- `price_usd_micros` and `price:` in the outcome are what the publish cost: what storage was charged when the content arrived plus what the publish charged. They were the total of the quote, which holds a forecast of the storage. `submit` shows the price too. A receipt keeps the quote as the gateway gave it.
- An error that tells you to send a record again, or to continue a `seal`, names the gateway of the run (`--base-url`, `--gateway-profile`), also when it came from the environment or the default profile, and says that the API key must be one of the same account. A gateway recognises a record per account, so another account pays again.

### Added

- `--quote` prints the price of a publish and stops. Nothing is uploaded, published or written.
- `--yes` skips the question a terminal is asked.
- The exact bytes of a record are kept in `<16 hex characters>.l309-record.cbor` from before the publish request until the outcome is out. `seal` keeps its resume file instead, which gives the same bytes again. The file stays when the request got no answer that says yes or no (a dropped connection, a redirect, HTTP 408, 499 or 5xx), which is exit code 2, when the run is killed, also while it waits, and when the outcome could not be written. `submit --record <file>` sends the bytes again, and a record the gateway already took is not charged twice. A file of that name with other content is never replaced (exit code 4).
- `replayed` in the outcome and the receipt of `seal`.
- `--api-key-file` and `--api-key-stdin`.
- A warning when `--api-key` or `--blockfrost` is given on the command line, and when a configuration file with a key can be read by other users.
- A seal to a passphrase can be continued with `seal --resume`, and needs no passphrase for it. `--resume-state` is accepted with a passphrase.
- `seal --resume` shows which items are stored already, and two runs on one resume file at the same time are refused (exit code 4).
- `--min-explorers`, `--timeout` and `--max-total-fetch-bytes` for `verify`, `inbox decrypt` and `certificate build`. The first asks for several explorers that agree on the transaction and its block, the other two bound the whole run.
- `certificate verify --offline` checks the arithmetic alone and answers `math_only` with exit code 3, never 0.
- `inbox list --refresh` asks the explorers how deep each transaction is now.
- `authorship` in the outcome of `inbox decrypt`: who signed the record, or that nobody did.

### Fixed

- `verify` reads every transaction encoding the ledger accepts. A transaction carrying indefinite-length CBOR outside the record, which Plutus data and long lists commonly do, was reported as unreadable although its record was sound.
- `verify` accepts a record signature whose protected header is not in canonical form, as the standard requires.
- An upload is no longer cut off after 10 seconds, and a dropped connection no longer ends it.
- `seal --resume` publishes the same record bytes as the run it continues, so a publish that got through and only lost its answer is not followed by a second record. It counts what storage was already charged towards the price limit, and the price it shows and asks about is that of the whole publish. `--quote --json` names it as `price_usd_micros`, with `charged_usd_micros` beside it when something was charged already.
- `seal` notes the session of an upload in chunks in its resume file before the first chunk is sent, so `seal --resume` goes on with a large upload also after the run was killed. It could do so only when the run had ended with an error of its own.
- A publish that failed after its content was stored names the `ar://` address in the error.
- A file that changes between hashing and upload is refused, and nothing is stored. `submit --file` and `attest` read files of any size in bounded memory.
- `attest` and `seal` check that the receipt, the certificates, and the resume state can be written before the first request, so a paid publish is not left without them.
- A file that takes the place of an older one does so in one step, so an interrupted run leaves the old file as it was. A file that must be new gets its name once it is complete, except on a file system without hard links, where a killed run can leave a part of it.
- `attest --certificates-dir` proves each of several files with the same content at its own place in the tree. Every one of them used to get the certificate of the first.
- Two outputs of one run can no longer be the same file, and no output can be a file the run reads: `--receipt-out`, `--manifest-out`, `--resume-state`, the file given to `--resume`, a sealed file, the seed, passphrase and API key files, the configuration file, and the names a run gives to its certificates and its record file. An output cannot take the name of a directory that another output needs either. The same holds for `--out`, `--cbor-dir`, `--leaves-list` and `--file` of `certificate build`. Such a run ends with exit code 4 before the first request. Names that differ only in upper and lower case count as one file.
- `seal --resume` that gets hold of a resume file just as another run finishes it and removes it says so and ends (exit code 4). It used to go on with a file nobody could find again.
- `seal --resume --quote` changes nothing in the resume file. It used to cut off a half-written last line.
- Two `inbox sync` runs of one identity that end at the same moment both keep their result. The later one used to drop what the earlier one had found for another gateway.
- The help of `certificate build --cbor-dir` says that `<index>.cbor` is replaced. It said that files in the directory stay.
- `--quiet` leaves out the progress lines on stderr: what was written where, what is stored already, which check passed. Warnings, errors and every line about something that was not checked, not compared or left out are written as before. The option had no effect.
- `sign prepare` takes the seed from `CARDANOWALL_SEED` when no option names the signer. It asked for an option although its message named the variable. Beside `--signer-pubkey` the variable is not read.
- `certificate build` on a record without a Merkle commitment says that no certificate can name such a record. It advised `--leaves-list`, which cannot help.
- A file name, a pattern, an algorithm name and a line of a leaves file are shown in an error with their control and direction characters escaped, as text from a record is. Some messages of `submit`, `seal`, `attest`, `merkle` and `gateway` showed them as they were given.
- The guide shows `"dist/**/*"` where it showed `"dist/**"`, which selects no file; a recipient in its examples is `"$RECIPIENT"`, where it showed an address with a wrong checksum; and it says that a detached signer signs `sig_structure_hex` also with `--hashed`, that two seals of one file carry the same public content hashes, and that `--max-usd` stops a publish and cannot take back a storage charge.
- A reader that closes the pipe early, such as `head`, no longer crashes the command.
- The configuration example in the guide works: its top-level keys stood inside a table.
- Prices are shown exactly, with two to six decimals. `$0.004` was shown as `$0.00`.
- `items_count` in the outcome of `submit` is counted from the record that was sent. It was the number the gateway repeated.
- A record that failed for good is printed under `failed:`. It was printed under `ok:`.
- `inbox decrypt` without `--item` reports a passphrase item whose content is not what the record names (`URI_INTEGRITY_MISMATCH`, exit code 1), whose envelope or passphrase cannot be used (exit code 1), or whose ciphertext could not be fetched (exit code 2). It counted each of them as an item the passphrase does not open and could exit with 0.

## [0.12.0] - 2026-07-28

Built and tested against the `cardanowall` SDK 0.12.0.

### Changed

- Rebuilt against SDK 0.12.0, which adds streaming passphrase sealing and opening and moves the size estimator to explicit envelope shapes. The command surface, flags, and output are unchanged.

## [0.11.0] - 2026-07-06

Built and tested against the `cardanowall` SDK 0.11.0.

### Added

- Co-hashing across the publishing commands: `--hash-alg` is repeatable on `submit`, `attest`, `seal`, and `sign`, so one record can commit to the same content under more than one digest (for example SHA2-256 plus BLAKE2b-256). The JSON output reports a per-item hashes map keyed by algorithm rather than a single digest.
- Passphrase sealing and opening. `seal --passphrase` wraps every item's content-encryption key from an Argon2id-derived key instead of recipient keys, so anyone holding the passphrase can open the record; `verify` and `inbox` accept the same `--passphrase` to open a passphrase-sealed record. Recipient and passphrase modes are mutually exclusive per record.
- `verify` gains a local record mode: `--record <file|->` validates and verifies a pre-fetched record with no network call, `--network` selects the chain for tx-reference verification, and out-of-band content is supplied with `--ciphertext` / `--merkle-leaves`. `--max-fetch-bytes` caps how many bytes any URI fetch may pull.
- `submit` and `attest` accept a repeatable `--uri` to attach a plural fetch-set to a single-leaf record; `--supersedes` links a record to the transaction it supersedes on `seal` and on `submit --merkle`.
- `sign prepare` / `sign assemble` gain a `--hashed` mode: the signer receives the already-hashed COSE `Sig_structure` for a constrained CIP-8 signer that hashes out of band.
- `seal --resume` recovers a sealed publish that failed after its ciphertext uploads were paid for, re-using the completed upload receipts from the seal receipt instead of re-encrypting and re-paying storage. The resume path resolves its gateway from a trusted source and binds to the saved state tamper-evidently.

### Changed

- `inbox decrypt` handles a multi-recipient record gracefully: it opens the slot addressed to the caller and skips the rest instead of failing the whole record, surfaces the record signer, and accepts KEM-agnostic raw recipient keys. Its JSON/`--out` contract is stabilized.
- `merkle-verify` exit codes are aligned with the rest of the CLI (a verification failure and a usage error are distinct, scriptable codes).

### Fixed

- `attest` and `submit` JSON no longer mislabel digests: the per-item hashes map is keyed by the actual algorithm, so a co-hashed item's digests are never conflated.

## [0.10.0] - 2026-07-05

Built and tested against the `cardanowall` SDK 0.10.0.

### Added

- `seal` takes a repeatable `--file`: each file becomes one item of a single sealed record (shared recipients, one KEM). The seal receipt (`label-309-seal-receipt-v1`) gains a top-level `record_hex` and per-item entries; if a publish fails after the ciphertext uploads are paid for, both the human and JSON error output list every completed upload receipt so the work is not lost.
- `submit --json` includes `record_hex` (the exact published record bytes) in every mode; `submit --merkle` accepts the canonical leaves-list artifact from `merkle build --leaf-alg` and carries its `leaf_alg` into the record.
- `--deny-hosts-replace` (config `deny_hosts_replace`, env `CARDANOWALL_DENY_HOSTS_REPLACE`) replaces the built-in SSRF deny list entirely, for a private-network resolver such as an internal Arweave mirror.

### Changed

- `--deny-host` entries now APPEND to the built-in deny list instead of replacing it, so naming an extra host can never silently drop the loopback/metadata protection. In `verify` and `certificate`, which have no service gateway, the help states the real scope: the deny list guards egress to URLs derived from untrusted on-chain records.
- The `attest` leaves-list upload and `submit --file --store` content upload now send a deterministic idempotency key, so a crash-and-retry between the paid upload and the publish never re-pays storage.

## [0.9.1] - 2026-07-04

No crate API or CLI behavior changes — distribution only.

### Changed

- The container image (`ghcr.io/cardanowall/label-309-cli`) now ships `git` and `jq` in the runtime stage: `attest --commits` works inside the container (it shells out to git), and CI wrappers that run the image as their job environment can map the attest receipt onto job outputs with jq.
- Release assets (the five prebuilt binary archives and `SHA256SUMS`) now carry SLSA build-provenance attestations; verify a download with `gh attestation verify <file> --repo cardanowall/label-309-cli`.

## [0.9.0] - 2026-07-03

### Added

- `cardanowall attest` — one command that anchors a set of files (`--paths`, glob-expanded, byte-sorted, streamed hashing), a commit range (`--commits`, raw commit objects via git), or pre-hashed digests (`--leaf`) as a Label 309 record. One leaf publishes as a plain content-hash record; two or more publish as an RFC 9162 Merkle commitment with the leaves list on Arweave (`--publish full-tree`, the default) or as a root-only commitment (`--publish root`). Writes a deterministic `label-309-poe-manifest-v1` companion (`--anchor-manifest` appends its hash as the final leaf) and a `label-309-attest-receipt-v1` receipt, and emits per-leaf inclusion certificates after confirmation (`--certificates-dir`). Re-runs are safe by default: records are deterministic, so the gateway's content dedup replays the existing record without a second debit (an explicit `--idempotency-key` is also supported, with the strict same-body contract); waits for on-chain confirmation (`--wait confirmed`, exit code 3 on timeout with complete outputs); refuses to publish above a price cap (`--max-usd`, re-checked if the quote is refreshed); optional Ed25519 record signing with the existing seed flags.
- `cardanowall seal` — publish a sealed PoE from the command line: the plaintext is hashed and encrypted locally (it is never uploaded in the clear), the ciphertext goes to Arweave, and the record carries one envelope slot per recipient. Recipients are age-style strings (`--to`, repeatable): classical x25519 and hybrid post-quantum X-Wing are auto-detected from the address form, one KEM per record — mixing refuses rather than downgrading. `--to-self` derives the sender's own slot from the seed (hybrid by default); `--sign` optionally signs the record, keeping encryption and authorship independent. Recipient capacity is pre-checked against the record-size ceiling with exact per-KEM limits, and sealed receipts use `label-309-seal-receipt-v1`.
- `submit --record <file|->` — publish a pre-built canonical record byte-for-byte after local structural validation. This closes the air-gap loop (`sign prepare` → external signer → `sign assemble` → `submit --record`) and makes every record shape the standard allows publishable from the command line.
- `submit`: `--hash` is repeatable (multi-item records), `--store` uploads the plaintext content and publishes it as a public attachment (`uris`), `--supersedes` (also on `attest`) links the record to the transaction it supersedes, and `--wait submitted|confirmed` with `--timeout` plus `--idempotency-key` complete the publish flow.

### Fixed

- Quote sizes are computed from the actual record — exact for content-hash records, a tight upper bound for Merkle records — instead of hardcoded constants that under-quoted signed Merkle records and made the gateway reject them at publish time.
- Non-UTF-8 paths are refused with a clear error instead of being lossily collapsed; a glob can no longer drop such a file from the leaf set silently.

### Changed

- Tagged releases now attach prebuilt per-platform binaries with a `SHA256SUMS` manifest and publish a container image `ghcr.io/cardanowall/label-309-cli`. The `cardanowall` SDK dependency is pinned exactly to the coordinated release version.

## [0.8.0] - 2026-07-02

### Changed

- Version alignment with the coordinated 0.8.0 release; no functional changes to the command surface. The binary is rebuilt against the `cardanowall` SDK 0.8.0.

## [0.7.1] - 2026-06-18

### Fixed

- Track the `cardanowall` SDK 0.7.1: `verify` retrieves Arweave content through the `turbo-gateway.com` fast-finality gateway and follows the gateway's same-domain sandbox-subdomain redirects (SSRF-safe — same registrable domain only, deny-host re-checked on every hop, `https`-only, three-hop cap). The dead default gateways `ar-io.net` and `g8way.io` are removed.

## [0.7.0] - 2026-06-16

### Added

- `cardanowall certificate build|verify` — build a Label 309 inclusion certificate (locate each target leaf in an off-chain leaves-list, compute its RFC 9162 inclusion proof, and emit the JSON certificate plus the optional COSE CBOR proof) and verify one offline from its own bytes. Exit codes pair with the verdict (`0` verified, `1` inclusion-failed, `2` IO/usage, `4` malformed input).

### Changed

- Track the `cardanowall` SDK 0.7.0: client base URLs now carry the full versioned API root (the API version segment lives in the configured base URL, not in client code), and the removed server-side verify path leaves `verify` as a purely standalone, no-server-trust operation.

### Fixed

- `submit`: the `--json` outcome renders `status` as its canonical wire string.

## [0.6.0] - 2026-06-13

### Security

- Secret material (seeds, secret keys, passphrases) never appears in error messages, warnings, or `Debug` output: a failure reports only a length or byte offset, and supplying a secret through more than one source is now a hard error instead of a silent precedence choice.

## [0.5.0] - 2026-06-12

### Changed

- Version alignment with the coordinated 0.5.0 release; no functional changes.

## [0.4.0] - 2026-06-11

### Changed

- Track the `cardanowall` SDK 0.4.0, which finalizes the sealed-PoE construction and de-chunks record fields (breaking wire-format changes — records sealed by earlier releases do not decrypt or verify under 0.4.0, and vice versa) and reworks verification around a four-state verdict.
- **BREAKING (`verify`):** Exit codes pair with the verdict — `0` valid, `3` pending, `2` unverifiable, `1` failed — and the `--json` report uses the reworked schema (camelCase fields, positional `items`/`merkle` results, severity-tagged issues). A deny-host violation dominates the outcome.
- `--no-fetch` governs content fetches only: item URIs, sealed ciphertext, and Merkle leaves-lists are not fetched (those claims report as not checked), while the transaction metadata is still resolved and verified on-chain.
- Seed inputs accept both the checksummed `L309-SEED-1…` form and raw hex.

### Added

- A run-global recipient keyring for sealed records: repeatable `--secret-key` (bare hex), `--secret-key-file`, and `--secret-key-stdin`; every supplied key is tried against every sealed item.

## [0.3.0] - 2026-06-06

### Changed

- Track the `cardanowall` SDK 0.3.0, which implements the finalized sealed-PoE scheme-1 construction (a breaking wire-format change for sealed envelopes) and hardened recipient decryption. The command surface and flags are unchanged.

## [0.2.0] - 2026-06-04

### Changed

- Rebranded to **Label 309** (help text and documentation). The `cardanowall` binary name and command set are unchanged.

## [0.1.0] - 2026-06-02

### Added

- Initial public release of the Label 309 CLI (binary `cardanowall`).
