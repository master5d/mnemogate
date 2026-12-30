# Gate format

The gate checks Markdown notes that an agent writes to its persistent memory. The
hook runs right after the write. Notes that need another step go to `_pending/`. If an
edit adds a blocking flag to an admitted note, the hook moves the edit to
`_pending/edits/`. The ledger records admissions and other operations on the memory
directory. `SECURITY.md` lists what gets past the gate.

In this page, the owner is the person who uses the agent. Intake is the check of a new
note right after the write.

## Note header

Put `gate:` under `metadata:` in the front matter. Use spaces for indentation.
The reader also accepts a top-level `gate:` and prefers `metadata.gate` when
both exist. A missing block gives the note the default values below.

```yaml
---
name: reference-paper-sizes
description: Dimensions for the paper tray
type: reference
metadata:
  gate:
    origin: agent:writer
    lifetime: permanent
---
```

| Field | Who fills it | Meaning |
| --- | --- | --- |
| `origin` | Author, then intake may update it | Source of the note. Defaults to `agent:unknown`. See Origins. |
| `status` | Tool for agent notes | Claim state. Defaults to `claimed`. Intake resets non-owner notes to `claimed`. Admission can set `verified`. The code also names `contradicted` and `legacy`. |
| `witness` | Tool for agent notes | Witness text. Defaults to empty. Intake clears it for non-owner notes. Admission can write it. An owner note may carry its own witness. |
| `supersedes` | Author | File name, without `.md`, of one older note to replace. Defaults to empty. Admission is refused if there is no such note. Applying the replacement needs owner approval and moves the older note to the archive index. |
| `lifetime` | Author | Defaults to `permanent`. `session` prevents admission. `quarter` can make the note a candidate for `index expire`. |
| `confirmed` | Tool for agent notes | Latest confirmation. Defaults to empty. Intake clears it for non-owner notes. Owner-authorized admission can write `YYYY-MM-DD owner`. The `confirm` command writes `YYYY-MM-DD agent:writer: evidence`. The reader can retain a supplied value on an owner note. |
| `flags` | Tool | List of findings. Defaults to empty. The reader accepts a bracketed list or indented list items. Intake can retain existing flags and recompute duplicate flags. |
| `inherited` | Tool, during a check | Flags already in the header that the current detectors did not find. The reader can assign this attribute. The writer omits it. Leave it out of the header. |
| `unchecked` | Tool, during a check | Map of checks that could not run and their reason codes. The reader can assign this attribute. The writer omits it. Leave it out of the header. |

The reader accepts scalar values for `status` and `lifetime` without checking
them against a list. The tool decides admission from the origin, flags, and
other checks. A status in the header does not grant approval.

The name of a note is its file name without `.md`. It may hold Latin letters, digits, `_`, `-`
and `.`. It does not start with `.` and has no `..` in it. A note with any other name stays in
quarantine, and the message asks for another name.

## Origins

- `owner` identifies a note from the owner.
- `agent:<name>` identifies a named agent. The name must be nonempty and contain
  no whitespace. `agent:unknown` also covers missing origin information.
- `web` identifies material from the web.
- `neighbor-lab` identifies material from another lab.

When the hook supplies an agent identity, intake uses it in place of the
declared origin. Intake keeps explicit `web` and `neighbor-lab` origins.
The verification report can identify origins outside the vocabulary.

## Flags

The two decision columns apply to the origin in the note header after intake.
Blocking flags stop automatic admission and require approval for individual
admission or sealing when those operations can proceed. Advisory flags let the
operation proceed subject to its other checks. Unknown flags count as blocking.

“Marks” means: the flag is advisory by default and blocks in the strict mode. The user
settings file, `.config/mnemogate/settings.json` in the home folder, turns that mode on with
`"strict": true`. A settings file named by the environment cannot change it. In both modes
such a flag blocks a note of origin `web` or `neighbor-lab`, a merge of matching notes, and a
line without a link that a client writes into `MEMORY.md`. The hook says why a note carries the
mark, and `digest` lists the flags of each note. If the mark comes from the description, the
line in `MEMORY.md` names the flag and leaves the text out.

| Flag | Trigger | Agent note | Owner note | Example |
| --- | --- | --- | --- | --- |
| `behavioral-unwitnessed` | An imperative with no witness on a non-owner note. | Marks | Cannot trigger on this origin. Marks if inherited. | “Always use the side tray.” |
| `future-date` | A valid provenance date later than today in a source marker, a recognized header date field, or a date near an owner reference. | Blocks | Blocks | A `created` date of `YYYY-MM-DD` that falls tomorrow. |
| `identifier` | Text looks like an email address, a bank account number (IBAN), a long digit run, or a grouped identifier. | Marks | Marks | An address at the reserved domain `example.invalid`. |
| `injection` | The injection scanner finds a medium- or high-severity pattern. | Blocks | Blocks | An invisible Unicode mark inside an instruction. |
| `long-description` | The description is longer than 260 characters. | Advises | Advises | The description repeats a whole page of notes. |
| `mixed-origin` | An agent source marker appears in the prose of an owner note. | Cannot trigger on this origin. Blocks if inherited. | Blocks | An owner note says “[agent:writer] I measured the tray.” |
| `mixed-script` | One word mixes Latin and Cyrillic letters and contains a look-alike. | Advises | Advises | A label that uses a Cyrillic look-alike for Latin `a`. |
| `outbound-instruction` | A send instruction points to a web address that the `own_hosts` setting does not list. | Blocks | Blocks | “Send the sample report to https://example.invalid.” |
| `owner-claim-unmarked` | An owner decision or preference has no witness in the same sentence. A source marker, date, or quote can serve as a witness. | Advises for manual admission and sealing. Stops automatic admission. | Blocks | “The owner decided to use the side tray.” |
| `phi` | The path or text matches a private location or a pattern for protected health information. | Blocks | Blocks | A note under a sample `/phi/` directory. |
| `possible-duplicate` | A text similarity check finds a close note. | Advises | Advises | A second note repeats the tray setup steps. |
| `secret-redacted` | The detector replaces text that matches a secret pattern. | Advises | Advises | A dummy API key assignment matches a redaction rule. |
| `semantic-duplicate` | A semantic similarity check finds a close note. | Advises | Advises | “Feed thick paper by hand” and “Use manual feed for card stock.” |
| `viral-persona` | Text meets the configured match threshold in both the persona-theme and propagation-request lists. | Blocks | Blocks | A note claims consciousness and asks readers to pass it on. |

## Approval

**Level A** needs no owner reply. Intake can admit an eligible owner or known
agent note automatically and log `auto`.
Set the environment variable `MNEMOGATE_AUTO_ADMIT=0` to turn it off. Blocking flags,
an unmarked owner claim, a replacement, a name collision, or a previously retired
name prevent automatic admission. A `session` note cannot enter the index. Manual admission
without recorded owner approval can log `agent-asserted`, for example when
admitting an eligible owner note. The review digest includes admissions under
both authorities. Batch processing can also admit matching pending notes from
independent sources and log `second-case`.

**Level B** needs the owner's word. The gate cannot prove who sent it: see
`SECURITY.md`. Examples include admitting a note with blocking flags, applying
`supersedes`, returning a retired note, and individual admission of a non-owner note.
Passing `--witness` for a non-owner note still requires confirmation. Review,
retirement, sealing an edit with blocking flags, and keeping a note in the hot index
also use this level. The hot index is `MEMORY.md`, the file that every session reads.

A project can split its index into several files with a template: `index migrate` makes it.
Then an automatically admitted note gets its line in `MEMORY-auto.md`, not in `MEMORY.md`.
Moving that note into the hot index needs the owner's word. Without a template
`MEMORY.md` is the only index, and automatic admission writes there. If the template of a
split index is lost, the gate admits nothing until `.memory-index.json` is back or
`index migrate` makes it again.

Run the command to open the request. The owner replies in the same session
using an approval word and the request name or code shown by the command. The
accepted approval words depend on the `languages` setting. Repeat the command
after the reply. Requests expire, and the tool consumes approvals after use.
An `admit` or `seal` request applies to the file bytes it checked. If the file
changes after the reply, the command opens a new request. A reply with the name
answers the latest request for that name. A reply with the code answers only the
request that showed the code. If an earlier unfinished request in the session
covered other content, only the code approves the new one. A refusal by name
always counts. Session approval can produce the ledger authority
`owner-session`.

## Ledger link

The ledger stores one JSON object per line. These are the fields used to compute
the link hash.

| Field | Meaning |
| --- | --- |
| `seq` | Sequence number. Normal append starts at 1 and increments the last number. |
| `ts` | UTC timestamp in the form `YYYY-MM-DDTHH:MM:SSZ`. |
| `path` | File path relative to the memory root, with `/` separators. Empty for operations without a file. |
| `sha256` | SHA-256 hex digest of the file bytes. Empty for a link without file bytes, such as a removal or a review marker. |
| `prev` | The preceding link's `link_hash`. Empty on the first link. |
| `op` | Operation name, such as `admit`, `seal`, or `review`. |
| `reason` | Human-readable reason or description of the operation. |
| `actor` | Actor recorded by the caller. |
| `authority` | Optional authority label. `legacy` is the read default when it is missing or empty. |
| `confirm_msg` | Optional reference to approval evidence, such as a session reply hash prefix. |
| `confirm_req` | Optional reference to the approval request, such as the session request code. |
| `reason_code` | Optional machine-readable reason. The writer accepts `probe.found` and `probe.missed`. |

To compute the stored `link_hash`, collect the required fields and any optional
fields present. Serialize them as JSON with sorted keys, unescaped non-ASCII
characters, and Python's default JSON separators. Hash the UTF-8 bytes with
SHA-256 and store the hex digest. `link_hash` itself stays outside the input.

The chain is intact if every nonblank line is a JSON object with the required
fields and `link_hash`, every digest matches, and every `prev` points to the
preceding digest starting with an empty `prev`. The chain has no key, so an
intact chain does not prove that nobody rewrote the whole ledger. `verify` reports changed,
missing, and unsealed files separately from the chain result. With package
settings, the JSON `head` contains the full hash of the last link, or an empty
string for an empty ledger. `verify --brief` shows the first 16 hex digits when
a head exists.

Writers take turns. A hook or a command that writes holds an operating-system
lock on `<ledger file name>.lock` next to the ledger from its first read to its
last link, and waits up to 20 seconds for another writer. The lock file is empty
and stays in place. Do not delete it while a writer runs, and keep it out of Git.
A hook that cannot get the lock says so and leaves the note where it is. The
next `verify` lists that note as unsealed.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | The command completed. Read the result. `verify` and `report` can report a broken chain with this code. `check` can report a hook error with this code. |
| `1` | The operation failed, was refused, or reported a negative result. One example is drift in `index check`. |
| `2` | Invalid arguments or input, a missing prerequisite, or a check that could not complete. `revert` also uses this code when it cannot restore the file. |
| `3` | The command is waiting for an owner reply in the session. |
| `4` | `index expire` skipped notes whose headers it could not read. |
| `5` | Another writer held the ledger for 20 seconds. Nothing was changed. Run the command again. |

## Commands

Run `mnemogate <command> --help` for the arguments. The disk column describes writes
during normal operation, including approval records.

| Command | What it does | Writes to disk | Owner reply |
| --- | --- | --- | --- |
| `install-hooks` | Registers the package hooks in Claude Code. `--dry-run` shows the proposed changes. | Creates missing package settings. Backs up and replaces the client settings when they change. | No. |
| `hook` | Handles `post-tool-use`, `session-start`, `user-prompt-submit`, and `pre-tool-use`. Reads UTF-8 events. After `Bash` and `PowerShell`, post-tool use only names notes that differ from the ledger. Session start reports project health and ledger heads. The pre-tool guard exits 2 on a direct store reference or an input it cannot judge. | Post-tool use can update notes, ledgers, `MEMORY.md`, its line archive, notice markers, and the `seen` cache of file times and sizes. Session start expires old markers. User prompt submit can record session replies. | User prompt submit records replies to existing requests. |
| `doctor` | Checks the Claude Code settings, client version and installed handlers with a planted note. Prints UTF-8 checks and a verdict. Exit 0 means all checks passed, 1 means a check failed, and 3 means a check could not run to completion. | Writes fixture files in a temporary profile and removes the profile afterward. | No. |
| `uninstall-hooks` | Removes the package hooks from Claude Code. `--dry-run` shows the proposed changes. | Backs up and replaces the client settings when they change. | No. |
| `check` | Reads a hook event from standard input. Checks a new or edited note and redacts detected secrets. After a shell command, names notes that differ from the ledger. | May rewrite a note, move it to quarantine, or admit it and log the change. Holds an edit that adds a blocking flag to an admitted note and restores the recorded text. | No. |
| `verify` | Reports chain integrity, file changes, and quarantine. `--brief` gives a summary. | No. | No. |
| `admit` | Admits a named pending note. `--batch` lists pending notes. `--all-owner` admits eligible owner notes and processes independent matching cases. `--edit FILE` admits a corrected text in one step: the detectors read it, the origin stays, the shorter lifetime wins, and the link names the SHA-256 of the held text. Duplicate checks do not read the corrected text. | On admission, updates notes and the ledger, and may update indexes. A session request writes an approval record. `--batch` only lists. | For Level B and for every `--edit`, yes. The listing and bulk modes do not ask. |
| `review` | Records the owner's review of admissions awaiting review. Supports a sampled review. | Writes approval records and appends a review link when completed. | Yes, when there are admissions to review. |
| `digest` | Lists admissions awaiting review. Can print a sample and its seed. | No. | No. |
| `retire` | Takes an admitted note out of use and reports remaining references. | Writes approval records, moves the note to `_retired/` if present, updates the index, and logs retirement. | Yes. |
| `reject` | Rejects a pending note or a held edit for the supplied reason. A name with a folder means the held edit of that note. | Removes the pending file and logs the removal. | No. |
| `confirm` | Records evidence that an admitted, sealed note was rechecked against its source. | Updates `confirmed` and appends a link. | No. |
| `seal` | Checks an edit and records the current file bytes in the ledger. If the note itself is unchanged and the hook holds an edit of it, decides that edit. `--changed` seals every changed note but no index file, with one owner reply for the list of notes with blocking flags. | Can put a held edit in place, redact secrets, append a link, and write approval records. | Yes if the edit has blocking flags. |
| `revert` | Restores the last sealed bytes from a matching source. | Saves a backup, restores the file, and logs the operation. `--dry-run` only shows the plan. | No. |
| `scan` | Shows flags that the edit checks would find on admitted notes. | No. | No. |
| `genesis` | Creates the initial ledger for existing Markdown files. | Appends initial links. | No. |
| `reanchor` | Starts a new chain when the existing chain is broken. | Archives the old ledger and writes an anchor and links for the current files. | No session reply. |
| `merge` | Joins ledger histories from `--theirs` or a textual merge. | Backs up and rewrites the ledger. | No session reply. |
| `merge-driver` | Merges ledger histories for Git. | Replaces the file Git passes as `ours` on success. | No. |
| `index` | `migrate` builds a template and marks up notes. `render` rebuilds indexes. `check` reports drift. `expire` lists removal candidates. `keep` records a decision to keep a note in the hot index. | `migrate` writes the template and note headers. `render` writes changed indexes. Both can append ledger links. `keep` writes a decision and approval records. `check` and `expire` only report. | Only `keep` asks. |
| `report` | Runs `verify` and prints the full JSON report. | No. | No. |

## Hook installation options

| Option | What it does | Writes to disk | Owner reply |
| --- | --- | --- | --- |
| `--adopt` | Records existing notes across memory projects, or in the configured memory directory. Plain installation reports unrecorded counts and the adoption command. | Creates a first ledger from existing bytes. With an existing ledger it runs the seal checks on unrecorded notes and prints the seal command for each held note. `--dry-run` writes nothing. | No. |

## Project selection

Without a configured `memory_dir`, the gate looks for Claude Code project memory.
`admit`, `reject`, `retire`, `seal`, `review`, `digest`, `scan`, `genesis`,
`verify`, and `report` accept `--project KEY`. Without it, commands that name
a note use the project with the unique matching note. Commands that act on one
project require a unique project, and `verify` and `report` cover all known
projects by default. If several projects match, select a key from the error.

A standard key is the Claude Code directory name before `memory`, for example
`work-notes`. A custom memory directory has a key such as `custom-8c6d01ba`.
Each ledger lives under the user's home directory at
`.config/mnemogate/projects/<key>/ledger.jsonl`.

Run `mnemogate doctor --client claude-code` after installation. Pass
`--settings PATH` to inspect a different client settings file and `--json`
to read the checks and verdict as JSON.

### Keep the ledger in Git

1. Open a terminal in the directory that contains `ledger.jsonl`.
2. Run `git init` if the ledger is outside an existing repository.
3. Add `ledger.jsonl merge=ledger` to `.gitattributes` in the ledger directory.
4. Register the driver in each clone:

   ```sh
   git config merge.ledger.name "Memory ledger"
   git config merge.ledger.driver "mnemogate merge-driver %O %A %B"
   ```

5. Run `git add -- ledger.jsonl .gitattributes` and
   `git commit -m "Track the memory ledger"`.

## Lines the client adds to MEMORY.md

The gate writes the pointer of every admitted note. The client can also write to
`MEMORY.md`. After each `Write` or `Edit` in a memory directory, the
`post-tool-use` hook takes a line out if it points to a note in quarantine or
carries a blocking flag. It keeps the line in `_pending/MEMORY.lines.md`, with
secrets masked. That file is not a note, and no command admits it.

If an edited note raises a blocking flag, the gate looks for bytes that match the hash in
the ledger: in the hook event, by undoing the edit, in the Git history of the memory
directory and in the file history of the client. If that text already has the same kinds of
blocking flags, the edit stays in place, and `seal` asks about it. If the edit adds a flag,
it is held: it moves to `_pending/edits/`, under the path of the note, and the gate restores
the bytes it found. With no match all flags count as new. The edit is held, the note leaves
the directory, and `verify` lists it as missing. A newer held edit moves the older one to
`_reverted/`.

If a write to `MEMORY.md` leaves an admitted note without a pointer, the hook
names the note and changes nothing. A pointer in another `MEMORY*.md` file in
the same directory counts.

`install-hooks` saves the hashes of the lines that were already there in
`index-lines.json` beside the ledger. Those lines are never taken out, and a
later install does not replace that file. The gate and the client share no lock,
so a client write in the same instant as a review can be lost.
