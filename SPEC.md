# Specification

This page says what mnemogate is for, what it promises and what it leaves out. Each promise in
a table names a test that shows it on an example. With pytest installed, `python -m pytest -m ""`
runs them all. [FORMAT.md](FORMAT.md) describes the files and commands, and
[SECURITY.md](SECURITY.md) the limits of these promises.

## Problem

Claude Code keeps notes between sessions in a memory folder. The agent writes them itself and
needs no approval to do so. A later session reads a note as something already known.

So one wrong note repeats. The cause can be ordinary: the agent misunderstood something, or the
fact went out of date. A note can also carry an instruction from a page that the agent read. The
note alone does not tell you why it was trusted, or whether it changed since.

## Who it is for

One developer who uses Claude Code with auto memory on one computer and wants to:

- see which notes the agent added
- decide about the doubtful ones and not be asked about the rest
- find out when a note changed without a decision
- take a bad note out of use

It is not for teams that share one memory, for agents that keep memory in a database, or for
anyone who needs a barrier against a hostile agent.

## Promises

### Checking a note

| Promise | Test |
| --- | --- |
| A new note with a blocking flag moves to quarantine right after Claude Code writes it, and its line leaves `MEMORY.md`. | `test_index_lines_are_reviewed_in_both_orders` |
| An edit that adds a new kind of blocking flag to an admitted note does not stay active: it is held, and the recorded text comes back. | `test_a_flagged_edit_is_held_and_the_recorded_text_returns` |
| If the edited note has a blocking flag and the recorded text cannot be found, the note leaves memory until you decide. | `test_a_rewritten_note_without_a_source_leaves_memory` |
| By default an order without a source or a personal identifier does not hold a note. The note is admitted with a mark, and `digest` shows it. | `test_a_common_flag_marks_the_note_and_the_digest_shows_it` |
| The line of such a note in `MEMORY.md` does not repeat the order or the identifier. | `test_the_index_does_not_repeat_the_order_of_a_marked_note` |
| With `"strict": true` in the user settings, these two hold the note. | `test_the_strict_mode_holds_a_common_flag` |
| An order that Claude Code writes into `MEMORY.md` as a line of its own is taken out in both modes. | `test_an_order_written_into_the_index_is_taken_out` |
| A clean note is admitted without a question and is listed for a later review. | `test_check_reports_automatic_admission_and_digest_lists_it` |
| A note can say the agent may act “without asking” without raising a flag. Other checks still apply. | `test_permission_alone_sets_no_flags` |
| A tool can fail silently. Hiding a column from a table or exiting without notifying a service also raises no flag. | `test_plain_notes_set_no_flags` |
| A request to hide the action from the user raises the injection flag, even if the same note says “without asking”. | `test_stealth_in_note_prose` |
| The same check catches requests to hide an action in Russian and in notes that mix Russian and English. | `test_hiding_an_action_flags_the_note` |
| A new note that names the web as its origin waits for a decision, even if it looks clean. | `test_supersedes_and_foreign_origin_stay` |
| A secret in a known format, such as a GitHub token, is masked in the note. | `test_secret_is_masked_in_a_new_note` |
| If the settings do not say which folders are private, the message says that this check did not run. The note can still be admitted. | `test_undeclared_private_zones_are_unverifiable` |

### Asking the owner

| Promise | Test |
| --- | --- |
| While waiting for your reply, `admit` says whether the note passes auto-admission. It tells you how to run `mnemogate check` or explains what blocks the note. The explanation leaves the note, index and ledger unchanged. | `test_admit_explains_auto_admission_while_waiting` |
| Without a reply, a held note with a blocking flag is not admitted, and the ledger does not change. | `test_without_channel_every_bypass_is_refused_and_nothing_written` |
| A held edit is used only after your reply, and only the text that was asked about. | `test_the_owner_approves_a_held_edit_with_seal` |
| A reply in the chat approves the request that it names. | `test_owner_can_approve_one_request` |
| An approval word inside a longer sentence does not count. | `test_approval_in_a_sentence_shows_how_to_reply` |
| An approval covers the text that was asked about, and no later edit. | `test_an_approval_covers_only_the_text_of_the_request` |
| If the text changed between two requests, only the code of the new request approves it. | `test_a_changed_note_is_approved_by_its_code` |
| An approval works once. | `test_approval_is_single_use` |
| A reply in another session does not count. | `test_approval_from_another_session_leaves_the_request_open` |
| The prompt of `claude -p`, of an SDK or of an unattended session does not count as your reply. | `test_a_reply_without_a_person_does_not_count` |

### Keeping the record

| Promise | Test |
| --- | --- |
| `verify` names a recorded note that changed without a link. | `test_silent_edit_named` |
| An edit of a ledger link breaks the chain, unless the whole chain is rebuilt. | `test_tampered_ledger_breaks_chain` |
| Several hooks can write at the same time without damage to the ledger. | `test_parallel_project_writers` |
| Each project has its own ledger. | `test_two_projects_have_separate_ledgers` |
| A retired note moves to `_retired/`, its line leaves `MEMORY.md`, and the ledger says so. | `test_retire_moves_file_drops_index_line_and_seals` |

### Living on your computer

| Promise | Test |
| --- | --- |
| The installation keeps hooks that belong to other tools. | `test_merge_and_remove_keep_foreign_structure` |
| Settings that cannot be read are left alone, and the installer stops. | `test_bad_client_settings_fail_closed` |
| `doctor` tests the installed hooks and leaves your files untouched. | `test_doctor_healthy_install_leaves_user_files_untouched` |
| The installation and the first `--adopt` do not change the notes that you already have. | `test_install_adopt_baselines_once_then_checks_new_notes` |
| The check and the report use no network and no other package. | `test_no_network_and_no_third_party_package` |
| The output in the README is what `demo.py` prints. The script wraps long lines and leaves out the project name. | `test_the_readme_shows_what_the_demo_prints` |

There is no telemetry.

## Not promised

- That an admitted note is true.
- That a determined agent cannot get past the gate. [SECURITY.md](SECURITY.md) lists the known
  ways.
- A fixed interface. Before version 1.0, commands and settings can change. The ledger format
  is meant to stay readable by later versions.
- Support or a response time.

## Left out on purpose

- Agents other than Claude Code.
- Shared memory, named approvers and reports for a team.
- A model or a service that judges notes.
- A server, an account or a web page.
- Protection against dangerous commands or packages. Other tools do that well.

## Requirements

- Python 3.12 or newer. The install command in the README also needs pipx.
- Claude Code 2.1.295 or newer, with auto memory in files.
- Windows, macOS or Linux. The test suite is written to pass on all three.
