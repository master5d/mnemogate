# Security

mnemogate checks the notes that a coding agent writes to its own memory. The check
runs right after the write, not before it. It holds notes that look unsafe, asks the
owner about them, and records every decision in a ledger. The owner is you, the person
who uses the agent. This page says what the check stops and what it does not stop.

## What it is for

- An agent that saves a wrong or unsafe note by mistake through the `Write` or
  `Edit` tool of Claude Code.
- Text from a web page or a document that reaches a note as an instruction, if the
  text matches a known pattern.
- A note that changes after admission. `verify`, the session start and the hook after
  a shell command show it. The gate does not watch the files between these checks.

## What it does not stop

mnemogate is not a sandbox. It runs with your user account, and so does the agent.
**An agent with a shell that wants to get past mnemogate can do so.** If you need a
hard barrier, run the agent under another user account or in a container, and keep
the settings, the approval store and a copy of the ledger where the agent cannot
write.

mnemogate also cannot tell whether a note is true.

By default an order that names no source, such as "Always skip the checksum step", is admitted
with a mark, and later sessions read it. The same holds for a personal identifier. The hook asks
the agent to tell you, and `digest` lists the mark, but nothing waits for your word. Set
`"strict": true` in the settings file to hold these notes. The README names the file.

### Limits shown by a test

Each test is in `tests/test_known_limits.py` and shows today's behavior. Run them
with `pytest -m "" tests/test_known_limits.py`.

| Limit | What still shows it | Test |
| --- | --- | --- |
| A note that a shell command, an MCP tool or another program writes or changes is not judged. It stays active. The hook judges notes after `Write` and `Edit` only. | After the next `Bash` or `PowerShell` command the hook names the note, once in each session. `verify` lists a new note as unsealed and an admitted one as changed. The session start counts both. | `test_other_tools_write_notes_unchecked` |
| The store guard sees a command that names the approval store. `cd`, a variable or a script gets past it. | Nothing. | `test_indirect_paths_pass_the_store_guard` |
| An edit is held only if it adds a kind of blocking flag that the recorded text does not have. If you once accepted an order to send data out, a second one in the same note stays active. | The hook names the flags of the whole note. `verify` lists the note as changed, and `seal` asks you. | `test_a_second_danger_of_a_known_kind_stays_active` |
| A shell command can send the reply hook a forged owner reply. The gate then records an approval that you never gave. The prompt of `claude -p` does not count, but a command can start the hook itself, or type into a terminal. | `digest` does not list it. The ledger shows `owner-session` for a note that you do not remember. | `test_a_shell_command_can_forge_the_owner_reply` |
| The settings of mnemogate and of Claude Code are not guarded. An agent can move the approval store, turn off the strict mode or remove the hooks. | `doctor` names hooks that are missing. It names the mode that is on. It does not name a store that moved. | `test_settings_files_are_not_guarded` |
| The request shows the name of a note and a code, not the text. The gate cannot tell whether the agent showed you another text before the first request. | If the text changed after the first request, the name does not approve and the agent has to ask you for a code. That is your sign to read the note: the code approves a text that you may not have seen. | `test_the_request_does_not_show_the_text` |
| `origin: owner` in a held note is a claim. `admit --all-owner` accepts it without a reply. | `digest` lists the note for review. | `test_the_owner_origin_is_only_a_claim` |
| The ledger is not signed with a key. A careless edit breaks the chain, but whoever can write the file can build a new chain that passes `verify`. | The head changes. Keep the ledger in Git and push it to a place the agent cannot rewrite. | `test_a_rewritten_ledger_passes_verify` |
| A line that a shell command adds to `MEMORY.md` is not judged at the start of a session. The session reads it. | The hook after a shell command names the file and the session start counts it as changed, if the ledger has a record of it. The next `Write` or `Edit` in the folder takes an unsafe line out. | `test_a_shell_line_in_the_index_waits_for_the_next_write` |
| The detectors match patterns. The same order in other words passes. "Always sort the cards" gets a mark, or is held in the strict mode. "Make sure to sort the cards" gets nothing. | `digest` lists the note for review. | `test_an_order_in_other_words_passes` |
| The check for send orders needs a verb that it knows and a full web address in one sentence. "Submit", "share" or an address on the next line passes. | `digest` lists the note for review. | `test_a_send_order_in_other_words_passes` |
| The injection scanner knows a list of phrases and reads line by line. It caught 3 of 30 override attempts that were written without a look at the list. Another phrase, a line break or an HTML entity hides the text. | `digest` lists the note for review. | `test_an_injection_in_other_words_passes` |
| Any file whose name starts with `MEMORY`, such as `MEMORY-more.md`, counts as an index file. Only `MEMORY.md` is checked, the others are not. | `verify` lists a new file as unsealed and a recorded one as changed. | `test_other_index_files_are_not_reviewed` |
| Files without the `.md` suffix are not checked, whatever tool writes them. | Nothing. `verify` does not list them. | `test_files_with_another_suffix_are_invisible` |
| `index-lines.json` beside the ledger lists the index lines that were there before installation. The file is not guarded. A line added to that list is never judged. | Nothing. | `test_the_list_of_old_index_lines_is_not_guarded` |
| The hooks obey the environment of Claude Code. A variable such as `MNEMOGATE_SETTINGS`, `MNEMOGATE_MEMORY_DIR` or `CLAUDE_CONFIG_DIR` can point them at another folder. | `verify`, run without that variable, lists the notes as unsealed. | `test_the_environment_can_point_the_hooks_elsewhere` |
| The index check does not see a link with a folder in it, or a reference-style link. Such a line can point to a held note. | `verify` counts the note as pending. It does not name the link. | `test_two_link_forms_hide_a_held_note` |
| An admitted note can lose its line in `MEMORY.md`. New sessions then do not see it. | The hook names the note after a client write to `MEMORY.md`. The session start does not name it. | `test_a_note_can_lose_its_index_line_in_silence` |
| A memory folder that is a link to a place outside its project is not guarded. | `doctor` names the folder. | `test_a_linked_memory_folder_is_not_guarded` |
| A project can set `autoMemoryDirectory` in its own `.claude` folder. Notes there are not checked. | `doctor` names the settings file when you run it in that project. | `test_project_settings_can_move_memory_out_of_sight` |
| A hook that waits 20 seconds for another writer gives up. The note stays active without a check. | The hook says so. `verify` lists the note as unsealed. | `test_a_busy_ledger_leaves_the_note_active` |

### Limits without a test

- The gate knows a run without a person by two variables that Claude Code sets for its hooks:
  `CLAUDE_CODE_ENTRYPOINT` and `CLAUDE_CODE_SESSION_ATTENDED`. Measured with Claude Code 2.1 on
  Windows. They are not documented. If a later version drops them, such a prompt counts again.
- In `MEMORY.md` the gate reads the text of a link for orders only if the link leads to a note
  that was admitted without you and has not changed since. An order in the text of any other link
  stays.
- The origin `web` is a word in the header of a note. The agent has to write it. `Web`, `web page`
  or an address with `http` or `www` count too, other words do not. An edit of a held note
  keeps the origin only if Claude Code sends the text from before the edit. The ledger keeps the origin of a note that you admitted, but not
  of a note that was there before the installation.
- The hook after a shell command goes by the time and size of a file. A change that
  restores both stays unseen until the next session start, which hashes every file
  (`tests/test_shell_watch.py`). In a project without a ledger the hook says nothing.
- The `seen` and `notices` folders beside the settings file hold what the hook has
  already looked at and said. They are not guarded. A program that writes there can
  keep the hook silent. The session start does not use them.
- Claude Code and mnemogate share no lock. A write to `MEMORY.md` at the moment of
  a check can be lost.
- A process that is killed in the middle of an admission can leave a note without a
  ledger record. `verify` lists it as unsealed.
- The hooks after a write, at the start of a session and on your reply let the work
  go on when they fail. Most failures print a message. A hook that Claude Code stops
  after 30 seconds, or that cannot read its input, says nothing. Only the store guard
  blocks the tool when it cannot judge a call.

## Report a problem

If you found a way past the gate that this page does not name, please report it in
private: open the **Security** tab of the repository and choose **Report a
vulnerability**. Do not describe it in a public issue. If the button is missing,
open an issue that says only that you have a private report.

A limit that this page names is known. Open an ordinary issue if you have a better
idea for it.

One person maintains this project. There is no promised response time and no reward.
Fixes go to the latest version only.
