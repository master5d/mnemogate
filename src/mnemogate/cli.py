"""Command line. Gate writes to memory and review admitted records.

check    — PostToolUse Write|Edit: quarantine new memory records; Bash|PowerShell: name unrecorded changes
verify   — SessionStart: check the chain, unlinked edits, missing records, quarantine, and index size
admit    — admit records (--all-owner | <name> | --batch). Overrides need owner approval in session.
review   — mark agent-asserted and auto admissions reviewed after owner approval in session
digest   — list automatic admissions to review
retire   — retire an admitted record after owner approval in session
reject   — reject a record with a reason
confirm  — check the primary source and record confirmed "<date> agent:<name>: <evidence>"
probe    — check whether recall finds a record using the owner's words
seal     — scan and link an edit. Blocking flags require owner approval in session (exit 3).
scan     — show the flags that seal would produce for admitted records, without writing
revert   — restore bytes from the last ledger link. The source (--from, memory Git history, or
           harness file history) must match SHA-256. Back up the edit in <memory>/_reverted/*.bak.
           Restoring admitted bytes needs no owner approval.
dupes    — show pairs above the bge-m3 cosine threshold. ack/unack require owner approval.
genesis  — seal the initial memory state
reanchor — repair a broken chain. Archive the old ledger and start at an anchor. Give --reason.
merge    — merge two ledger branches or a text-merged ledger
merge-driver — Git merge driver for the ledger
report   — print the full verify report as JSON
"""
import argparse
import hashlib
import json
import os
import shlex
import sys
import tempfile
import time
from contextlib import nullcontext
from importlib.util import find_spec
from pathlib import Path

from . import edits, index as _index, ledger, passport, quarantine, revert, session_ok
from .names import COMMAND, NAME
from .settings import SettingsError, publish_new

# The harness silently cuts the index at 200 lines. Warn well before that.
INDEX_WARN_LINES = 120
# The review request cannot collide with an entry name because it has no type prefix.
REVIEW_REQUEST = "review"
_OPTIONAL = ("dupes", "freshness", "passkey", "probe")
_PROJECT_COMMANDS = {"admit", "reject", "retire", "seal", "review", "digest", "scan", "genesis", "verify", "report"}


def __getattr__(name: str):
    """Expose optional modules as lazy attributes. Commands load them through quarantine.optional_module."""
    if name in _OPTIONAL:
        try:
            return quarantine.optional_module(name)
        except quarantine.OptionalMissing as exc:
            raise AttributeError(str(exc)) from exc
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def _file_from_event(raw: str):
    try:
        payload = json.loads(raw or "{}")
    except json.JSONDecodeError:
        return None
    ti = payload.get("tool_input") or {}
    return ti.get("file_path") or ti.get("path")


def _shell_event(raw: str) -> bool:
    try:
        payload = json.loads(raw or "{}")
    except json.JSONDecodeError:
        return False
    return isinstance(payload, dict) and payload.get("tool_name") in ("Bash", "PowerShell")


def _hook_agent(raw: str):
    try:
        payload = json.loads(raw or "{}")
    except json.JSONDecodeError:
        return None
    return payload.get("agent_type") or payload.get("agent_id") or None


def _emit(message: str, event=None) -> None:
    """Emit one JSON line on stdout so the harness sees the message on a successful hook exit."""
    print(json.dumps({
        "systemMessage": message,
        "hookSpecificOutput": {"hookEventName": event if event == "PostToolUseFailure" else "PostToolUse",
                               "additionalContext": message},
    }, ensure_ascii=False))


def _read_stdin() -> str:
    """Decode hook input as UTF-8 bytes. Locale decoding can corrupt a path and silently skip quarantine."""
    buf = getattr(sys.stdin, "buffer", None)
    if buf is None:                       # A StringIO substitute already contains text.
        return sys.stdin.read()
    return buf.read().decode("utf-8-sig", errors="replace")


def cmd_check(args) -> int:
    try:
        raw = _read_stdin()
        if _shell_event(raw):
            from . import claude_code

            claude_code.after_shell(json.loads(raw))
            return 0
        path = _file_from_event(raw)
        if not path or not os.path.exists(path):
            return 0
        if _project_mode(args):
            from . import projects

            root = projects.root_of(path)
            if root is not None:
                _set_project(args, root, projects.ledger_of(root))
                path = str(Path(path).resolve())
        if Path(path).suffix.lower() != ".md":
            return 0
        if not Path(path).resolve().is_relative_to(ledger._root(args.root).resolve()):
            return 0
        from . import claude_code

        if Path(path).name.startswith("MEMORY"):
            claude_code.remember_write(path)
            return 0
        semantic = quarantine.semantic_before_lock(path, args.root, args.ledger)
        with ledger.exclusive(args.ledger):
            message = _check_write(path, args.root, args.ledger, _hook_agent(raw), semantic=semantic,
                                   change=edits.change_of(json.loads(raw)))
            if os.path.exists(path):
                claude_code.remember_write(path)
        if message:
            _emit(message)
    except Exception as exc:  # Keep the session running if the hook fails.
        _emit(f"{NAME}: check failed ({type(exc).__name__}: {exc})")
    return 0


def _shell_path(path):
    """Quote a path for the shell that the reader most likely has: cmd and PowerShell both take double quotes."""
    return f'"{path}"' if os.name == "nt" else shlex.quote(path)


def _project_option(key):
    if key is None:
        return ""
    separator = "=" if key.startswith("-") else " "
    return f" --project{separator}{shlex.quote(key)}"


def _full_set() -> bool:
    """Tell whether every optional part belongs to this installation. The package ships none of them."""
    return ledger._paths._S.sources.get("ledger") == "lab"


def _reports_part(part) -> bool:
    """Report a check that did not run only if its part belongs to this installation."""
    if part == "passkey" and session_ok._PORTABLE_DISABLED:
        return False
    return _full_set() or quarantine.optional_installed(part)


def _check_write(path, root, ledger_path, agent, *, key=None, semantic=None, change=None) -> str:
    """Check one write and return the message for the harness, or an empty string."""
    r = quarantine.intake(path, root=root, ledger_path=ledger_path, hook_agent=agent, semantic=semantic,
                          change=change)
    name = os.path.basename(r["dest"])
    project = _project_option(key)
    seal_name = r.get("rel", name)
    admit_name = os.path.splitext(seal_name)[0]
    if key is not None:
        admit_name, seal_name = shlex.quote(admit_name), shlex.quote(seal_name)
    report_dupes = _reports_part("dupes")
    flags = ", ".join(r["flags"])
    tail = f", flags: {flags}" if flags else ""
    auto = r.get("auto")
    dup = ""
    if r.get("duplicates"):
        near = ", ".join(f"{n} ({s})" for n, s in r["duplicates"])
        dup = (f" SIMILAR RECORD: {near} — check whether it makes the same point. Link to it with [[…]], add to it, "
               f"or replace it with supersedes after owner approval.")
    elif r.get("dup_error") and report_dupes:
        dup = f" {r['dup_error']}."
    if r.get("semantic"):
        near = ", ".join(f"{n} (cos={c})" for n, c in r["semantic"])
        dup += (f" SIMILAR TO {near} — does it make the same point? The owner decides whether to link with [[…]], "
                f"add to it, or replace it with supersedes.")
    elif r.get("sem_error") and report_dupes:
        dup += f" {r['sem_error']}."
    gaps = ", ".join(f"{check} ({code})" for check, code in sorted(r.get("unchecked", {}).items()))
    if gaps:
        dup += f" NOT CHECKED: {gaps}."
    hint = quarantine.flag_hints(r["flags"])
    hint = f" Fix guidance: {hint.rstrip('.')}." if hint else ""
    if not (auto and auto.get("admitted")):  # Fix hints only apply while the record is pending.
        hint += quarantine.inherited_hint(r.get("inherited"))
    if auto and auto.get("admitted"):
        if mark := quarantine.marks(r["flags"]):
            tail += f". It carries a mark: {mark}. Tell the user"
        find = (f" Test recall with {COMMAND} probe {os.path.splitext(name)[0]} --query «the owner's words»."
                if quarantine.optional_installed("probe") else "")
        return (f"{NAME}: record {name} was admitted automatically (authority auto){tail}. Review with {COMMAND} "
              f"digest{project}." + find + hint + dup)
    elif r["action"] == "quarantined":
        reason = f" Auto-admission: {auto['reason']}." if auto and auto.get("reason") else ""
        return (f"{NAME}: record {name} is in quarantine and was NOT indexed{tail}.{reason}{hint} "
              f"Do not add it to MEMORY.md. To admit it, run {COMMAND} admit {admit_name}{project}." + dup)
    elif r["action"] == "checked" and auto and auto.get("reason"):
        return (f"{NAME}: flags {flags} on {name}. Auto-admission: {auto['reason']}.{hint}" + dup)
    elif r["action"] == "held":
        state = ("The recorded text is back: read the note again before the next edit." if r["restored"] else
                 "The recorded text was not found, so the note is out of memory until this is decided.")
        return (f"{NAME}: the edit to admitted record {name} was NOT kept, new blocking flags: {', '.join(r['new'])}. "
                f"{state} The edit waits in {edits.FOLDER}. To ask the owner to accept it, run "
                f"{COMMAND} seal {seal_name} --reason \"…\"{project}. To drop it, run "
                f"{COMMAND} reject {admit_name} --reason \"…\"{project}.{hint}" + dup)
    elif r["action"] == "edited":
        if mark := quarantine.marks(set(r["flags"]) - set(r["blocking"])):
            tail += f". It carries a mark: {mark}. Tell the user"
        return (f"{NAME}: edit to admitted record {name}{tail}{'.' if mark else ' —'} {'Next' if mark else 'next'} run "
              f"{COMMAND} seal {seal_name} --reason \"…\"{project}.{hint}" + dup)
    elif r["action"] == "checked" and (flags or dup):
        return (f"{NAME}: flags {flags} on {name}.{hint}" + dup)
    elif r["action"] == "skipped" and r.get("reason"):
        return (f"{NAME}: {r['reason']} — {name}, record unchanged")
    return ""


def _origins_outside_vocabulary(origins: dict[str, str]) -> dict[str, str]:
    """Find unknown origins in the mapping already collected by ledger.verify."""
    return {name: origin[:60] for name, origin in sorted(origins.items())
            if not quarantine.origin_in_vocabulary(origin)}


def _forget_brief(args) -> str:
    try:
        fg = _index.forget_summary(root=args.root, ledger_path=args.ledger)
    except Exception as exc:
        return f" · expiration and confirmation age: NOT CHECKED ({type(exc).__name__}: {exc})"
    summary = ""
    task = _index._paths.OPENS_TASK
    if fg["gold_state"] == "off":
        if _full_set():  # Elsewhere the source is a setting that nobody asked for.
            summary += " · expiration: not checked (no record-open event source configured)"
    elif fg["gold_state"] == "missing":
        summary += f" · expiration candidates: not counted (record-open gold data missing{f' — task {task}' if task else ''})"
    elif fg["count"]:
        summary += f" · expiration candidates {fg['count']} ({NAME} index expire)"
    if fg["gold_state"] == "stale":
        summary += f" · record-open gold data {fg['gold_age_days']} days" + (f" (is task {task} running?)" if task else "")
    if fg["stale_confirmed"]:
        summary += f" · confirmations older than {_index.CONFIRM_STALE_DAYS} days {len(fg['stale_confirmed'])}"
    if fg.get("unparsed"):
        summary += f" · unparsed records {len(fg['unparsed'])} ({', '.join(fg['unparsed'])})"
        if fg["count"]:
            # Keep the hint actionable: expire names skipped records on stderr and returns 4.
            summary += " — index expire will skip them and return 4"
    return summary


def cmd_verify(args, *, key=None, reports=None) -> int:
    try:
        r = ledger.verify(root=args.root, ledger_path=args.ledger)
        if (key is not None or getattr(args, "project", None)) and not Path(args.root).is_dir():
            r["root_missing"] = True
        r["origin_outside_vocabulary"] = _origins_outside_vocabulary(r.pop("origins"))
        # Keep source checks opt-in so session startup stays fast.
        r["freshness"] = None
        if not _full_set():
            r["head"] = _ledger_head(ledger._read(args.ledger))
        if getattr(args, "freshness", False):
            freshness = None
            try:
                freshness = quarantine.optional_module("freshness")
                r["freshness"] = freshness.check(args.root or str(ledger._root()), ledger._read(args.ledger))
            except Exception as exc:  # advisory checks must leave verify usable
                reason = f"{type(exc).__name__}: {exc}"
                r["freshness"] = freshness._empty(reason) if freshness else {"checked": False, "reason": reason}
        if getattr(args, "brief", False):
            chain = "ok" if r["chain_ok"] else "BROKEN"
            warn = f" · index {r['index_lines']} lines (>{INDEX_WARN_LINES})" if r["index_lines"] > INDEX_WARN_LINES else ""
            bad = f" · malformed lines {r['bad_lines']}" if r.get("bad_lines") else ""
            anchor = f" · anchor {r['anchor']}" if r.get("anchor") else ""
            a = r["asserted"]
            since = f"since review {a['last_review'][:10]}" if a["last_review"] else "no review yet"
            asserted = f" · to review {a['count']} (auto {a['auto']}; {since})"
            if not quarantine.auto_enabled():
                asserted += f" · auto-admission disabled by {quarantine.AUTO_ENV}"
            longd = f" · long descriptions {r['long_descriptions']}" if r.get("long_descriptions") else ""
            if r["origin_outside_vocabulary"]:
                longd += f" · unknown origins {len(r['origin_outside_vocabulary'])}"
            ck = _index.check(root=args.root)
            unparsed = {**ck.get("unparsed_headers", {}), **r.get("unparsed_headers", {})}
            if unparsed:
                # Name records the check could not parse so a partial check never looks clean.
                longd += " · " + "; ".join(f"{name}: cannot parse front matter: {cls}"
                                           for name, cls in sorted(unparsed.items()))
            longd += _forget_brief(args)
            if r.get("dangling"):
                longd += f" · dangling links to retired records {sum(len(v) for v in r['dangling'].values())} ({NAME} report)"
            rc = r.get("recall") or {}
            if not _reports_part("probe"):
                pass
            elif not quarantine.optional_installed("probe"):
                longd += f" · recall: not checked (module {NAME}.probe is not installed)"
            elif rc.get("unprobed") or rc.get("missed"):
                longd += (f" · no recall probe {len(rc.get('unprobed', []))}"
                          f" · missed by recall {len(rc.get('missed', []))} ({NAME} probe <name> --query «…»)")
            sp = _semantic_summary(args.root, getattr(args, "acks", None))
            if sp["pairs"] or sp["acked"]:
                longd += (f" · similar pairs {len(sp['pairs'])} (acknowledged {sp['acked']}; bge-m3 cos≥{sp.get('cos', '?')}; "
                          f"{NAME} dupes)")
            elif sp["error"] and _reports_part("dupes"):
                longd += f" · semantic duplicates not checked: {sp['error']}"
            if ck["template"] is not None and ck["drift_total"]:
                longd += f" · INDEX DRIFT {ck['drift_total']} lines ({NAME} index check)"
            if ck["orphans_total"]:
                longd += f" · OUTSIDE INDEX {ck['orphans_total']} records ({NAME} index check)"
            fr = r["freshness"]
            details = []
            if fr is None:
                pass
            elif fr["checked"]:
                # Check significant references only. Report edits that touch the record's anchor tokens.
                # Use Git to distinguish moved, deleted, and unknown sources.
                longd += (f" · source changed: {len(fr['changed'])} (review needed)"
                          f" · off-topic changes: {len(fr.get('off_topic', []))}"
                          f" · hot source, not checked: {len(fr.get('hot', []))}"
                          f" · source moved: {len(fr.get('moved', []))} · deleted: {len(fr.get('deleted', []))}"
                          f" · missing (unknown to Git): {len(fr.get('unknown', []))}"
                          f" · untracked: {len(fr.get('untracked', []))}"
                          f" · no record date: {len(fr.get('undated', []))}")
                details = [_freshness_line(hit) for hit in fr["changed"]]
            else:
                longd += f" · freshness: NOT CHECKED ({fr['reason']})"
            prefix = f"{key}: " if key is not None else ""
            missing_root = " · memory directory missing" if r.get("root_missing") else ""
            summary = (f"{prefix}{NAME}: chain {chain} · changed without a link {len(r['changed'])} · "
                       f"missing records {len(r['missing'])} · unsealed {len(r['unsealed'])} · "
                       f"quarantine {r['pending']['total']} (stale {r['pending']['stale']})"
                       f"{asserted}{longd}{anchor}{warn}{bad}{missing_root}")
            if r.get("head"):
                summary += f" · head {r['head'][:16]}"
            if key is not None:
                summary = " · ".join([summary, *(line.strip() for line in details)])
                details = []
            print(summary)
            for line in details:
                print(line)
        elif reports is not None:
            reports[key] = r
        else:
            print(json.dumps(r, ensure_ascii=False, indent=2))
    except Exception as exc:
        error = f"{NAME}: verify failed ({type(exc).__name__}: {exc})"
        if key is None:
            print(error)
        else:
            print(f"{key}: {error}", file=sys.stderr)
            if reports is not None:
                reports[key] = {"error": error}
        return 2
    return 0


def _freshness_line(hit: dict) -> str:
    """Show the matched tokens, their locations and commits, and the record's anchor tokens."""
    where = f"{hit['path']}:{hit['line']}" if hit.get("line") is not None else hit["path"]
    cfg = hit.get("config_key")
    if cfg and cfg.get("verdict"):
        return f"  review needed: {hit['record']} → {where}: {cfg['verdict']}"
    topic = hit.get("topic") or {}
    seen, why = set(), []
    for m in topic.get("matched", []):
        if m["token"].casefold() in seen:
            continue
        seen.add(m["token"].casefold())
        why.append(f"`{m['token']}` ({m['where']} {m['sha'][:7]} «{m['subject'][:60]}»)")
    anchors = ", ".join(f"`{a}`" for a in topic.get("anchors", [])) or "—"
    return f"  review needed: {hit['record']} → {where}: matched {'; '.join(why) or '—'}; anchor tokens: {anchors}"


def _semantic_summary(root, ack_path=None) -> dict:
    """Return similar pairs, the acknowledged count, the threshold, and any reason the check did not run."""
    try:
        dupes = quarantine.optional_module("dupes")
        if not dupes.semantic_enabled():
            return {"pairs": [], "acked": 0, "error": f"disabled by {dupes.SEM_ENV}"}
        shown, hidden = dupes.split_acked(dupes.corpus_pairs(root), dupes.ack_state(ack_path)["pairs"])
        return {"pairs": shown, "acked": len(hidden), "error": "", "cos": dupes.SEM_COS}
    except Exception as exc:  # noqa: BLE001 — Advisory check. Keep the failure reason visible.
        return {"pairs": [], "acked": 0, "error": f"{type(exc).__name__}: {exc}"}


def cmd_dupes(args) -> int:
    """List similar live pairs without writing. Acknowledged pairs are hidden and counted.

    ack/unack need owner approval in session. acked lists acknowledged pairs.
    Exit 0 means checked, 2 means unchecked or invalid, 3 means pending, and 1 means denied."""
    dupes = quarantine.optional_module("dupes")
    if args.action in dupes.ACK_OPS:
        return _dupes_ack(args)
    st = dupes.ack_state(getattr(args, "acks", None))
    unowned = f" · without owner approval {st['unowned']} (excluded)" if st["unowned"] else ""
    if args.action == "acked":
        for (a, b), row in sorted(st["pairs"].items()):
            print(f"{row.get('ts', '')[:10]}  {a} ~ {b} — {row.get('reason', '')} ({row.get('authority', '')})")
        print(f"{NAME} dupes acked: acknowledged pairs {len(st['pairs'])}{unowned}; to undo, run {COMMAND} dupes unack "
              f"<a> <b> --reason «…» (requires owner approval)")
        return 0
    thr = args.threshold if args.threshold is not None else dupes.SEM_COS
    if not dupes.semantic_enabled():
        print(f"{NAME} dupes: semantic duplicate check disabled by {dupes.SEM_ENV}")
        return 2
    try:
        pairs = dupes.corpus_pairs(args.root, threshold=thr)
    except Exception as exc:  # noqa: BLE001
        print(f"{NAME} dupes: not counted ({type(exc).__name__}: {exc})")
        return 2
    shown, hidden = dupes.split_acked(pairs, st["pairs"])
    for a, b, c in shown:
        print(f"{c:.3f}  {a}  ~  {b}")
    print(f"{NAME} dupes: pairs with cos ≥ {thr} — {len(shown)} · acknowledged {len(hidden)} (hidden; see {COMMAND} dupes "
          f"acked){unowned} (threshold: {dupes.SEM_NOTE}); the owner decides whether the records are duplicates. Options: "
          f"link, add to a record, use supersedes, or run dupes ack <a> <b> --reason «…»")
    return 0


def _dupes_ack(args) -> int:
    """Acknowledge a pair as distinct facts or undo that acknowledgement with owner approval.

    Exit 3 opens a session request. The approval binds the reason. The log is append-only."""
    dupes = quarantine.optional_module("dupes")
    op = args.action
    if len(args.names) != 2:
        print(f"dupes {op}: give two record names")
        return 2
    a, b = dupes.pair_key(*args.names)
    if a == b or not (quarantine._valid_name(a) and quarantine._valid_name(b)):
        print(f"dupes {op}: invalid pair: {a} ~ {b}")
        return 2
    reason = " ".join((args.reason or "").split())
    if not reason:
        print(f"dupes {op}: give --reason «why the facts differ»")
        return 2
    acks = getattr(args, "acks", None)
    acked = dupes.ack_state(acks)["pairs"]
    if op == "ack":
        root = quarantine._root(args.root)
        missing = [n for n in (a, b) if not (root / f"{n}.md").exists()]
        if missing:
            print(f"dupes ack: no admitted record {', '.join(missing)}")
            return 2
        if (a, b) in acked:
            print(f"dupes ack: pair {a} ~ {b} already acknowledged on {acked[(a, b)].get('ts', '')[:10]} — nothing written")
            return 0
    elif (a, b) not in acked:
        print(f"dupes unack: pair {a} ~ {b} has no acknowledgement to undo")
        return 0
    req = f"{op}:{a}+{b}"
    sess = {}
    bind = hashlib.sha256(reason.encode("utf-8")).hexdigest()
    c = _session_confirmer(sess)({"action": f"dupes-{op}", "name": req, "bind": bind})
    if sess.get("pending"):
        what = "acknowledge distinct facts for" if op == "ack" else "undo acknowledgement for"
        print(f"dupes {op}: {what} {a} ~ {b} — reason: {reason}\n"
              f"Awaiting owner approval in session: {_reply_hint(sess, req)}; "
              f"after the reply, run dupes {op} {a} {b} with the same --reason")
        return 3
    if not c["ok"]:
        print(f"Refused. Owner approval: {c['reason']}")
        return 1
    row = dupes.append_ack(op, a, b, reason, args.actor, ack_path=acks,
                           extra={"authority": c["authority"], "confirm_msg": c["confirm_msg"],
                                  "confirm_req": c["confirm_req"]})
    session_ok.consume(req, sess["used"])
    done = "acknowledged as distinct facts" if op == "ack" else "acknowledgement removed"
    print(f"dupes {op}: pair {a} ~ {b} {done} ({row['authority']}, {row['ts'][:10]})")
    return 0


def cmd_admit(args) -> int:
    edited = None
    if getattr(args, "edit", None) is not None:
        if not args.name or args.batch or args.all_owner or args.witness or getattr(args, "passkey", None):
            print("admit --edit: give one name, without --batch, --all-owner, --witness or --passkey", file=sys.stderr)
            return 2
        try:
            edited = Path(args.edit).read_bytes()
        except OSError as exc:
            print(f"admit --edit: could not read the corrected text ({type(exc).__name__}): {args.edit}", file=sys.stderr)
            return 2
    if args.batch:
        rows = quarantine.batch(root=args.root)
        print("quarantine is empty" if not rows else "\n".join(
            f"{r['name']} · {r['origin']} · {','.join(r['flags']) or 'no flags'} · {r['description'][:100]}"
            + (f" · {r['note']}" if r.get("note") else "")
            for r in rows))
        return 0
    if args.all_owner:
        waiting = []
        got = quarantine.admit_all_owner(root=args.root, ledger_path=args.ledger, waiting=waiting)
        second = quarantine.collapse_second_case(root=args.root, ledger_path=args.ledger)
        print(f"admitted owner records (agent-asserted): {len(got)}" + (f" ({', '.join(got)})" if got else "")
              + f" · collapsed as second cases: {len(second)}" + (f" ({', '.join(second)})" if second else "")
              + (f" · awaiting owner approval (admit <name>): {', '.join(waiting)}" if waiting else ""))
        return 0
    if not args.name:
        print("admit: give a name, --all-owner, or --batch", file=sys.stderr)
        return 2
    if getattr(args, "passkey", None):
        return _admit_passkey(args)
    if not quarantine._valid_name(args.name):
        print(f"admit: invalid name: {args.name}", file=sys.stderr)
        return 2
    # A witness is caller-supplied text and cannot establish owner authority.
    owner_word = not bool(args.witness)
    witness = args.witness or f"{time.strftime('%Y-%m-%d')} owner"
    # Level B requires approval in session. Accept --session for compatibility.
    sess = {}
    confirmer = _session_confirmer(sess, getattr(args, "project_key", None))
    r = quarantine.admit(args.name, root=args.root, ledger_path=args.ledger,
                          witness=witness, owner_word=owner_word, confirm=confirmer, edited=edited)
    if r["admitted"] and sess.get("used"):
        session_ok.consume(args.name, sess["used"])
    if not r["admitted"] and sess.get("pending"):
        key = getattr(args, "project_key", None)
        print(f"Awaiting owner approval in session: {_reply_hint(sess, args.name)}; "
              f"after the reply, run admit {args.name} --session{_project_option(key)}"
              + (f" --edit {_shell_path(args.edit)}" if edited is not None else ""))
        if r.get("reasons"):
            print(f"The reply allows: {'; '.join(r['reasons'])}")
        reason = ("Corrected text requires owner approval" if edited is not None else
                  quarantine.auto_admit_reason(args.name, args.root, args.ledger))
        if reason is None:
            print("This note passes auto-admission. Run mnemogate check with the write event for this pending note on standard input.")
        else:
            print("Auto-admission: " + " ".join(reason.splitlines()))
        if edited is not None:
            print(f"Show the owner the corrected text first. Its flags: {', '.join(r.get('flags', [])) or 'none'}")
            if quarantine.optional_installed("dupes"):
                print("NOT CHECKED: whether another note already says what the corrected text says")
        return 3
    print(f"Admitted: {args.name} ({r.get('authority', '')})" if r["admitted"] else f"Refused: {r['reason']}")
    return 0 if r["admitted"] else 1


def _admit_passkey(args) -> int:
    """Verify the owner signature against the quarantined text before admission.
    A missing, invalid, expired, or replayed signature fails closed with exit 1."""
    if args.witness:
        print("admit --passkey: omit --witness. The owner signature supplies the proof.", file=sys.stderr)
        return 2
    if not quarantine._valid_name(args.name):
        print(f"admit: invalid name: {args.name}", file=sys.stderr)
        return 2
    src = quarantine._root(args.root) / "_pending" / f"{args.name}.md"
    try:
        passkey = quarantine.optional_module("passkey")
    except quarantine.OptionalMissing as exc:
        print(f"Refused: owner signature: {exc}")
        return 1
    try:
        text = src.read_text(encoding="utf-8", errors="replace")
        assertion = json.loads(Path(args.passkey).read_text(encoding="utf-8"))
        proof = passkey.verify(assertion, args.name, text)
    except FileNotFoundError as exc:
        print(f"Refused. File missing ({exc.filename})")
        return 1
    except (ValueError, OSError, RecursionError) as exc:  # PasskeyError derives from ValueError.
        print(f"Refused: owner signature: {exc}")
        return 1
    def confirmer(_summary):
        return {"ok": True, "authority": "owner-pult", "confirm_req": proof["nonce"][:16],
                "confirm_msg": f"passkey {proof['fp']}", "reason": ""}
    r = quarantine.admit(args.name, root=args.root, ledger_path=args.ledger, witness="", owner_word=True,
                         confirm=confirmer, authority="owner-pult")
    if r["admitted"]:
        try:
            passkey.consume(proof, args.name)
        except (passkey.PasskeyError, OSError) as exc:
            print(f"Admitted. Could not consume the signature: {exc} "
                  "— do not repeat admit --passkey. Check the ledger.", file=sys.stderr)
            return 1
    print(f"Admitted: {args.name} ({r.get('authority', '')}, passkey {proof['fp']})" if r["admitted"]
          else f"Refused: {r['reason']}")
    return 0 if r["admitted"] else 1


def cmd_passkey(args) -> int:
    """Enroll with owner approval in session or list pinned keys with fingerprint, origin, and time."""
    passkey = quarantine.optional_module("passkey")
    if args.action == "list":
        try:
            rows, bad_lines = passkey.pinned_for_list()
        except passkey.PasskeyError as exc:
            print(f"passkey list: {exc}", file=sys.stderr)
            return 1
        for row in rows.values():
            stamp = time.strftime("%Y-%m-%d %H:%M", time.localtime(row["ts"]))
            print(f"{row['fp']} · {passkey.ALGS[row['alg']]} · {row['origin']} · {stamp}")
        if bad_lines:
            for n in bad_lines:
                print(f"passkey list: store is corrupt: {passkey.PASSKEYS}:{n}", file=sys.stderr)
            print(f"malformed lines {len(bad_lines)}")
            return 1
        if not rows:
            print("no pinned keys")
        return 0
    if not args.file:
        print("passkey enroll: give the console registration file", file=sys.stderr)
        return 2
    try:
        reg = json.loads(Path(args.file).read_text(encoding="utf-8"))
        sess = {}
        r = passkey.enroll(reg, confirm=_session_confirmer(sess))
    except (ValueError, OSError, RecursionError) as exc:
        print(f"Refused: {exc}")
        return 1
    if r["pinned"]:
        if sess.get("used"):
            session_ok.consume(r["name"], sess["used"])
        print(f"passkey {r['fp']} pinned" + (f" ({r['reason']})" if r["reason"] else ""))
        return 0
    if sess.get("pending"):
        print(f"Awaiting owner approval in session: {_reply_hint(sess, r['name'])} — compare fingerprint "
              f"{r['fp']} with the one on the console. After the reply, run passkey enroll with the same file")
        return 3
    print(f"Refused: {r['reason']}")
    return 1


SAMPLE_RUBRIC = ("1) Is the content correct? Check the primary source or the code.",
                 "2) Is the record needed? Check for duplicates and information already available in the repository or Git history.",
                 "3) Is the origin correct? Check origin and the [owner …]/[agent:…] markers.")


def cmd_digest(args) -> int:
    a = ledger.asserted_since_review(ledger._read(args.ledger))
    since = a["last_review"][:10] if a["last_review"] else "the start"
    sample, seed = getattr(args, "sample", None), getattr(args, "seed", None)
    as_json = getattr(args, "json", False)
    rels = a["names"]
    if sample:
        # Print the seed so review can identify and reproduce the sample.
        if seed is None:
            seed = int.from_bytes(os.urandom(3), "big") % 1_000_000
        rels = ledger.sample_names(rels, sample, seed)
    if not as_json:
        header = f"To review: {a['count']} since {since}"
        if sample:
            header += f" · sample {len(rels)} of {a['count']}, seed {seed}"
        print(header)
    rows = []
    root = quarantine._root(args.root)
    for rel in rels:
        name = rel[:-3] if rel.lower().endswith(".md") else rel
        p = root / rel
        retired = not p.exists()
        summary, flags = "", []
        if not retired:
            text = p.read_text(encoding="utf-8")
            fields = quarantine._pp.flat_fields(text)
            summary = f"{fields.get('type', 'reference')} — {fields.get('description', '')}"
            # The header keeps the flags of the admission. An edit can add an order later.
            pp = quarantine._pp.parse(text)[0]
            flags = sorted(set(pp.flags) | set(quarantine._common_flags(text, pp)))
        if as_json:
            rows.append({"name": name, "summary": summary, "retired": retired, "flags": flags})
        else:
            print(f"- {name} — {'(retired)' if retired else summary}{' · flags: ' + ', '.join(flags) if flags else ''}")
    if as_json:
        print(json.dumps({"total": a["count"], "sample": len(rels) if sample else None,
                          "seed": seed if sample else None, "rubric": SAMPLE_RUBRIC if sample else [],
                          "rows": rows}))
        return 0
    if sample:
        print("Apply this rubric to each sampled record:")
        for q in SAMPLE_RUBRIC:
            print(f"  {q}")
        print(f'For an error, run {COMMAND} retire <name> --reason "…"; then mark the sample reviewed with '
              f'{COMMAND} review --sample {sample} --seed {seed} [--errors <name,name>]')
    else:
        print(f'To retire a record, run {COMMAND} retire <name> --reason "…"; to mark records reviewed, run {COMMAND} review')
    return 0


def cmd_retire(args) -> int:
    if not quarantine._valid_name(args.name):
        print(f"retire: invalid name: {args.name}")
        return 2
    root = quarantine._root(args.root)
    if not quarantine._ledger._read(args.ledger):
        print(f"retire: no ledger links. Run {COMMAND} genesis to record existing notes.", file=sys.stderr)
        return 2
    missing_file = not quarantine.note_path(root, args.name).exists()
    if missing_file and not any(
        sha and "/" not in rel and rel.lower().endswith(".md") and Path(rel).stem == args.name
        for rel, sha in ledger._state(ledger._read(args.ledger)).items()
    ):
        print(f"retire: no such admitted record: {args.name}")
        return 2
    sess = {}
    c = _session_confirmer(sess, getattr(args, "project_key", None))({"action": "retire", "name": args.name})
    if sess.get("pending"):
        print(f"Awaiting owner approval in session: {_reply_hint(sess, args.name)}; "
              f"after the reply, run retire {args.name} --reason \"…\"")
        return 3
    if not c["ok"]:
        print(f"Refused. Owner approval: {c['reason']}")
        return 1
    r = quarantine.retire(args.name, args.reason, root=args.root, ledger_path=args.ledger,
                          extra={"authority": c["authority"], "confirm_msg": c["confirm_msg"],
                                 "confirm_req": c["confirm_req"]})
    if sess.get("used"):
        session_ok.consume(args.name, sess["used"])
    if not r["retired"]:
        print(f"retire: {r['reason']}")
        return 2
    print(f"Retired: {args.name}{' (file missing, retire link written without an archive)' if r.get('file_missing') else ''} "
          f"(readmission under this name requires owner approval)")
    if r.get("dangling"):
        print(f"dangling links to {args.name}: {', '.join(r['dangling'])} — ask the authors to fix them "
              f"(run seal after editing an admitted record)")
    return 0


def _reply_hint(state: dict, name: str) -> str:
    """Say which reply approves the open request."""
    word = session_ok.approval_word()
    if state["code_only"]:
        return (f"«{word} {state['code']}» (only the code counts: an earlier request for {name} covered another text "
                "or reason. Show the owner the current one)")
    return f"«{word} {name}» (or code {state['code']})"


def _session_confirmer(state: dict, project: str | None = None):
    """Read level B approval. Only the session hook writes owner replies.
    Without a reply, open a request and let the command return 3.
    summary["bind"] ties approval to the text or reason the owner saw.
    A project key keeps an approval from reaching a note with the same name in another project."""
    def ask(summary):
        name = summary.get("name", "")
        bind = summary.get("bind")
        if project:
            bind = f"{project}\n{bind or ''}"
            print(f"Project: {project}")
        c = session_ok.check(name, bind=bind)
        if c["ok"] is True:
            state["used"] = c["code"]
            return {"ok": True, "authority": "owner-session", "confirm_req": c["code"],
                    "confirm_msg": (c["prompt_sha256"] or "")[:16], "reason": ""}
        req = session_ok.open_request(name, bind=bind)
        if c["ok"] is False:
            # A denial closes this code. A new request still needs the owner's approval.
            state.update(pending=True, refused=True, code=req["code"], code_only=req.get("code_only", False))
            return {"ok": False, "reason": f"owner denied code {c['code']}; opened new request {req['code']}"}
        state.update(pending=True, code=req["code"], code_only=req.get("code_only", False))
        return {"ok": False, "reason": f"awaiting owner approval in session (code {req['code']})"}
    return ask


def cmd_review(args) -> int:
    """Mark admissions reviewed. Only an owner-approved link resets the verify count.
    Retire sample errors before asking the owner. Store the sample in the hashed reason field."""
    sample, seed = getattr(args, "sample", None), getattr(args, "seed", None)
    errors = [x.strip() for x in (getattr(args, "errors", "") or "").split(",") if x.strip()]
    if errors and not sample:
        print("review: --errors needs --sample. Only sampled errors count.")
        return 2
    if sample is not None and (sample <= 0 or seed is None):
        print("review: give --sample N with N > 0 and --seed S from digest --sample")
        return 2
    entries = ledger._read(args.ledger)
    if errors:
        retired = ledger.retired_names(entries)
        alive = [e for e in errors if e not in retired]
        if alive:
            print(f"review: sample errors still active: {', '.join(alive)} — first run "
                  f'{COMMAND} retire <name> --reason "…", then review')
            return 2
    a = ledger.asserted_since_review(entries)
    if not a["count"]:
        print("review: no agent-asserted admissions since the last review. Nothing to mark.")
        return 0
    names = [n[:-3] if n.lower().endswith(".md") else n for n in a["names"]]
    shown = ", ".join(names[:15]) + (f" … and {len(names) - 15} more" if len(names) > 15 else "")
    head = "review: "
    if sample:
        errs = f" ({', '.join(errors)})" if errors else ""
        head = f"review: sample {sample} (seed {seed}, errors {len(errors)}{errs}); "
    sess = {}
    c = _session_confirmer(sess, getattr(args, "project_key", None))({"action": "review", "name": REVIEW_REQUEST})
    if sess.get("pending"):
        print(f"Agent-asserted admissions: {a['count']} ({shown})\n"
              f"Awaiting owner approval in session: {_reply_hint(sess, REVIEW_REQUEST)}; "
              f"after the reply, run review")
        return 3
    if not c["ok"]:
        print(f"Refused. Owner approval: {c['reason']}")
        return 1
    e = ledger.mark("review", f"{head}reviewed agent-asserted admissions {a['count']} ({shown})",
                    "owner", ledger_path=args.ledger,
                    extra={"authority": c["authority"], "confirm_msg": c["confirm_msg"],
                           "confirm_req": c["confirm_req"]})
    session_ok.consume(REVIEW_REQUEST, sess["used"])
    print(f"review: link {e['seq']}, marked {a['count']}")
    if errors:
        print(f"review: sample errors {len(errors)}/{sample} — if errors are frequent, "
              f"review the full queue with digest")
    return 0


def cmd_reject(args) -> int:
    try:
        r = quarantine.reject(args.name, args.reason, root=args.root, ledger_path=args.ledger)
    except ValueError as exc:
        print(f"reject: {exc}", file=sys.stderr)
        return 2
    if not r["removed"]:
        print("nothing to reject")
        return 0
    print(f"Rejected: {args.name}")
    return 0


def cmd_confirm(args) -> int:
    try:
        r = quarantine.confirm(args.name, args.evidence, actor=args.actor, root=args.root, ledger_path=args.ledger)
    except ValueError as exc:
        print(f"confirm: {exc}")
        return 2
    if not r["confirmed"]:
        print(f"confirm: {r['reason']}")
        return 1
    print(f"Confirmed: {args.name} — {r['value']}")
    return 0


def cmd_probe(args) -> int:
    """Return 0 if found, 1 if missed, or 2 if the probe could not run."""
    probe = quarantine.optional_module("probe")
    k = probe.K if args.k is None else args.k
    try:
        r = probe.probe(args.name, query=args.query, root=args.root, ledger_path=args.ledger, k=k)
    except ValueError as exc:
        print(f"probe: {exc}")
        return 2
    if r["found"] is None:
        print(f"probe: {r['reason']}")
        return 2
    weak = "" if r["source"] == "owner-words" else (
        f" · query taken from the record's {r['source']} field. This is a weak probe. Use the owner's words with --query «…»")
    print(f"probe: {args.name} {r['reason']}{weak}")
    return 0 if r["found"] else 1


def cmd_seal(args) -> int:
    # seal can refuse explicitly with one stdout line and exit 2.
    # Blocking flags require owner approval. Advisory flags are printed and the edit is linked.
    changed = getattr(args, "changed", False)
    if changed == (args.path is not None):
        print("seal: name one note, or use --changed for every changed note")
        return 2
    if changed:
        return _seal_changed(args)
    sess = {}
    try:
        r = quarantine.seal_edit(args.path, args.reason, actor=args.actor, root=args.root, ledger_path=args.ledger,
                                 confirm=_session_confirmer(sess, getattr(args, "project_key", None)))
    except ValueError as exc:
        print(f"seal: {exc}")
        return 2
    hint = quarantine.flag_hints(r["flags"])
    hint = f" Fix guidance: {hint.rstrip('.')}." if hint else ""
    if not r["sealed"]:
        if sess.get("pending"):
            refused = f" ({r['reason']})" if sess.get("refused") else ""
            print(f"seal: {r['rel']} NOT sealed — blocking flags {', '.join(r['blocking'])}{refused}.{hint}\n"
                  f"Awaiting owner approval in session: {_reply_hint(sess, r['name'])}; after the reply, "
                  f"run seal {args.path} --reason \"…\" (approval applies to this text. An edit after "
                  f"«{session_ok.approval_word()}» requires a new request)")
            return 3
        print(f"seal refused — {r['reason']}")
        return 1
    if sess.get("used"):
        session_ok.consume(r["name"], sess["used"])
    e = r["entry"]
    tail = ""
    if r["blocking"]:
        tail += f" · blocking flags {', '.join(r['blocking'])} — with owner approval ({r['authority']})"
    if r["advisory"]:
        tail += f" · advisory flags: {', '.join(r['advisory'])}"
    print(f"link {e['seq']}: {e['path']}{tail}{hint if r['flags'] else ''}")
    return 0


def _seal_changed(args) -> int:
    """Seal all changed notes. Return 3 while the owner has not answered, 1 if a note could not be sealed."""
    sess = {}
    r = quarantine.seal_changed(args.reason, actor=args.actor, root=args.root, ledger_path=args.ledger,
                                confirm=_session_confirmer(sess, getattr(args, "project_key", None)))
    if sess.get("used"):
        session_ok.consume(quarantine.BATCH_NAME, sess["used"])
    print(f"seal: {len(r['sealed'])} sealed, {len(r['waiting'])} waiting, {len(r['failed'])} failed")
    for rel, reason in sorted(r["failed"].items()):
        print(f"  failed: {rel}: {reason}")
    for rel in r["skipped"]:
        print(f"  not a note, not sealed: {rel} (render the index, or seal the file by name)")
    for rel, flags in sorted(r["waiting"].items()):
        print(f"  waiting: {rel}: {', '.join(flags)}")
    if r["waiting"]:
        print(f"Show the owner this list. One reply covers all of it: {_reply_hint(sess, quarantine.BATCH_NAME)}; "
              "after the reply, repeat the command (approval applies to these texts. An edit of any of them "
              "requires a new request)")
        return 3
    return 1 if r["failed"] else 0


def cmd_revert(args) -> int:
    """Restore the last linked bytes only from a source with matching SHA-256.
    No owner approval is required. Exit 0 means restored, already matched, or dry run. Exit 2 means refused."""
    r = revert.revert(args.target, root=args.root, ledger_path=args.ledger, source=args.source,
                      file_history=args.file_history, dry_run=args.dry_run, actor=args.actor)
    print(f"revert: {r['message']}" if r["rc"] else r["message"])
    return r["rc"]


def cmd_scan(args) -> int:
    """Show which flags seal would raise. Write no records, ledger links, or owner requests.
    Return 0 on success or 2 if a requested record is missing."""
    root = quarantine._root(args.root)
    names = args.names or [p.stem for p in sorted(root.glob("*.[mM][dD]")) if not p.name.startswith("MEMORY")]
    blocked, advisory, by_flag, gaps = [], 0, {}, {}
    for n in names:
        p = quarantine.note_path(root, n)
        if not quarantine._valid_name(n) or not p.is_file():
            print(f"scan: no admitted record {n}")
            return 2
        text = quarantine._read(p)
        rv = quarantine.review_edit(p, text)        # Omit the sealed hash to simulate an edit.
        for gap in rv["unchecked"].items():
            gaps[gap] = gaps.get(gap, 0) + 1
        if rv["blocking"]:
            pp, _ = quarantine._pp.parse(text)
            blocked.append((n, pp.origin, rv["blocking"], sorted(set(rv["flags"]) - set(rv["blocking"]))))
            for f in rv["blocking"]:
                by_flag[f] = by_flag.get(f, 0) + 1
        elif rv["flags"]:
            advisory += 1
    limit = args.limit if args.limit is not None else len(blocked)
    for n, origin, block, adv in blocked[:limit]:
        print(f"{n} · origin {origin} · blocking: {', '.join(block)}"
              + (f" · advisory: {', '.join(adv)}" if adv else ""))
    split = ", ".join(f"{f} {c}" for f, c in sorted(by_flag.items(), key=lambda t: (-t[1], t[0])))
    print(f"{NAME} scan: records {len(names)} · would get blocking flags after an edit {len(blocked)}"
          + (f" ({split})" if split else "") + f" · advisory only {advisory} · nothing written")
    if gaps:
        print("NOT CHECKED: " + ", ".join(f"{check} ({code}) — records {c}" for (check, code), c in sorted(gaps.items())))
    return 0


def cmd_genesis(args) -> int:
    try:
        n = ledger.genesis(root=args.root, ledger_path=args.ledger)
    except RuntimeError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    print(f"sealed links: {n}")
    return 0


def cmd_reanchor(args) -> int:
    # Report a refusal on stdout without a traceback.
    try:
        r = ledger.reanchor(args.reason, args.actor, root=args.root, ledger_path=args.ledger)
    except (RuntimeError, ValueError) as exc:
        print(f"reanchor: {exc}")
        return 1
    print(f"set anchor: previous ledger → {os.path.basename(r['archived'])}, sealed links: {r['sealed']}")
    return 0


def cmd_merge(args) -> int:
    try:
        r = ledger.merge(theirs_path=args.theirs, textual=args.textual, actor=args.actor,
                         ledger_path=args.ledger)
    except (RuntimeError, ValueError) as exc:
        print(f"merge: {exc}")
        return 1
    print(f"Merged: fork after seq {r['fork_seq']}, ours {r['ours_tail']} + "
          f"theirs {r['theirs_tail']}, duplicates {r['dropped_duplicates']}, "
          f"relinked {r['relinked']} → links {r['written']}; "
          f"archive {os.path.basename(r['archived'])}")
    return 0


def cmd_merge_driver(args) -> int:
    tmp = args.ours + ".merge-driver.tmp"
    try:
        ours = ledger._read(args.ours)
        theirs = ledger._read(args.theirs)
        r = ledger.merge_chains(ours, theirs)
        with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
            for entry in r["entries"]:
                fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        os.replace(tmp, args.ours)
    except (RuntimeError, ValueError, OSError) as exc:
        # Git keeps the conflict on exit 1. Remove the temporary file even when the merge fails.
        try:
            os.unlink(tmp)
        except OSError:
            pass
        print(f"merge-driver: {exc}")
        return 1
    print(f"merge-driver: fork after seq {r['fork_seq']}, ours {r['ours_tail']} + "
          f"theirs {r['theirs_tail']}, duplicates {r['dropped_duplicates']}")
    return 0


def _index_keep(args) -> int:
    """Keep an entry hot for KEEP_DAYS, then let expire ask again.
    Repeat the command after approval in session. Exit 0 means written, 2 means invalid,
    3 means pending owner approval, and 1 means denied."""
    names = list(getattr(args, "names", None) or [])
    if len(names) != 1:
        print("index keep: give one record name")
        return 2
    name = names[0].removesuffix(".md")
    reason = " ".join((getattr(args, "reason", "") or "").split())
    if not reason:
        print("index keep: give --reason «why the entry should stay hot»")
        return 2
    root = quarantine._root(args.root)
    if not _index._ledger._read(args.ledger):
        print(f"index keep: no ledger links. Run {COMMAND} genesis to record existing notes.", file=sys.stderr)
        return 2
    if not quarantine._valid_name(name) or not (root / f"{name}.md").exists():
        print(f"index keep: no admitted record {name}")
        return 2
    req = f"keep:{name}"
    sess = {}
    bind = hashlib.sha256(reason.encode("utf-8")).hexdigest()
    c = _session_confirmer(sess)({"action": "index-keep", "name": req, "bind": bind})
    if sess.get("pending"):
        print(f"index keep: keep {name} hot for {_index.KEEP_DAYS} days — reason: {reason}\n"
              f"Awaiting owner approval in session: {_reply_hint(sess, req)}; "
              f"after the reply, run index keep {name} with the same --reason")
        return 3
    if not c["ok"]:
        print(f"Refused. Owner approval: {c['reason']}")
        return 1
    row = _index.append_keep(name, reason, getattr(args, "actor", "claude"), keep_path=getattr(args, "keeps", None),
                             extra={"authority": c["authority"], "confirm_msg": c["confirm_msg"],
                                    "confirm_req": c["confirm_req"]})
    session_ok.consume(req, sess["used"])
    print(f"index keep: {name} kept hot ({row['authority']}, {row['ts'][:10]}); expire will ask again "
          f"in {_index.KEEP_DAYS} days.")
    return 0


def cmd_index(args) -> int:
    if args.action == "migrate":
        r = _index.migrate(root=args.root, template_path=args.template, ledger_path=args.ledger)
        print(f"index migrate: files {r['files']}, records annotated {r['notes']}, template {r['template']}")
        for f, first, second in r["duplicates"]:
            tail = "kept as static text (the owner decides whether to merge)" if first != second else "removed as an exact duplicate"
            print(f"  duplicate: {f} — placed in {first}, also appears in {second} {tail}")
        for f in r["missing"]:
            print(f"  file missing: {f} — line kept as static text")
        return 0
    if args.action == "render":
        t = _index.load_template(args.template, args.root)
        if t is None:
            print("index render: template missing. Run index migrate first.", file=sys.stderr)
            return 2
        try:
            changed = _index.write_all(_index.Path(args.root or _index._paths.memory_dir()), t, args.ledger, strict=True)
        except _index.IndexOrphans as exc:
            # Stop before writing because rendering would silently drop unplaced entries.
            print(f"index render refused — {len(exc.rows)} records have no place in the index, nothing written "
                  f"(fix index/section/pos in front matter or the section in the template):", file=sys.stderr)
            for r in exc.rows:
                print(f"  {r['file']}: {r['reason']}", file=sys.stderr)
            return 2
        print("index render: rewritten " + (", ".join(changed) if changed else "nothing (no drift)"))
        return 0
    if args.action == "check":
        r = _index.check(root=args.root, template_path=args.template)
        if r["template"] is None:
            print("index check: template missing. The index is maintained by hand.")
            return 0
        for f, s in r["files"].items():
            tail = f" · {s['units']} UTF-16 units ({s['pct']} % of limit)" if f == _index.INDEX_NAME else ""
            print(f"  {f}: drift {s['drift']} lines{tail}")
        for o in r["orphans"]:
            print(f"  OUTSIDE INDEX: {o['file']} — {o['reason']}")
        for name, cls in r["unparsed_headers"].items():
            print(f"  {name}: cannot parse front matter: {cls}")
        print(f"index check: total drift {r['drift_total']} · records outside the index {r['orphans_total']}")
        return 1 if r["drift_total"] or r["orphans_total"] or r["unparsed_headers"] else 0
    if args.action == "keep":
        return _index_keep(args)
    gold = args.gold or _index._paths.OPENS_GOLD
    if not gold:
        print("index expire: no record-open event source configured. Give --gold.")
        return 2
    if not _index.Path(gold).is_file():
        # A missing event source would make every record appear unopened.
        task, command = _index._paths.OPENS_TASK, _index._paths.OPENS_COMMAND
        steps = [f"run task {task} first"] if task else []
        if command:
            steps.append("run manually: " + command.replace("{gold}", str(gold)))
        hint = f" — {' or '.join(steps)}" if steps else ""
        print(f"index expire: record-open gold data missing at {gold}{hint}")
        return 2
    unparsed: set[str] = set()
    rows = _index.expire(root=args.root, ledger_path=args.ledger, gold=gold,
                         days=args.days or _index.EXPIRE_DAYS, unparsed=unparsed)
    # Name skipped records on stderr and return 4 to distinguish a partial result.
    rc = 4 if unparsed else 0
    if unparsed:
        print(f"index expire: skipped records with unreadable front matter {len(unparsed)}: {', '.join(sorted(unparsed))}",
              file=sys.stderr)
    if not rows:
        print("index expire: no candidates")
        return rc
    print(f"index expire: {len(rows)} unopened records — hot feedback older than {args.days or _index.EXPIRE_DAYS} days, "
          f"lifetime quarter older than {_index.QUARTER_DAYS} days ({sum(r['units'] for r in rows)} units) — "
          f"owner approval to remove (index: topic:<name> + render, or retire). To keep hot, run "
          f"index keep <name> --reason «…»:")
    for r in rows:
        print(f"  {r['file']}  {r['age_days']} days  {r['reason']}  {r['section']}  {r['units']} units")
    return rc


def _memory_configured() -> bool:
    paths = ledger._paths
    return paths.MEMORY_DIR is not None or paths._S.memory_dir is not None


def _project_mode(args) -> bool:
    if args.root is not None or _memory_configured():
        return False
    if find_spec(f"{__package__}.projects") is None:
        return False
    if ledger._paths._S.error:
        ledger._paths.memory_dir()  # Report the gate settings error before routing.
    return True


def _set_project(args, root, ledger_path, key=None):
    args.project_key = key
    args.root = str(root)
    args.ledger = str(ledger_path)


def _project_record(args):
    if args.cmd == "seal":
        if args.path is None:
            return None
        path = Path(args.path)
        if path.parent == Path(".") and path.suffix == "":
            path = path.with_suffix(".md")
        return path
    name = getattr(args, "name", None)
    if name is None:
        return None
    if args.cmd == "reject" and "/" in name:
        return Path(f"{name}.md")       # The held edit of a note in a folder
    if not quarantine._valid_name(name):
        raise SettingsError(f"Invalid record name: {name}")
    folder = "_pending" if args.cmd in {"admit", "reject"} else ""
    return Path(folder) / f"{name}.md"


def _matches_project_record(root, record, *, direct):
    path = root / record
    if not path.is_file() and record.suffix.lower() == ".md":
        path = quarantine.note_path(path.parent, path.stem)
    if not path.is_file():
        # seal and reject also decide an edit that the hook holds.
        name = record.name if direct or record.parent == Path("_pending") else ""
        return bool(name) and path.parent.resolve() in (root, root / "_pending") and edits.held_path(root, name).is_file()
    resolved = path.resolve()
    return resolved.parent == root if direct else resolved.is_relative_to(root)


def _project_command(args) -> int:
    from . import projects

    if args.ledger is not None:
        raise SettingsError("Use --ledger together with --root. Each project has its own ledger")
    if args.func is cmd_verify and args.project is None:
        reports = None if getattr(args, "brief", False) else {}
        status = 0
        known = projects.known()
        if not known and reports is None:
            print(f"{NAME}: nothing was checked, no memory project has a ledger yet · "
                  f"to record existing notes, run {COMMAND} install-hooks --client claude-code --adopt")
        for root in known:
            _set_project(args, root, projects.ledger_of(root))
            status = max(status, cmd_verify(args, key=projects.key_of(root), reports=reports))
        if reports is not None:
            print(json.dumps({"projects": reports}, ensure_ascii=False, indent=2))
        return status

    record = _project_record(args)
    roots = projects.available()
    choices = {projects.key_of(root): root for root in roots}
    if args.project is not None:
        if args.project not in choices:
            raise SettingsError(f"Unknown project: {args.project}. Available: {', '.join(choices) or 'none'}")
        root = choices[args.project]
    else:
        if record is not None:
            choices = {key: root for key, root in choices.items()
                       if _matches_project_record(root, record, direct=args.cmd == "seal")}
        if not choices:
            reason = f"No known project contains {record}" if record is not None else "No memory projects found"
            raise SettingsError(reason)
        if len(choices) > 1:
            raise SettingsError(f"Select --project from: {', '.join(choices)}")
        root = next(iter(choices.values()))

    if record is not None and not (root / record).resolve().is_relative_to(root):
        raise SettingsError(f"Path outside the memory root: {record}")
    if args.cmd == "seal" and record is not None:
        args.path = str(record if (root / record).exists() else
                        quarantine.note_path(root / record.parent, record.stem))
    _set_project(args, root, projects.ledger_of(root), projects.key_of(root))
    return _run_command(args)


def _ledger_head(entries):
    return entries[-1]["link_hash"] if entries else ""


def _ledger_snapshot(path):
    """Read the ledger once, with the same row and malformed-line rules as verify."""
    entries, bad = [], 0
    try:
        stream = path.open(encoding="utf-8")
    except FileNotFoundError:
        return None, bad
    with stream:
        for line in stream:
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                bad += 1
                continue
            if ledger._well_formed(entry):
                entries.append(entry)
            else:
                bad += 1
    return entries, bad


def _note_paths(root):
    def unreadable(error):
        raise error

    for folder, dirs, files in os.walk(root, onerror=unreadable):
        directory = Path(folder)
        if directory == root and ".git" in dirs:
            dirs.remove(".git")
        for name in files:
            if not name.lower().endswith(".md"):
                continue
            rel = (directory / name).relative_to(root).as_posix()
            if rel != ledger.INDEX_LINE_ARCHIVE:
                yield rel


def _adopt_project(root, key, path, notes, *, adopt, dry_run):
    entries, bad = _ledger_snapshot(path)
    recorded = ledger._state(entries or [])
    unrecorded = [rel for rel in notes if rel not in recorded and not rel.startswith("_pending/")]
    label = key if key is not None else str(root)
    if not adopt or dry_run:
        count = sum(not rel.startswith("MEMORY") for rel in (notes if entries is None else unrecorded))
        if count:
            hint = f" · run {COMMAND} install-hooks --client claude-code --adopt"
            print(f"{label}: unrecorded notes {count}" + (" (dry run)" if adopt else hint))
        return
    if entries is None:
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=path.parent, prefix=".genesis-") as staging:
            initial = Path(staging) / path.name
            count = ledger.genesis(root=root, ledger_path=initial)
            # Publish a complete first ledger without replacing one created during genesis.
            if count:
                publish_new(initial, path)
        print(f"{label}: recorded existing files {count}")
        return
    if not ledger._chain_ok(entries, bad):
        raise SettingsError(f"Ledger chain needs repair: {path}. Run {COMMAND} verify{_project_option(key)}.")
    for rel in unrecorded:
        reason = "record an existing note"
        result = quarantine.seal_edit(rel, reason, root=root, ledger_path=path)
        if result["sealed"]:
            print(f"{label}: sealed {rel}")
        else:
            hint = f'{COMMAND} seal {shlex.quote(rel)} --reason "{reason}"{_project_option(key)}'
            print(f"{label}: left {rel} ({result['reason']}) · run {hint}")


def _install_adoption(args):
    from . import projects

    if ledger._paths._S.sources.get("ledger") == "lab":
        return 0
    if ledger._paths._S.error:
        raise SettingsError(ledger._paths._S.error)
    if _memory_configured():
        roots = [ledger._root()]
    else:
        roots = projects.available()
    status = 0
    for root in roots:
        key = None
        try:
            if not root.is_dir() or not any(_note_paths(root)):
                continue
            key = None if _memory_configured() else projects.key_of(root)
            path = ledger._ledger() if key is None else projects.ledger_of(root)
            with nullcontext() if args.dry_run else ledger.exclusive(path):
                notes = sorted(_note_paths(root))
                if not notes:
                    continue
                if not args.dry_run:
                    quarantine.baseline_index(root, path)  # Later reviews judge only new lines.
                _adopt_project(root, key, path, notes, adopt=args.adopt, dry_run=args.dry_run)
        except Exception as exc:
            print(f"{key or root}: adoption check failed ({type(exc).__name__}: {exc})", file=sys.stderr)
            status = 1
    return status


def cmd_client_hooks(args) -> int:
    from . import client_settings, settings

    path = args.settings if args.settings is not None else settings.claude_home() / "settings.json"
    install = args.cmd == "install-hooks"
    verb = "install" if install else "remove"
    user_path = settings.user_settings_file()
    try:
        if not path.is_absolute() and args.settings is None:
            raise SettingsError(f"Use --settings with an absolute path: {path}")
        if install and not user_path.is_absolute():
            raise SettingsError(f"Home directory is undefined: {user_path}")
        if path.resolve() == user_path.resolve():
            raise SettingsError(f"Client settings path points to the package settings: {path}")
        if install and args.adopt and ledger._paths._S.sources.get("ledger") == "lab":
            raise SettingsError("Use package settings to adopt notes with install-hooks")
        data = client_settings.load(path)
        updated = (client_settings.merge(data, client_settings.handlers(sys.executable))
                   if install else client_settings.remove(data))
        if args.dry_run:
            if install and not (user_path.exists() or user_path.is_symlink()):
                print(f"Would create package settings at {user_path}")
            print(f"Would {verb} {NAME} hooks in {path}" if updated != data else f"Would leave {path} unchanged")
            return _install_adoption(args) if install else 0
        if install and client_settings.bootstrap(user_path):
            print(f"Created package settings at {user_path}")
        if updated != data:
            backup = client_settings.write(path, updated, expected=data)
            action = "Installed" if install else "Removed"
            print(f"{action} {NAME} hooks in {path}")
            print(f"Backup: {backup}" if backup is not None else "Backup: none (no previous file)")
        else:
            print(f"Client settings unchanged: {path}")
        if install:
            status = _install_adoption(args)
            print(f"Next: {COMMAND} doctor --client claude-code")
            return status
        return 0
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"{NAME} {args.cmd}: {exc}", file=sys.stderr)
        return 1


def cmd_doctor(args) -> int:
    from dataclasses import asdict

    from . import doctor, settings

    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
    path = args.settings if args.settings is not None else settings.claude_home() / "settings.json"
    checks = doctor.run(path, os.environ)
    code = doctor.exit_code(checks)
    verdict = {0: "ok", 1: "failed", 3: "not checked"}[code]
    if args.json:
        print(json.dumps({"checks": [asdict(check) for check in checks], "verdict": verdict}, ensure_ascii=False))
    else:
        for check in checks:
            detail = " ".join(check.detail.splitlines())
            print(f"{check.status} {check.name}: {detail}")
        print(f"{verdict} verdict")
    return code


def cmd_hook(args) -> int:
    status = 2 if args.event == "pre-tool-use" else 0
    try:
        for out in (sys.stdout, sys.stderr):
            if hasattr(out, "reconfigure"):
                out.reconfigure(encoding="utf-8", errors="backslashreplace")
        from . import claude_code

        status = claude_code.run(args.event, sys.stdin.buffer.read())
    except BaseException as exc:  # Preserve the hook contract even if the adapter cannot load.
        reason = " ".join(str(exc).splitlines())
        try:
            print(f"{NAME}: hook failed ({type(exc).__name__}: {reason})",
                  file=sys.stderr, flush=True)
        except (OSError, ValueError, AttributeError):
            pass
    try:
        for out in (sys.stdout, sys.stderr):
            if out is not None:
                out.flush()
    except (OSError, ValueError):
        os._exit(status)  # Interpreter shutdown can replace a denial with exit 120.
    return status


def _run_command(args):
    """Hold the ledger for the whole command if it writes.
    probe searches over the network first; its one link takes the lock itself. merge-driver works on
    private temporary files of Git, where a lock file would stay behind."""
    writes = (
        args.cmd in {"retire", "seal", "review", "reject", "confirm", "genesis", "reanchor", "merge"}
        or (args.cmd == "admit" and not args.batch and (args.name or args.all_owner))
        or (args.cmd == "revert" and not args.dry_run)
        or (args.cmd == "index" and args.action in {"render", "migrate", "keep"})
        or (args.cmd == "dupes" and args.action in {"ack", "unack"})
    )
    with ledger.exclusive(args.ledger) if writes else nullcontext():
        return args.func(args)


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if getattr(args, "project", None) is not None and args.root is not None:
        parser.error("--project cannot be used with --root")
    try:
        if args.cmd in _PROJECT_COMMANDS and _project_mode(args):
            return _project_command(args)
        return _run_command(args)
    except ledger.LedgerBusy as exc:
        print(f"{NAME} {args.cmd}: {exc}", file=sys.stderr)
        return 5
    except (quarantine.OptionalMissing, SettingsError) as exc:
        print(f"{NAME} {args.cmd}: {exc}", file=sys.stderr)
        return 2


def build_parser() -> argparse.ArgumentParser:
    """Offer the commands and options of an optional part only where that part belongs."""
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--root", help="memory folder. Use it together with --ledger")
    common.add_argument("--ledger", help="ledger file (JSONL)")
    ap = argparse.ArgumentParser(prog=NAME)
    sub = ap.add_subparsers(dest="cmd", required=True, help="command to run. Each one has its own --help")
    for command, help_text in (("install-hooks", "install client hooks"), ("uninstall-hooks", "remove client hooks")):
        hooks = sub.add_parser(command, help=help_text, allow_abbrev=False)
        hooks.add_argument("--client", required=True, choices=("claude-code",), help="client to work with")
        hooks.add_argument("--settings", type=Path, help="path to the client settings file")
        hooks.add_argument("--dry-run", action="store_true", help="show changes without writing files")
        if command == "install-hooks":
            hooks.add_argument("--adopt", action="store_true", help="record existing notes")
        hooks.set_defaults(func=cmd_client_hooks)
    doctor = sub.add_parser("doctor", help="check installed hooks in a temporary profile", allow_abbrev=False)
    doctor.add_argument("--client", required=True, choices=("claude-code",), help="client to work with")
    doctor.add_argument("--settings", type=Path, help="path to the client settings file")
    doctor.add_argument("--json", action="store_true", help="emit the checks and verdict as JSON")
    doctor.set_defaults(func=cmd_doctor)
    hook = sub.add_parser("hook", help="handle a Claude Code event", allow_abbrev=False)
    hook.add_argument("event", choices=("post-tool-use", "session-start", "user-prompt-submit", "pre-tool-use"),
                      help="event name. The event itself comes on standard input")
    hook.set_defaults(func=cmd_hook)
    sub.add_parser("check", parents=[common], help="check one written note from a hook event on standard input").set_defaults(func=cmd_check)
    v = sub.add_parser("verify", parents=[common], help="report changed, missing, unrecorded and held notes")
    v.add_argument("--brief", action="store_true", help="print one line per project instead of JSON")
    if _reports_part("freshness"):
        v.add_argument("--freshness", action="store_true",
                       help="check record sources against Git (slow, avoid at session startup)")
    if _reports_part("dupes"):
        v.add_argument("--acks", default=None, help="file of acknowledged duplicate pairs")
    v.set_defaults(func=cmd_verify)
    a = sub.add_parser("admit", parents=[common], help="let a held note into memory")
    a.add_argument("name", nargs="?", help="name of the held note")
    a.add_argument("--all-owner", action="store_true", help="admit the held owner notes that need no reply")
    a.add_argument("--batch", action="store_true", help="list the held notes and admit nothing")
    a.add_argument("--edit", metavar="FILE", default=None,
                   help="admit the corrected text in FILE instead of the held one. The owner always has to reply")
    a.add_argument("--witness", default="", help="what confirms a note of another origin. The owner still has to reply")
    if _reports_part("passkey"):
        a.add_argument("--passkey", default=None,
                       help="owner signature file from the console (WebAuthn), for admission with owner-pult authority")
    a.add_argument("--session", action="store_true",
                   help="accepted for compatibility. Owner approval still requires a reply in session.")
    a.set_defaults(func=cmd_admit)
    rv = sub.add_parser("review", parents=[common], help="mark automatic admissions as seen by the owner")
    rv.add_argument("--sample", type=int, default=None, help="sample size used with digest --sample")
    rv.add_argument("--seed", type=int, default=None, help="seed from digest --sample")
    rv.add_argument("--errors", default="", help="comma-separated sampled errors already retired with retire")
    rv.set_defaults(func=cmd_review)
    dg = sub.add_parser("digest", parents=[common], help="list what was admitted without the owner")
    dg.add_argument("--json", action="store_true", help="print one JSON object")
    dg.add_argument("--sample", type=int, default=None, help="show N random records from the review queue")
    dg.add_argument("--seed", type=int, default=None, help="sample seed. If omitted, pick a random seed and print it.")
    dg.set_defaults(func=cmd_digest)
    rt = sub.add_parser("retire", parents=[common], help="take an admitted note out of memory")
    rt.add_argument("name", help="name of the admitted note")
    rt.add_argument("--reason", required=True, help="why the note leaves. Goes to the ledger")
    rt.set_defaults(func=cmd_retire)
    rj = sub.add_parser("reject", parents=[common], help="drop a held note or a held edit")
    rj.add_argument("name", help="name of the held note, or folder/name of a held edit")
    rj.add_argument("--reason", required=True, help="why it is dropped. Goes to the ledger")
    rj.set_defaults(func=cmd_reject)
    cf = sub.add_parser("confirm", parents=[common], help="check a record against the primary source")
    cf.add_argument("name", help="name of the admitted note")
    cf.add_argument("--evidence", required=True, help="evidence used to check the record (file, command, or output)")
    cf.add_argument("--actor", default="claude", help="who acts, as the ledger records it (default: %(default)s)")
    cf.set_defaults(func=cmd_confirm)
    if _reports_part("probe"):
        pr = sub.add_parser("probe", parents=[common], help="check whether recall finds the record")
        pr.add_argument("name", help="name of the admitted note")
        pr.add_argument("--query", default="", help="owner's words. Defaults to the record's symptom, hook, or description.")
        pr.add_argument("--k", type=int, default=None, help="how many results to search in")
        pr.set_defaults(func=cmd_probe)
    s = sub.add_parser("seal", parents=[common],
                       help="scan and link an edit. Blocking flags require owner approval.")
    s.add_argument("path", nargs="?", help="note file, relative to the memory folder")
    s.add_argument("--changed", action="store_true",
                   help="seal every changed note. One owner reply covers all notes with blocking flags")
    s.add_argument("--reason", required=True, help="why the note changed. Goes to the ledger")
    s.add_argument("--actor", default="claude", help="who acts, as the ledger records it (default: %(default)s)")
    s.set_defaults(func=cmd_seal)
    rvt = sub.add_parser("revert", parents=[common],
                         help="restore admitted bytes from the last ledger link without owner approval")
    rvt.add_argument("target", help="record name, filename, or path")
    rvt.add_argument("--from", dest="source", default=None,
                     help="source of bytes. Its SHA-256 must match the link.")
    rvt.add_argument("--file-history", default=None,
                     help="harness backup directory (default: ~/.claude/file-history)")
    rvt.add_argument("--dry-run", action="store_true", help="find the source and show the plan without writing")
    rvt.add_argument("--actor", default="claude", help="who acts, as the ledger records it (default: %(default)s)")
    rvt.set_defaults(func=cmd_revert)
    sc = sub.add_parser("scan", parents=[common], help="scan admitted records for edit flags without writing")
    sc.add_argument("names", nargs="*", help="record names. Defaults to all admitted records.")
    sc.add_argument("--limit", type=int, default=None, help="limit the printed records. Always print the totals.")
    sc.set_defaults(func=cmd_scan)
    g = sub.add_parser("genesis", parents=[common], help="start a ledger from the existing notes")
    g.set_defaults(func=cmd_genesis)
    ra = sub.add_parser("reanchor", parents=[common], help="start a new chain after the old one broke")
    ra.add_argument("--reason", required=True, help="why the chain starts again. Goes to the ledger")
    ra.add_argument("--actor", default="owner", help="who acts, as the ledger records it (default: %(default)s)")
    ra.set_defaults(func=cmd_reanchor)
    m = sub.add_parser("merge", parents=[common], help="join two histories of the ledger")
    mx = m.add_mutually_exclusive_group(required=True)
    mx.add_argument("--theirs", help="ledger file of the other side")
    mx.add_argument("--textual", action="store_true", help="repair a ledger that Git joined as plain text")
    m.add_argument("--actor", default="owner", help="who acts, as the ledger records it (default: %(default)s)")
    m.set_defaults(func=cmd_merge)
    md = sub.add_parser("merge-driver", help="merge the ledger for Git")
    md.add_argument("base", help="common ancestor (Git %%O)")
    md.add_argument("ours", help="our version, replaced by the result (Git %%A)")
    md.add_argument("theirs", help="their version (Git %%B)")
    md.set_defaults(func=cmd_merge_driver)
    ix = sub.add_parser("index", parents=[common], help="render the index from record fields")
    ix.add_argument("action", choices=("migrate", "render", "check", "expire", "keep"),
                    help="migrate, render and keep write files. check and expire only report")
    ix.add_argument("names", nargs="*", help="keep: record name")
    ix.add_argument("--reason", default="", help="keep: why the entry should stay hot")
    ix.add_argument("--actor", default="claude", help="who acts, as the ledger records it (default: %(default)s)")
    ix.add_argument("--keeps", default=None, help="keep: file of keep marks")
    ix.add_argument("--template", default=None, help="index template file")
    ix.add_argument("--gold", default=None, help="record-open gold data for expire (JSONL)")
    ix.add_argument("--days", type=int, default=None, help="expire: age in days after which an unopened note is a candidate")
    ix.set_defaults(func=cmd_index)
    rp = sub.add_parser("report", parents=[common], help="print the full verify report as JSON")
    rp.set_defaults(func=cmd_verify)
    if _reports_part("passkey"):
        pk = sub.add_parser("passkey", parents=[common], help="console passkeys. enroll pins a key with owner approval. list shows pinned keys.")
        pk.add_argument("action", choices=("enroll", "list"), help="enroll a key or list the enrolled ones")
        pk.add_argument("file", nargs="?", help="enroll: console registration file (JSON)")
        pk.set_defaults(func=cmd_passkey)
    if _reports_part("dupes"):
        dp = sub.add_parser("dupes", parents=[common], help="advisory list of record pairs above the bge-m3 cosine threshold. "
                            "ack/unack require owner approval to mark or unmark distinct facts. acked lists acknowledged pairs.")
        dp.add_argument("action", nargs="?", choices=("ack", "unack", "acked"), help="omit the action to list pairs")
        dp.add_argument("names", nargs="*", help="ack/unack: two record names")
        dp.add_argument("--reason", default="", help="ack/unack: why the pair contains distinct facts (required)")
        dp.add_argument("--actor", default="claude", help="who acts, as the ledger records it (default: %(default)s)")
        dp.add_argument("--acks", default=None, help="file of acknowledged pairs")
        dp.add_argument("--threshold", type=float, default=None, help="cosine threshold (default: dupes.SEM_COS)")
        dp.set_defaults(func=cmd_dupes)
    if not _memory_configured():
        for parser in (a, rj, rt, s, rv, dg, sc, g, v, rp):
            parser.add_argument("--project", metavar="KEY", help="select a memory project by key")
    return ap
