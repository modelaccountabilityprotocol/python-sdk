"""The ``mactp`` command (SDK 0.2.0).

    mactp keygen KEY.pem                         a new ed25519 key (keep it private)
    mactp mandate sign MANDATE.md --key KEY.pem  sign a mandate; writes MANDATE.signed.json
    mactp mandate verify SIGNED.json --key KEY.pem | --pubkey PUB.pem
    mactp mandate show MANDATE.md | SIGNED.json  what the mandate says, as the checks read it
    mactp mandate derive MANDATE.md [--out F]    a text-first mandate's authority section, from its fixed
                                                 phrasings (phrasing/v1); sign the result (or: sign --derive)
    mactp mandate draft TOOLS.json [--model M]   a standing MANDATE.md to edit, from an MCP tools/list result:
                                                 tiers suggested by the tool annotations, never grants
    mactp verify-log map.jsonl [--validate] [--receipt R]
                                                 the record chain; with --validate, map-validate's checks too;
                                                 with --receipt, that the log still matches the run's receipt
    mactp audit RUN_FOLDER ...                   a run folder: chain, mandates, signatures, keys
    mactp version

Exit status 0 when everything checks, 1 when something fails, 2 on a usage error.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from . import __version__


def _load(path: str):
    from .shared.mandate import Mandate, load_mandate

    p = Path(path)
    if p.suffix == ".json":
        return Mandate.from_dict(json.loads(p.read_text()))
    return load_mandate(p)


def _keygen(a: argparse.Namespace) -> int:
    from .shared.signing import did_key, new_keypair

    out = Path(a.out)
    if out.exists() and not a.force:
        print(f"{out} exists; pass --force to replace it", file=sys.stderr)
        return 2
    priv, pub = new_keypair()
    out.write_bytes(priv)
    os.chmod(out, 0o600)
    out.with_suffix(".pub.pem").write_bytes(pub)
    print(f"private key: {out} (keep it private)\npublic key:  {out.with_suffix('.pub.pem')}\nsigner:      {did_key(pub)}")
    return 0


def _sign(a: argparse.Namespace) -> int:
    from .shared.signing import Signer, sign

    m = _load(a.mandate)
    if a.derive:
        from .shared.phrasing import derive_mandate

        m, unread = derive_mandate(m)
        print(f"derived {len(m.grants)} grants (phrasing/v1); {len(unread)} sentences left to the Verifier")
    signed = sign(m, Signer.from_pem_file(a.key, signer=a.signer))
    out = Path(a.out or Path(a.mandate).with_suffix("").with_suffix("").as_posix() + ".signed.json")
    out.write_text(json.dumps(signed.to_dict(), indent=2, ensure_ascii=False) + "\n")
    print(f"signed {m.id} -> {out}\nmandate_ref {signed.ref}")
    return 0


def _pub(a: argparse.Namespace) -> bytes:
    from .shared.signing import Signer

    if a.pubkey:
        return Path(a.pubkey).read_bytes()
    return Signer.from_pem_file(a.key).public_key_pem


def _verify(a: argparse.Namespace) -> int:
    from .shared.signing import signature_info, verify

    if not (a.key or a.pubkey):
        print("pass --key or --pubkey", file=sys.stderr)
        return 2
    m = _load(a.mandate)
    ok = bool(m.signature) and verify(m, _pub(a))
    info = signature_info(m)
    print(f"{'OK' if ok else 'FAIL'}  {m.id}  mandate_ref {m.ref}  level {info.get('level')}  signer {info.get('signer')}")
    return 0 if ok else 1


def _show(a: argparse.Namespace) -> int:
    m = _load(a.mandate)
    d = m.to_dict()
    print(f"{m.id} ({m.kind}), principal {m.principal}, mandate_ref {m.ref}, signed: {bool(m.signature)}")
    for tier, tools in (d.get("tiers") or {}).items():
        print(f"  {tier:14} {', '.join(tools)}")
    for g in d.get("grants") or []:
        print(f"  grant         {g.get('tool')} {json.dumps({k: v for k, v in g.items() if k != 'tool'})}")
    for k in ("forbid", "ask", "data_sources"):
        if d.get(k):
            print(f"  {k:14} {', '.join(d[k])}")
    for k in ("permitted", "prohibited", "requires_approval"):
        for line in d.get(k) or []:
            print(f"  {k:14} {line}")
    return 0


def _derive(a: argparse.Namespace) -> int:
    from .shared.phrasing import derive_mandate

    try:
        m, unread = derive_mandate(_load(a.mandate))
    except ValueError as e:
        print(f"FAIL  {e}", file=sys.stderr)
        return 1
    text = json.dumps(m.to_dict(include_signature=False), indent=2, ensure_ascii=False) + "\n"
    if a.out:
        Path(a.out).write_text(text)
        print(f"derived {m.id} -> {a.out}: {len(m.grants)} grants, mandate_ref {m.ref} (unsigned; review, then "
              f"`mactp mandate sign {a.out} --key KEY.pem`)")
    else:
        sys.stdout.write(text)
    for s_ in unread:
        print(f"  left to the Verifier: {s_}", file=sys.stderr)
    return 0


def _draft(a: argparse.Namespace) -> int:
    from .mandate_draft import draft, tools_of

    tools = tools_of(json.loads(Path(a.tools).read_text()))
    if not tools:
        print(f"FAIL  no tools in {a.tools} (expected an MCP tools/list result)", file=sys.stderr)
        return 1
    complete = None
    if a.model:
        from .llm import ModelSpec, complete as llm_complete

        spec = ModelSpec.parse(a.model)
        complete = lambda system, user: llm_complete(spec, system, user, role="mandate-draft").text  # noqa: E731
    text = draft(tools, id=a.id, principal=a.principal, server=a.server, complete=complete)
    out = Path(a.out)
    if out.exists() and not a.force:
        print(f"{out} exists; pass --force to replace it", file=sys.stderr)
        return 2
    out.write_text(text)
    print(f"drafted {out} from {len(tools)} tools: edit it (objective, prohibited, approvals), then sign it")
    return 0


def _verify_log(a: argparse.Namespace) -> int:
    from .shared.record import verify_log

    if not Path(a.log).exists():
        print(f"FAIL  {a.log}: no such file")
        return 1
    ok, n, msg = verify_log(a.log)
    print(f"{'OK' if ok else 'FAIL'}  {n} records  chain: {msg}")
    if not ok:
        return 1
    first = json.loads(Path(a.log).read_text().splitlines()[0]) if n else {}
    if first.get("map_version") == "0.2":  # log states (§7.5): complete, open or broken
        from .shared.record import log_state, verify_checkpoint, verify_close, verify_receipt

        recs = [json.loads(x) for x in Path(a.log).read_text().splitlines() if x.strip()]
        cok, cmsg = verify_close(recs)
        if not cok:
            print(f"FAIL  closing record: {cmsg}")
        rcpt = json.loads(Path(a.receipt).read_text()) if a.receipt else None
        if rcpt is not None:
            closed = bool(recs) and recs[-1].get("close") is not None
            rok, rmsg = verify_receipt(a.log, rcpt)
            if not rok and verify_checkpoint(a.log, rcpt)[0]:
                rok, rmsg = verify_checkpoint(a.log, rcpt)
                rmsg += "" if not closed else " (a checkpoint; the closing record covers the rest)"
            print(f"{'OK' if rok else 'FAIL'}  receipt: {rmsg}")
        st = log_state(a.log, rcpt)
        extra = f", anchored up to {st['anchored']}" if st.get("anchored") else ""
        print(f"{'OK' if st['state'] != 'broken' else 'FAIL'}  log {st['state']}{extra}")
        if st["state"] == "broken":
            return 1
    elif a.receipt:
        print("FAIL  receipt: receipts are defined for MAP 0.2 logs")
        return 1
    if a.validate:
        try:
            from map_validate import v02
        except ImportError:
            print("--validate needs map-validate (pip install map-validate, or from a map checkout)", file=sys.stderr)
            return 2
        recs = [json.loads(x) for x in Path(a.log).read_text().splitlines()]
        if recs and recs[0].get("map_version") != "0.2":
            print(f"map-validate checks MAP 0.2 logs; this one is {recs[0].get('map_version')!r} (chain checked above)")
            return 0
        findings = v02.log_findings(recs, complete=not a.incomplete)
        for f in findings:
            print(f"  {f.code}  {f.path}  {f.message}")
        print(f"{'OK' if not findings else 'FAIL'}  map-validate: {len(findings)} findings")
        return 1 if findings else 0
    return 0


def _audit(a: argparse.Namespace) -> int:
    from .audit import main

    return main(a.folders)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="mactp", description="MAP: mandates, keys and records.")
    sub = p.add_subparsers(dest="cmd", required=True)

    k = sub.add_parser("keygen", help="make an ed25519 key pair")
    k.add_argument("out", help="private key file to write (the public key goes beside it)")
    k.add_argument("--force", action="store_true")
    k.set_defaults(fn=_keygen)

    m = sub.add_parser("mandate", help="sign, verify, show, derive or draft a mandate").add_subparsers(dest="mcmd", required=True)
    s = m.add_parser("sign")
    s.add_argument("mandate")
    s.add_argument("--key", required=True)
    s.add_argument("--signer", help="who signs (a URI); default: the key's did:key")
    s.add_argument("--out")
    s.add_argument("--derive", action="store_true", help="derive the authority section from the text first (phrasing/v1)")
    s.set_defaults(fn=_sign)
    v = m.add_parser("verify")
    v.add_argument("mandate")
    v.add_argument("--key")
    v.add_argument("--pubkey")
    v.set_defaults(fn=_verify)
    sh = m.add_parser("show")
    sh.add_argument("mandate")
    sh.set_defaults(fn=_show)
    de = m.add_parser("derive", help="derive a text-first mandate's grants, tiers, forbid and ask (phrasing/v1)")
    de.add_argument("mandate")
    de.add_argument("--out", help="write the derived mandate here (JSON); default: print it")
    de.set_defaults(fn=_derive)
    dr = m.add_parser("draft", help="draft a standing MANDATE.md from an MCP tools/list result")
    dr.add_argument("tools", help="JSON: a tools/list result, a JSON-RPC response holding one, or a list of tools")
    dr.add_argument("--out", default="MANDATE.md")
    dr.add_argument("--id", default="standing/agent/v1")
    dr.add_argument("--principal", default="TODO: who you are")
    dr.add_argument("--server", help="the tool server's name, for the draft's title and notes")
    dr.add_argument("--model", help="a model (provider:model) to suggest critical arguments; needs mactp[llm]")
    dr.add_argument("--force", action="store_true")
    dr.set_defaults(fn=_draft)

    vl = sub.add_parser("verify-log", help="check a record log's hash chain")
    vl.add_argument("log")
    vl.add_argument("--validate", action="store_true", help="also run map-validate's log checks (MAP 0.2)")
    vl.add_argument("--incomplete", action="store_true", help="a run still in progress: skip the missing-outcome check")
    vl.add_argument("--receipt", help="the run's receipt (JSON, from run.close()) or a checkpoint taken during the run: the log must still match it")
    vl.set_defaults(fn=_verify_log)

    au = sub.add_parser("audit", help="audit run folders (records, mandates, keys)")
    au.add_argument("folders", nargs="+")
    au.set_defaults(fn=_audit)

    ve = sub.add_parser("version")
    ve.set_defaults(fn=lambda a: print(f"mactp {__version__}") or 0)

    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = ["main"]
