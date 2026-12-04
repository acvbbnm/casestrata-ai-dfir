"""A stand-in for readpst (tests/test_core_sprint3_tools.py): ``fake_readpst.py SEEN -q -D -o FOLDER INPUT`` writes the
folders of a mailbox into FOLDER (which must be there) as readpst does by default, an mbox file per folder: Inbox (two
messages), Deleted Items (one, its last line with no line break) and a Contacts file that is no mbox. It adds what it
was started with to SEEN (a JSON list). ``-V`` prints readpst's version line.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

INBOX = (b"From a@example.com Mon Nov 30 10:00:00 2026\n"
         b"From: Kim <a@example.com>\nTo: b@example.com\nSubject: invoice\nDate: Mon, 30 Nov 2026 10:00:00 +0000\n"
         b"Message-ID: <1@example.com>\n\nplease open the attachment\n\n"
         b"From c@example.net Mon Nov 30 11:00:00 2026\n"
         b"From: Lee <c@example.net>\nTo: b@example.com\nSubject: re: invoice\nDate: Mon, 30 Nov 2026 11:00:00 +0000\n"
         b"Message-ID: <2@example.net>\n\nsent\n")
DELETED = (b"From x@evil.example Mon Nov 30 12:00:00 2026\n"
           b"From: X <x@evil.example>\nTo: b@example.com\nSubject: password reset\n"
           b"Date: Mon, 30 Nov 2026 12:00:00 +0000\nMessage-ID: <3@evil.example>\n\nclick here")


def main(argv: list[str]) -> int:
    if argv == ["-V"]:
        print("ReadPST / LibPST v0.6.76")
        return 0
    seen, *args = argv
    calls = json.loads(Path(seen).read_text(encoding="utf-8")) if Path(seen).exists() else []
    calls.append({"argv": args, "cwd": os.getcwd(), "env_names": sorted(os.environ)})
    Path(seen).write_text(json.dumps(calls), encoding="utf-8")
    folder = Path(args[args.index("-o") + 1])
    if not folder.is_dir():
        sys.stderr.write(f"readpst: cannot change to output dir {folder}\n")
        return 1
    assert Path(args[-1]).is_file()
    (folder / "Inbox").write_bytes(INBOX)
    (folder / "Deleted Items").write_bytes(DELETED)
    (folder / "Contacts").write_bytes(b"BEGIN:VCARD\nFN:Kim\nEND:VCARD\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
