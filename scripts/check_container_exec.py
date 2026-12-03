#!/usr/bin/env python3
"""Static check: no packetsafari-ops call may run a shell tool inside a shell-less product image.

The Go app, worker and engine images (FROM scratch) contain only their binary: `compose exec app tar ...` fails at
run time (gate run 9, 3 Dec 2026: the off-site backup gave restic an empty stream). Every `exec`/`run` into a
container must therefore either
  * target a service whose image has the tool: postgres (psql, pg_dump, sh), the storage shell service
    (`storage_shell_service(...)`), the proxy (nginx, wget), or app-init/app/worker/engine running their own binary
    (`"app-init"`, `"/packetsafari-api"`, `"/packetsafari-worker"`, `"/usr/local/bin/packet-engine"`), or
  * carry an `# exec-ok: <reason>` note on the call line or one of the two lines above (e.g. Python-set-only paths).
Exit 1 lists the offending lines. Run by build_local_release.py before anything is built.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

CALL = re.compile(r'"exec",|docker_compose_exec\(|docker_compose_run\(|docker_exec_backend\(|"run", "--rm"|\["docker", "run"')
ALLOWED = ('"postgres"', "packetsafari-postgres", "storage_shell_service(", '"app-init"', '"/packetsafari-api"',
           '"/packetsafari-worker"', '"/usr/local/bin/packet-engine"', 'docker("exec", proxy,')


def scan(root: Path) -> list[str]:
    bad = []
    for path in sorted((root / "packetsafari_onprem").glob("*.py")):
        lines = path.read_text(encoding="utf-8").splitlines()
        for i, line in enumerate(lines):
            stripped = line.strip()
            if not CALL.search(line) or stripped.startswith(("def ", "#")):
                continue
            window = " ".join(lines[i:i + 4])
            notes = " ".join(lines[max(0, i - 2):i + 1])
            if any(token in window for token in ALLOWED) or "exec-ok:" in notes:
                continue
            bad.append(f"{path.relative_to(root)}:{i + 1}: {stripped[:140]}")
    return bad


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    bad = scan(root)
    if bad:
        print("container exec check: calls into a product container without an allowed service, binary or "
              "`# exec-ok:` note (the Go images have no shell):", file=sys.stderr)
        for entry in bad:
            print("  " + entry, file=sys.stderr)
        return 1
    print("container exec check: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
