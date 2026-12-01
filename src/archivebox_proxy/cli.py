"""Locate the wheel's native executable and replace this installer entry point."""

import os
import shutil
import sys
from pathlib import Path


def default_engine():
    package = Path(__file__).resolve().parent
    bundled = package / "engine/archivebox-proxy-engine"
    if bundled.is_file():
        return str(bundled)
    development = package.parents[1] / "target/debug/archivebox-proxy-engine"
    if development.is_file():
        return str(development)
    return shutil.which("archivebox-proxy-engine") or str(bundled)


def main():
    arguments = sys.argv[1:]
    executable = os.environ.get("PROXY_ENGINE") or default_engine()
    if "--engine" in arguments:
        index = arguments.index("--engine")
        if index + 1 >= len(arguments):
            raise SystemExit("--engine requires an executable")
        executable = arguments[index + 1]
        del arguments[index : index + 2]
    executable = shutil.which(executable)
    if executable is None and (
        "--export-ca" in arguments or os.environ.get("PROXY_EXPORT_CA")
    ):
        # Export uses the installed runtime even if a development engine override
        # disappeared; the native CLI reads only the existing public certificate.
        executable = shutil.which(default_engine())
    if executable is None:
        raise SystemExit(
            "ArchiveBox Proxy is missing its executable. Reinstall archivebox-proxy for this platform."
        )
    os.execv(executable, [executable, *arguments])


if __name__ == "__main__":
    main()
