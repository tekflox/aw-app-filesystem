"""Container entrypoint: clean up stale mounts, then serve the control API."""
import os

import uvicorn

from .api import build_app


def main() -> None:  # pragma: no cover - process entry
    uvicorn.run(build_app(), host="0.0.0.0", port=int(os.environ.get("FS_PORT", "8090")))


if __name__ == "__main__":  # pragma: no cover
    main()
