"""Validated process count and the same aggregate resource budgets used by each worker."""

import uvicorn
from pydantic import ValidationError

from app.core.config import Settings


def main() -> None:
    try:
        config = Settings()
    except ValidationError:
        raise SystemExit("Invalid Xarionix configuration; run the configuration validator") from None
    uvicorn.run(
        "app.main:create_app",
        factory=True,
        # Container listener. The development port is published on loopback.
        host="0.0.0.0",  # nosec B104
        port=8000,
        workers=config.core_workers,
        access_log=False,
        server_header=False,
        proxy_headers=False,
        timeout_graceful_shutdown=20,
    )


if __name__ == "__main__":
    main()
