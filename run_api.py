#!/usr/bin/env python3
"""Launch the SentrySearch API server."""

import logging
import os
from dotenv import load_dotenv

load_dotenv()

if __name__ == "__main__":
    import uvicorn
    from src.api.main import app

    port = int(os.getenv("PORT", 8001))
    logging.basicConfig()
    logger = logging.getLogger("sentrysearch.launcher")
    logger.setLevel(logging.INFO)
    logger.info(
        "Starting SentrySearch API on port %d. Docs http://localhost:%d/api/docs "
        "Health http://localhost:%d/api/health",
        port,
        port,
        port,
    )

    uvicorn.run(
        app,
        # Railway routes traffic to the container interface.
        host="0.0.0.0",  # nosec B104
        port=port,
    )
