#!/usr/bin/env python3
"""
SentrySearch API Server Launcher

Launch the FastAPI server for frontend integration.
Optimized for development and Vercel deployment.
"""

import logging
import os
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

# Import and run the API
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
        reload=False,  # Disable reload in production
        log_level="info",
    )
