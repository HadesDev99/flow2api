"""Flow2API - Main Entry Point"""

import os

import uvicorn
from src.main import app

if __name__ == "__main__":
    from src.core.config import config

    host = os.environ.get("HOST", config.server_host)
    port = int(os.environ.get("PORT", config.server_port))
    uvicorn.run("src.main:app", host=host, port=port, reload=False)
