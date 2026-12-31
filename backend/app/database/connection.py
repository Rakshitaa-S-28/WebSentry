"""MongoDB connection manager with lifecycle and graceful failure handling.

Supports BOTH local MongoDB (``mongodb://localhost:27017``) and MongoDB Atlas
(``mongodb+srv://...``) purely through the ``MONGODB_URI`` environment variable
— no application code changes are required to switch environments.
"""

from __future__ import annotations

import logging
from typing import Any

from pymongo import MongoClient
from pymongo.errors import ConfigurationError, PyMongoError

from app.config.settings import Settings, settings as default_settings
from app.database.collections import ensure_indexes
from app.utils.security import mask_mongodb_uri

logger = logging.getLogger(__name__)


class DatabaseUnavailableError(RuntimeError):
    """Raised when a DB operation is attempted while MongoDB is unavailable."""


class MongoDBManager:
    """Manages a single reusable PyMongo client for the FastAPI application."""

    def __init__(self, app_settings: Settings = default_settings) -> None:
        self._settings = app_settings
        self._client: MongoClient[dict[str, Any]] | None = None
        self._database: Any = None
        self._connected: bool = False
        self._last_error: str | None = None

    @property
    def is_configured(self) -> bool:
        """Return True when ``MONGODB_URI`` is set to a non-empty value."""
        return bool(self._settings.mongodb_uri.strip())

    @property
    def is_connected(self) -> bool:
        """Return True if the last ping/connection succeeded."""
        return self._connected and self._database is not None

    @property
    def database_name(self) -> str:
        return self._settings.mongodb_db_name

    def connect(self) -> bool:
        """Attempt to initialize the MongoDB client, verify with ping, and ensure indexes.

        Failures are handled gracefully (never crashing FastAPI startup and
        never logging raw credentials).
        """
        uri = self._settings.mongodb_uri.strip()
        if not uri:
            self._connected = False
            self._last_error = "MONGODB_URI is not configured."
            logger.info("MongoDB not configured; starting backend without DB connection.")
            return False

        masked = mask_mongodb_uri(uri)
        client: MongoClient[dict[str, Any]] | None = None
        try:
            client = MongoClient(
                uri,
                serverSelectionTimeoutMS=self._settings.mongodb_server_selection_timeout_ms,
                connectTimeoutMS=self._settings.mongodb_connect_timeout_ms,
                socketTimeoutMS=self._settings.mongodb_socket_timeout_ms,
                tz_aware=True,
                appname=self._settings.app_name,
            )
            client.admin.command("ping")
            database = client[self._settings.mongodb_db_name]
            ensure_indexes(database)

            self._client = client
            self._database = database
            self._connected = True
            self._last_error = None
            logger.info(
                "Connected to MongoDB (%s, db=%s) and ensured indexes.",
                masked,
                self._settings.mongodb_db_name,
            )
            return True
        except (ConfigurationError, PyMongoError, ValueError) as exc:
            if client is not None and self._client is not client:
                try:
                    client.close()
                except Exception:
                    pass
            self.disconnect()
            self._connected = False
            # Keep error description sanitized without echoing credentials/URI.
            self._last_error = f"MongoDB connection failed ({type(exc).__name__})."
            logger.warning(
                "Failed to connect to MongoDB (%s): %s",
                masked,
                type(exc).__name__,
            )
            return False

    def disconnect(self) -> None:
        """Close the MongoDB client cleanly if open."""
        if self._client is not None:
            try:
                self._client.close()
            except Exception:
                logger.warning("Error closing MongoDB client.")
        self._client = None
        self._database = None
        self._connected = False

    def ping(self) -> bool:
        """Actively verify live MongoDB connectivity."""
        if self._client is None:
            self._connected = False
            if not self.is_configured:
                self._last_error = "MONGODB_URI is not configured."
            return False
        try:
            self._client.admin.command("ping")
            self._connected = True
            self._last_error = None
            return True
        except PyMongoError as exc:
            self._connected = False
            self._last_error = f"MongoDB ping failed ({type(exc).__name__})."
            return False

    def get_database(self) -> Any:
        """Return the active database handle or raise ``DatabaseUnavailableError``."""
        if self._database is None or not self._connected:
            raise DatabaseUnavailableError(
                "Database is not configured or currently unavailable."
            )
        return self._database

    def health_status(self) -> dict[str, object]:
        """Return a safe, secret-free snapshot of database connectivity."""
        if not self.is_configured:
            return {
                "configured": False,
                "connected": False,
                "status": "not_configured",
                "database_name": self.database_name,
                "message": "Set MONGODB_URI in your environment or .env file to enable persistence.",
            }

        connected = self.ping()
        if connected:
            return {
                "configured": True,
                "connected": True,
                "status": "connected",
                "database_name": self.database_name,
                "message": "MongoDB connection is active.",
            }

        return {
            "configured": True,
            "connected": False,
            "status": "unavailable",
            "database_name": self.database_name,
            "message": self._last_error or "MongoDB is currently unreachable.",
        }


db_manager = MongoDBManager()
