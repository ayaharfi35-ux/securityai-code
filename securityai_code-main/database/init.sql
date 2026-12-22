-- SecureCode-AI PostgreSQL Initialization Script
-- Note: Schema migrations are managed by Alembic (`alembic upgrade head`).
-- This script ensures required PostgreSQL extensions and initial database setup.

CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pgcrypto";
