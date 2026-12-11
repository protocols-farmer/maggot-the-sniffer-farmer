-- --- 1. NUCLEAR CLEANUP ---
DROP TABLE IF EXISTS report_chats CASCADE;
DROP TABLE IF EXISTS ai_token_logs CASCADE;
DROP TABLE IF EXISTS scan_findings CASCADE;
DROP TABLE IF EXISTS scan_reports CASCADE;
DROP TABLE IF EXISTS audit_logs CASCADE;
DROP TABLE IF EXISTS system_settings CASCADE;
DROP TABLE IF EXISTS refresh_tokens CASCADE;
DROP TABLE IF EXISTS users CASCADE;
DROP TYPE IF EXISTS chat_role CASCADE;
DROP TYPE IF EXISTS user_role CASCADE;
DROP FUNCTION IF EXISTS set_updated_at CASCADE;

-- --- 2. CORE SETUP ---
-- Enum types
CREATE TYPE user_role AS ENUM ('user', 'admin', 'super_admin');
CREATE TYPE chat_role AS ENUM ('user', 'ai');

-- --- 3. UTILITY FUNCTIONS ---
CREATE OR REPLACE FUNCTION set_updated_at() RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = CURRENT_TIMESTAMP;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- --- 4. THE USERS TABLE ---
CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username VARCHAR(20) UNIQUE NOT NULL CHECK (char_length(username) >= 3),
    profile_title VARCHAR(100) DEFAULT 'Member',
    avatar_url VARCHAR(2048) DEFAULT 'https://res.cloudinary.com/dhr9zmb3i/image/upload/v1782114895/avatar-fallback_jnzqae.jpg',
    password_hash VARCHAR(255) NOT NULL CHECK (char_length(password_hash) >= 60),
    role user_role NOT NULL DEFAULT 'user',
    has_system_ai_access BOOLEAN NOT NULL DEFAULT false,
    prefer_system_ai_key BOOLEAN NOT NULL DEFAULT false,
    gemini_api_key TEXT, -- Encrypted at rest in Node.js using AES-256-GCM (gcm:v1)
    claude_api_key TEXT, -- Encrypted at rest in Node.js using AES-256-GCM (gcm:v1)
    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
);

-- --- 5. THE REFRESH TOKENS TABLE (SERIOUS AUTH) ---
CREATE TABLE refresh_tokens (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash VARCHAR(255) NOT NULL UNIQUE,
    parent_token_id UUID REFERENCES refresh_tokens(id) ON DELETE SET NULL,
    family_id UUID NOT NULL DEFAULT gen_random_uuid(),
    is_revoked BOOLEAN NOT NULL DEFAULT false,
    revoked_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ NOT NULL,
    user_agent VARCHAR(1024),
    ip_address VARCHAR(45),
    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
);

-- --- 6. THE SYSTEM SETTINGS TABLE ---
CREATE TABLE system_settings (
    id INTEGER PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    is_maintenance BOOLEAN NOT NULL DEFAULT false,
    maintenance_message VARCHAR(500) NOT NULL
        CHECK (char_length(maintenance_message) BETWEEN 10 AND 500)
        DEFAULT 'System is under maintenance. Protocols are being updated.',

    allow_global_gemini BOOLEAN NOT NULL DEFAULT false,
    allow_global_claude BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
    updated_by UUID REFERENCES users(id) ON DELETE SET NULL
);

INSERT INTO system_settings (id, is_maintenance, allow_global_gemini, allow_global_claude)
VALUES (1, false, false, false);

-- --- 7. THE AUDIT LOGS TABLE ---
CREATE TABLE audit_logs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    admin_id UUID REFERENCES users(id) ON DELETE SET NULL,
    admin_username VARCHAR(20) NOT NULL,
    action VARCHAR(100) NOT NULL,
    details TEXT NOT NULL,
    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,

    search_vector tsvector GENERATED ALWAYS AS (
        setweight(to_tsvector('english', coalesce(action, '')), 'A') ||
        setweight(to_tsvector('english', coalesce(admin_username, '')), 'B') ||
        setweight(to_tsvector('english', coalesce(details, '')), 'C')
    ) STORED
);

-- --- 8. THE AI SCAN REPORTS TABLE ---
CREATE TABLE scan_reports (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    target_url VARCHAR(2048) NOT NULL CHECK (char_length(target_url) <= 2048),
    scan_type VARCHAR(20) NOT NULL CHECK (scan_type IN ('url', 'repo')),
    ai_provider VARCHAR(50) NOT NULL DEFAULT 'gemini',
    ai_model VARCHAR(50) NOT NULL DEFAULT 'gemini-4-hydrogen',
    key_type VARCHAR(20) NOT NULL DEFAULT 'global' CHECK (key_type IN ('global', 'personal')),

    status VARCHAR(20) NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'processing', 'completed', 'failed', 'cancelled')),
    status_message TEXT,

    engine_warnings TEXT[] DEFAULT '{}',
    scanned_by UUID REFERENCES users(id) ON DELETE SET NULL,
    total_chunks INTEGER NOT NULL DEFAULT 0,
    completed_chunks INTEGER NOT NULL DEFAULT 0,
    recovery_attempts INTEGER NOT NULL DEFAULT 0,
    raw_findings_cache JSONB,
    raw_findings_context_cache TEXT,
    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
);

-- --- 9. THE AI SCAN FINDINGS TABLE ---
CREATE TABLE scan_findings (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    report_id UUID NOT NULL REFERENCES scan_reports(id) ON DELETE CASCADE,
    file_path VARCHAR(1024) CHECK (char_length(file_path) <= 1024),
    vulnerability_name VARCHAR(150) NOT NULL CHECK (char_length(vulnerability_name) BETWEEN 2 AND 150),
    severity VARCHAR(20) NOT NULL CHECK (severity IN ('Low', 'Medium', 'High', 'Critical')),
    code_snippet TEXT,
    ai_explanation TEXT NOT NULL,
    how_to_trigger TEXT NOT NULL,
    ai_fix_suggestion TEXT NOT NULL,
    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,

    search_vector tsvector GENERATED ALWAYS AS (
        setweight(to_tsvector('english', coalesce(vulnerability_name, '')), 'A') ||
        setweight(to_tsvector('english', coalesce(file_path, '')), 'B') ||
        setweight(to_tsvector('english', coalesce(ai_explanation, '')), 'C')
    ) STORED
);

-- --- 10. THE AI TOKEN LOGS TABLE ---
CREATE TABLE ai_token_logs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    admin_id UUID REFERENCES users(id) ON DELETE SET NULL,
    model_used VARCHAR(50) NOT NULL DEFAULT 'gemini-4-hydrogen',
    prompt_tokens INTEGER NOT NULL CHECK (prompt_tokens >= 0),
    completion_tokens INTEGER NOT NULL CHECK (completion_tokens >= 0),
    total_tokens INTEGER NOT NULL CHECK (total_tokens >= 0),
    action_type VARCHAR(50) NOT NULL CHECK (action_type IN ('URL_SCAN', 'REPO_SCAN', 'CHAT')),
    key_type VARCHAR(20) NOT NULL DEFAULT 'global' CHECK (key_type IN ('global', 'personal')),
    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
);

-- --- 11. THE REPORT CHATS TABLE ---
CREATE TABLE report_chats (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    report_id UUID NOT NULL REFERENCES scan_reports(id) ON DELETE CASCADE,
    finding_id UUID NOT NULL REFERENCES scan_findings(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role chat_role NOT NULL,
    message TEXT NOT NULL CHECK (char_length(trim(message)) > 0 AND char_length(message) <= 100000),
    key_type VARCHAR(20) NOT NULL DEFAULT 'global' CHECK (key_type IN ('global', 'personal')),
    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
);

-- --- 12. PERFORMANCE INDEXES ---
-- Audit Optimization Indexes
CREATE INDEX idx_audit_logs_search ON audit_logs USING GIN(search_vector);
CREATE INDEX idx_audit_logs_created_at ON audit_logs(created_at DESC);

-- Scanner Optimization Indexes
CREATE INDEX idx_scan_reports_scanned_by ON scan_reports(scanned_by);
CREATE INDEX idx_scan_reports_created_at ON scan_reports(created_at DESC);
CREATE INDEX idx_scan_reports_status ON scan_reports(status);
CREATE INDEX idx_scan_findings_report_id ON scan_findings(report_id);
CREATE INDEX idx_scan_findings_search ON scan_findings USING GIN(search_vector);
CREATE INDEX idx_ai_token_logs_admin_id ON ai_token_logs(admin_id);

-- Chat Optimization Index
CREATE INDEX idx_report_chats_finding_id_time ON report_chats(finding_id, created_at ASC);

-- Auth Optimization Indexes
CREATE UNIQUE INDEX idx_users_username_lower ON users (lower(username));
CREATE INDEX idx_refresh_tokens_user_id ON refresh_tokens(user_id);
CREATE INDEX idx_refresh_tokens_token_hash ON refresh_tokens(token_hash);
CREATE INDEX idx_refresh_tokens_family_id ON refresh_tokens(family_id);
CREATE INDEX idx_refresh_tokens_expires_at ON refresh_tokens(expires_at);

-- --- 13. AUTOMATION TRIGGERS ---
CREATE TRIGGER trigger_update_users_timestamp
    BEFORE UPDATE ON users
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TRIGGER trigger_update_settings_timestamp
    BEFORE UPDATE ON system_settings
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TRIGGER trigger_update_scan_reports_timestamp
    BEFORE UPDATE ON scan_reports
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
