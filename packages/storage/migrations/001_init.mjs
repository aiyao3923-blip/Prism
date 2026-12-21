// Spectra v2 初始 Schema 迁移：16 张 STRICT 表与全部索引
export const migration001 = {
  version: 1,
  name: '001_init',
  sql: `
-- 1. schema_migrations
CREATE TABLE IF NOT EXISTS schema_migrations (
  version INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  checksum TEXT NOT NULL,
  applied_at TEXT NOT NULL
) STRICT;

-- 2. settings
CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value_json TEXT NOT NULL,
  updated_at TEXT NOT NULL
) STRICT;

-- 3. secrets (AES-256-GCM 密文金库，仅存密文与元数据，绝不存主密钥或审计 HMAC 密钥)
CREATE TABLE IF NOT EXISTS secrets (
  id TEXT PRIMARY KEY,
  purpose TEXT NOT NULL,
  key_id TEXT NOT NULL,
  alg TEXT NOT NULL,
  iv_b64 TEXT NOT NULL,
  tag_b64 TEXT NOT NULL,
  ciphertext_b64 TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS idx_secrets_purpose ON secrets(purpose);
CREATE INDEX IF NOT EXISTS idx_secrets_key_id ON secrets(key_id);

-- 4. kernels
CREATE TABLE IF NOT EXISTS kernels (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  version TEXT NOT NULL,
  major_version INTEGER NOT NULL,
  channel TEXT NOT NULL DEFAULT 'stable',
  install_path TEXT NOT NULL,
  executable_path TEXT NOT NULL,
  sha256 TEXT,
  source_url TEXT,
  status TEXT NOT NULL DEFAULT 'ready',
  is_default INTEGER NOT NULL DEFAULT 0 CHECK (is_default IN (0, 1)),
  installed_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS idx_kernels_status ON kernels(status);
CREATE INDEX IF NOT EXISTS idx_kernels_default ON kernels(is_default);

-- 5. extensions
CREATE TABLE IF NOT EXISTS extensions (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  version TEXT NOT NULL DEFAULT '',
  manifest_version INTEGER NOT NULL DEFAULT 3,
  source_path TEXT NOT NULL,
  checksum TEXT,
  enabled_global INTEGER NOT NULL DEFAULT 0 CHECK (enabled_global IN (0, 1)),
  added_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS idx_extensions_source_path ON extensions(source_path);
CREATE INDEX IF NOT EXISTS idx_extensions_enabled_global ON extensions(enabled_global);

-- 6. profiles
CREATE TABLE IF NOT EXISTS profiles (
  id TEXT PRIMARY KEY,
  serial_number INTEGER NOT NULL UNIQUE,
  name TEXT NOT NULL,
  group_name TEXT NOT NULL DEFAULT '',
  color TEXT NOT NULL DEFAULT '#3b82f6',
  note TEXT NOT NULL DEFAULT '',
  favorite INTEGER NOT NULL DEFAULT 0 CHECK (favorite IN (0, 1)),
  kernel_id TEXT REFERENCES kernels(id) ON DELETE SET NULL,
  proxy_type TEXT NOT NULL DEFAULT 'direct',
  proxy_host TEXT NOT NULL DEFAULT '',
  proxy_port INTEGER NOT NULL DEFAULT 0,
  proxy_secret_id TEXT REFERENCES secrets(id) ON DELETE SET NULL,
  proxy_meta_json TEXT NOT NULL DEFAULT '{}',
  fingerprint_json TEXT NOT NULL DEFAULT '{}',
  window_json TEXT NOT NULL DEFAULT '{}',
  start_urls_json TEXT NOT NULL DEFAULT '[]',
  tags_json TEXT NOT NULL DEFAULT '[]',
  last_launched_at TEXT,
  deleted_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS idx_profiles_group ON profiles(group_name);
CREATE INDEX IF NOT EXISTS idx_profiles_deleted ON profiles(deleted_at);
CREATE INDEX IF NOT EXISTS idx_profiles_favorite ON profiles(favorite);
CREATE INDEX IF NOT EXISTS idx_profiles_kernel ON profiles(kernel_id);
CREATE INDEX IF NOT EXISTS idx_profiles_proxy_secret ON profiles(proxy_secret_id);

-- 7. profile_extensions
CREATE TABLE IF NOT EXISTS profile_extensions (
  profile_id TEXT NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
  extension_id TEXT NOT NULL REFERENCES extensions(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL,
  PRIMARY KEY (profile_id, extension_id)
) STRICT;

CREATE INDEX IF NOT EXISTS idx_profile_extensions_ext ON profile_extensions(extension_id);

-- 8. idempotency_keys
CREATE TABLE IF NOT EXISTS idempotency_keys (
  scope TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  request_hash TEXT NOT NULL,
  status_code INTEGER NOT NULL,
  response_json TEXT NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  PRIMARY KEY (scope, idempotency_key)
) STRICT;

CREATE INDEX IF NOT EXISTS idx_idempotency_expires ON idempotency_keys(expires_at);

-- 9. api_tokens
CREATE TABLE IF NOT EXISTS api_tokens (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  scope TEXT NOT NULL DEFAULT 'control',
  capabilities_json TEXT NOT NULL DEFAULT '[]',
  allowed_profiles_json TEXT NOT NULL DEFAULT '["*"]',
  rate_limit_per_min INTEGER NOT NULL DEFAULT 120,
  revoked_at TEXT,
  expires_at TEXT,
  last_used_at TEXT,
  created_at TEXT NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS idx_api_tokens_scope ON api_tokens(scope);
CREATE INDEX IF NOT EXISTS idx_api_tokens_revoked ON api_tokens(revoked_at);

-- 10. mcp_profile_permissions
CREATE TABLE IF NOT EXISTS mcp_profile_permissions (
  profile_id TEXT PRIMARY KEY REFERENCES profiles(id) ON DELETE CASCADE,
  enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
  capabilities_json TEXT NOT NULL DEFAULT '["read"]',
  domain_allow_json TEXT NOT NULL DEFAULT '[]',
  domain_block_json TEXT NOT NULL DEFAULT '[]',
  require_hitl_json TEXT NOT NULL DEFAULT '[]',
  updated_at TEXT NOT NULL
) STRICT;

-- 11. scheduled_tasks
CREATE TABLE IF NOT EXISTS scheduled_tasks (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  profile_id TEXT NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
  task_kind TEXT NOT NULL DEFAULT 'profile_action',
  payload_json TEXT NOT NULL DEFAULT '{}',
  schedule_kind TEXT NOT NULL DEFAULT 'cron',
  schedule_expr TEXT NOT NULL,
  timezone TEXT NOT NULL DEFAULT 'Etc/UTC',
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
  missed_policy TEXT NOT NULL DEFAULT 'skip',
  concurrency_policy TEXT NOT NULL DEFAULT 'forbid',
  idempotent INTEGER NOT NULL DEFAULT 0 CHECK (idempotent IN (0, 1)),
  timeout_ms INTEGER NOT NULL DEFAULT 60000,
  max_retries INTEGER NOT NULL DEFAULT 0,
  retry_base_delay_ms INTEGER NOT NULL DEFAULT 5000,
  retry_backoff_factor REAL NOT NULL DEFAULT 2.0,
  on_failure_action TEXT NOT NULL DEFAULT 'none',
  next_run_at TEXT,
  last_run_id TEXT,
  last_run_at TEXT,
  last_outcome TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS idx_scheduled_tasks_profile ON scheduled_tasks(profile_id);
CREATE INDEX IF NOT EXISTS idx_scheduled_tasks_due ON scheduled_tasks(enabled, next_run_at);

-- 12. task_runs (含分布式租约、心跳与 fencing_token 围栏防迟到脏写)
CREATE TABLE IF NOT EXISTS task_runs (
  id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL REFERENCES scheduled_tasks(id) ON DELETE CASCADE,
  profile_id TEXT NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
  trigger_kind TEXT NOT NULL DEFAULT 'scheduled',
  scheduled_at TEXT NOT NULL,
  state TEXT NOT NULL DEFAULT 'queued' CHECK (state IN ('queued', 'running', 'retry_wait', 'succeeded', 'failed', 'cancelled', 'dlq')),
  attempt INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL DEFAULT 1,
  next_attempt_at TEXT,
  lease_owner TEXT,
  lease_expires_at TEXT,
  heartbeat_at TEXT,
  fencing_token INTEGER NOT NULL DEFAULT 0,
  current_step_idx INTEGER NOT NULL DEFAULT 0,
  context_json TEXT NOT NULL DEFAULT '{}',
  result_json TEXT,
  error_code TEXT,
  error_message TEXT,
  started_at TEXT,
  finished_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS idx_task_runs_task ON task_runs(task_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_task_runs_profile ON task_runs(profile_id, state);
CREATE INDEX IF NOT EXISTS idx_task_runs_claim ON task_runs(state, next_attempt_at, lease_expires_at);
CREATE INDEX IF NOT EXISTS idx_task_runs_fencing ON task_runs(id, fencing_token);

-- 13. task_step_logs
CREATE TABLE IF NOT EXISTS task_step_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id TEXT NOT NULL REFERENCES task_runs(id) ON DELETE CASCADE,
  attempt INTEGER NOT NULL DEFAULT 1,
  step_index INTEGER NOT NULL,
  step_id TEXT NOT NULL DEFAULT '',
  step_type TEXT NOT NULL,
  status TEXT NOT NULL,
  duration_ms INTEGER NOT NULL DEFAULT 0,
  output_json TEXT,
  error_text TEXT,
  started_at TEXT NOT NULL,
  finished_at TEXT
) STRICT;

CREATE INDEX IF NOT EXISTS idx_task_step_logs_run ON task_step_logs(run_id, attempt, step_index);

-- 14. audit_events (HMAC-SHA256 防篡改审计链)
CREATE TABLE IF NOT EXISTS audit_events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  event_id TEXT NOT NULL UNIQUE,
  occurred_at TEXT NOT NULL,
  category TEXT NOT NULL,
  actor_type TEXT NOT NULL,
  actor_id TEXT NOT NULL,
  action TEXT NOT NULL,
  resource_type TEXT NOT NULL DEFAULT '',
  resource_id TEXT NOT NULL DEFAULT '',
  outcome TEXT NOT NULL,
  detail_json TEXT NOT NULL DEFAULT '{}',
  prev_hmac TEXT NOT NULL,
  event_hmac TEXT NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS idx_audit_events_occurred ON audit_events(occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_events_category ON audit_events(category, occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_events_resource ON audit_events(resource_type, resource_id);

-- 15. hitl_requests (无状态 MRTR 审批防重放/防篡改/防串话)
CREATE TABLE IF NOT EXISTS hitl_requests (
  id TEXT PRIMARY KEY,
  request_hash TEXT NOT NULL,
  principal_id TEXT NOT NULL,
  profile_id TEXT,
  tool TEXT NOT NULL,
  risk_summary TEXT NOT NULL,
  decision TEXT NOT NULL DEFAULT 'pending' CHECK (decision IN ('pending', 'approved_once', 'approved_session', 'denied', 'expired')),
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  created_at TEXT NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS idx_hitl_requests_decision ON hitl_requests(decision, expires_at);
CREATE INDEX IF NOT EXISTS idx_hitl_requests_hash ON hitl_requests(request_hash);

-- 16. legacy_migration_quarantine (旧数据损坏记录隔离表)
CREATE TABLE IF NOT EXISTS legacy_migration_quarantine (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  source_file TEXT NOT NULL,
  raw_redacted_json TEXT NOT NULL,
  reason TEXT NOT NULL,
  quarantined_at TEXT NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS idx_legacy_quarantine_source ON legacy_migration_quarantine(source_file);
`,
}

export const MIGRATIONS = [migration001]
