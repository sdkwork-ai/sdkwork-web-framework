//! Redis-backed L2 publication and leases for the framework deploy admission
//! cache. Owners publish whole snapshots under an epoch-checked lease; readers
//! check lease/generation freshness and fail closed on invalid records.
//!
//! This module contains no Deploy or IAM schema knowledge: an application wires
//! its [`DeployAppSource`] into [`DeployAppPolicyCache`] and attaches this
//! backend so Redis coordinates replicas across any API host.

use async_trait::async_trait;
use sdkwork_web_core::{
    validate_deploy_admission_snapshot, AdmissionSnapshot, DeployAppRefreshBackend, LeaseKey,
};
use std::{sync::Arc, time::Duration};

const READ: &str = r#"
local v = redis.call('GET', KEYS[1])
if not v then return nil end
local ttl = redis.call('PTTL', KEYS[1])
if ttl <= 0 then return nil end
if ttl > tonumber(ARGV[1]) then return redis.error_reply('deploy cache TTL exceeds configured maximum') end
return {v, tostring(ttl)}
"#;
const ACQUIRE: &str = r#"
if redis.call('SET', KEYS[1], ARGV[1], 'NX', 'PX', ARGV[2]) then return 1 end
return 0
"#;
const PUBLISH: &str = r#"
if redis.call('GET', KEYS[1]) ~= ARGV[1] then return 0 end
if redis.call('PTTL', KEYS[1]) <= 0 then return 0 end
local current_epoch = redis.call('GET', KEYS[3]) or '0'
if current_epoch ~= ARGV[4] then return 0 end
local snapshot = cjson.decode(ARGV[2])
local rev = type(snapshot.revision) == 'string' and tonumber(snapshot.revision) or snapshot.revision
if type(rev) ~= 'number' or rev < 0 or rev ~= math.floor(rev) then return 0 end
local is_absent = snapshot.application == nil or snapshot.application == cjson.null
if is_absent then
    if rev ~= 0 then return 0 end
    if type(snapshot.uuid) ~= 'string' or not string.match(snapshot.uuid, '^absent%-[1-9][0-9]*$') then return 0 end
else
    if rev <= 0 then return 0 end
    if type(snapshot.uuid) ~= 'string' or snapshot.uuid == '' then return 0 end
end
local existing = redis.call('GET', KEYS[2])
if existing then
    local ok, current = pcall(cjson.decode, existing)
    if ok and type(current) == 'table' then
        local existing_absent = current.application == nil or current.application == cjson.null
        local current_rev = tonumber(current.revision) or 0
        if not is_absent and not existing_absent and current_rev > rev then return 0 end
    end
end
redis.call('SET', KEYS[2], ARGV[2], 'PX', ARGV[3])
redis.call('DEL', KEYS[1])
return 1
"#;
const RELEASE: &str = r#"
if redis.call('GET', KEYS[1]) == ARGV[1] then return redis.call('DEL', KEYS[1]) end
return 0
"#;
const INVALIDATE: &str = r#"
redis.call('DEL', KEYS[1])
return redis.call('INCR', KEYS[2])
"#;
const CLEAR: &str = r#"
local generation = redis.call('INCR', KEYS[1])
local keys = redis.call('KEYS', ARGV[1])
for _, key in ipairs(keys) do
    if key ~= KEYS[1] then
        redis.call('DEL', key)
    end
end
return generation
"#;

#[derive(Clone)]
pub struct RedisDeployAppRefreshBackend {
    conn: redis::aio::ConnectionManager,
    prefix: Arc<str>,
    foreign_epoch: String,
}

impl RedisDeployAppRefreshBackend {
    pub async fn connect(url: &str, environment: &str) -> Result<Self, String> {
        Self::connect_staged(url.trim(), environment).await
    }
    pub async fn connect_staged(url: &str, environment: &str) -> Result<Self, String> {
        if environment.trim().is_empty()
            || environment.chars().count() > 64
            || !environment
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
        {
            return Err("deploy status cache needs an isolated alphanumeric, dash or underscore environment namespace".into());
        }
        let client: redis::Client = redis::Client::open(url)
            .map_err(|_| "deploy status cache Redis URL is invalid".to_owned())?;
        let config = redis::aio::ConnectionManagerConfig::new()
            .set_connection_timeout(Some(Duration::from_secs(2)))
            .set_response_timeout(Some(Duration::from_secs(2)))
            .set_number_of_retries(0);
        let conn: redis::aio::ConnectionManager = tokio::time::timeout(
            Duration::from_secs(3),
            redis::aio::ConnectionManager::new_with_config(client.clone(), config.clone()),
        )
        .await
        .map_err(|_| "deploy status cache Redis connection timed out".to_owned())?
        .map_err(|_| "deploy status cache Redis connection failed".to_owned())?;
        let mut client = tokio::time::timeout(
            Duration::from_secs(2),
            redis::aio::ConnectionManager::new_with_config(client, config),
        )
        .await
        .map_err(|_| "deploy cache Redis metadata connection timeout".to_owned())?
        .map_err(|_| "deploy cache Redis metadata connection failed".to_owned())?;
        let generation: Option<String> = tokio::time::timeout(
            Duration::from_secs(2),
            redis::cmd("GET")
                .arg(format!(
                    "sdkwork:gateway:deploy-status:v1:{environment}:generation::"
                ))
                .query_async(&mut client),
        )
        .await
        .map_err(|_| "deploy cache Redis generation timeout".to_owned())?
        .map_err(|_| "deploy cache Redis generation failed".to_owned())?;
        let foreign_epoch = generation.as_deref().unwrap_or("0").to_owned();
        if foreign_epoch.is_empty()
            || foreign_epoch.len() > 24
            || !foreign_epoch.bytes().all(|b| b.is_ascii_digit())
        {
            return Err("invalid deploy cache Redis generation".into());
        }
        Ok(Self {
            conn,
            prefix: Arc::from(format!("sdkwork:gateway:deploy-status:v1:{environment}")),
            foreign_epoch,
        })
    }
    fn key(&self, tenant: &str, app: &str, kind: &str) -> String {
        // Namespace generation has no tenant or application component.
        if kind == "generation" {
            return format!("{prefix}:generation::", prefix = self.prefix);
        }
        format!("{}:{kind}:{}:{}", self.prefix, tenant, app)
    }
    async fn release_key(&self, key: LeaseKey<'_>) -> Result<i64, String> {
        let lease = self.key(key.tenant, key.app, "lease");
        self.command(RELEASE, &[lease], (key.owner,)).await
    }
    async fn eval<T: redis::FromRedisValue>(
        conn: &mut (impl redis::aio::ConnectionLike + Send),
        script: &str,
        keys: &[String],
        args: impl redis::ToRedisArgs,
    ) -> Result<T, String> {
        // One server-side evaluation; never retry an ambiguous write.
        let mut command = redis::Cmd::new();
        command.arg("EVAL").arg(script).arg(keys.len());
        for key in keys {
            command.arg(key);
        }
        args.write_redis_args(&mut command);
        let raw = conn.req_packed_command(&command);
        let value = tokio::time::timeout(Duration::from_secs(2), raw)
            .await
            .map_err(|_| "deploy cache Redis timeout".to_owned())?
            .map_err(|_| "deploy cache Redis transport failed".to_owned())?;
        redis::from_redis_value::<T>(value)
            .map_err(|_| "deploy status cache Redis command failed".to_owned())
    }
    async fn command<T: redis::FromRedisValue>(
        &self,
        script_text: &str,
        keys: &[String],
        args: impl redis::ToRedisArgs,
    ) -> Result<T, String> {
        let mut conn = self.conn.clone();
        Self::eval(&mut conn, script_text, keys, args).await
    }
}

#[async_trait]
impl DeployAppRefreshBackend for RedisDeployAppRefreshBackend {
    async fn read(
        &self,
        tenant: &str,
        app: &str,
        max_ttl_ms: u64,
    ) -> Result<Option<(AdmissionSnapshot, u64)>, String> {
        if tenant.is_empty() || app.is_empty() || !(1..=86_400_000).contains(&max_ttl_ms) {
            return Err("invalid deploy cache read parameters".into());
        }
        let row: Option<(String, String)> = self
            .command(
                READ,
                &[
                    self.key(tenant, app, "value"),
                    self.key(tenant, app, "epoch"),
                    self.key("", "", "generation"),
                ],
                (max_ttl_ms,),
            )
            .await?;
        let Some((encoded, remaining)) = row else {
            return Ok(None);
        };
        if encoded.is_empty() || remaining.is_empty() {
            return Err("invalid deploy cache record".into());
        }
        let remaining: u64 = remaining
            .parse()
            .map_err(|_| "invalid deploy cache TTL".to_owned())?;
        if remaining == 0 || remaining > max_ttl_ms || remaining > 86_400_000 {
            return Err("invalid deploy cache TTL".into());
        }
        let snapshot: AdmissionSnapshot =
            serde_json::from_str(&encoded).map_err(|_| "invalid deploy cache record".to_owned())?;
        if snapshot.uuid.as_deref().is_none_or(str::is_empty)
            || snapshot
                .application
                .as_ref()
                .is_some_and(|a| a.tenant_id != tenant || a.id != app)
        {
            return Err("invalid deploy cache identity".into());
        }
        Ok(Some((snapshot, remaining)))
    }
    async fn acquire_lease(
        &self,
        tenant: &str,
        app: &str,
        lease_ms: u64,
    ) -> Result<Option<String>, String> {
        if tenant.is_empty() || app.is_empty() || !(1..=120_000).contains(&lease_ms) {
            return Err("invalid deploy lease parameters".into());
        }
        let mut random = [0u8; 16];
        getrandom::getrandom(&mut random)
            .map_err(|_| "deploy lease identity unavailable".to_owned())?;
        let owner = random
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
            .to_ascii_uppercase();
        let lease_key = self.key(tenant, app, "lease");
        let acquired: i64 = self
            .command(ACQUIRE, &[lease_key], (&owner, lease_ms))
            .await?;
        Ok((acquired == 1).then_some(owner))
    }
    async fn publish(
        &self,
        key: LeaseKey<'_>,
        snapshot: &AdmissionSnapshot,
        ttl_ms: u64,
    ) -> Result<bool, String> {
        self.publish_revision(key, snapshot, ttl_ms, snapshot.revision)
            .await
    }
    async fn publish_revision(
        &self,
        key: LeaseKey<'_>,
        snapshot: &AdmissionSnapshot,
        ttl_ms: u64,
        revision: i64,
    ) -> Result<bool, String> {
        if !(1..=86_400_000).contains(&ttl_ms)
            || revision <= 0
            || key.owner.is_empty()
            || key.epoch == 0
            || snapshot.uuid.as_deref().is_none_or(str::is_empty)
            || validate_deploy_admission_snapshot(key.tenant, key.app, snapshot).is_err()
        {
            return Err("invalid deploy publication".into());
        }
        let mut snapshot = snapshot.clone();
        snapshot.revision = if snapshot.application.is_none() {
            0
        } else {
            revision
        };
        let encoded = serde_json::to_string(&snapshot)
            .map_err(|_| "deploy cache record encoding failed".to_owned())?;
        let published: i64 = self
            .command(
                PUBLISH,
                &[
                    self.key(key.tenant, key.app, "lease"),
                    self.key(key.tenant, key.app, "value"),
                    self.key(key.tenant, key.app, "epoch"),
                    self.key("", "", "generation"),
                ],
                (key.owner, encoded, ttl_ms, key.epoch),
            )
            .await?;
        Ok(published == 1)
    }
    async fn release(&self, key: LeaseKey<'_>) -> Result<(), String> {
        let _ = self.release_key(key).await?;
        Ok(())
    }
    async fn invalidate(&self, tenant: &str, app: &str) -> Result<(), String> {
        if tenant.is_empty() || app.is_empty() {
            return Err("incomplete deploy invalidation key".into());
        }
        let _: i64 = self
            .command(
                INVALIDATE,
                &[
                    self.key(tenant, app, "value"),
                    self.key(tenant, app, "epoch"),
                ],
                &[""],
            )
            .await?;
        Ok(())
    }
    fn foreign_epoch(&self) -> String {
        self.foreign_epoch.clone()
    }
    fn generation(&self) -> String {
        self.foreign_epoch.clone()
    }
    async fn fence(&self, tenant: &str, app: &str) -> Result<u64, String> {
        if tenant.is_empty() || app.is_empty() {
            return Err("incomplete deploy invalidation key".into());
        }
        let result: i64 = self
            .command(
                INVALIDATE,
                &[
                    self.key(tenant, app, "value"),
                    self.key(tenant, app, "epoch"),
                ],
                &[""],
            )
            .await?;
        result.try_into().map_err(|_| "invalid deploy epoch".into())
    }
    async fn clear(&self) -> Result<(), String> {
        let _: i64 = self
            .command(
                CLEAR,
                &[self.key("", "", "generation")],
                (&format!("{}:*", self.prefix),),
            )
            .await?;
        Ok(())
    }
}
