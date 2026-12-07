//! Registered runs: their bearer tokens, lifetimes, concurrency and usage
//! records.
//!
//! A run's token cap is not enforced here: `run_token` publishes each
//! request's run as its authenticated identity, and a `token_rate_limit`
//! rule keyed on it caps the run. This module records what each run used,
//! for the job to read back, and enforces a run's spend cap, if it has one:
//! each request reserves the most it can cost before it goes upstream, and
//! its response settles the reservation to what it cost.
use crate::{budget::Consumer, prices};
use serde::{Serialize, Serializer};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    net::IpAddr,
    sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tracing::{info, warn};

pub const RECORD_SCHEMA: &str = "praxis-run-usage/v2";
pub const TOKEN_PREFIX: &str = "praxis-run-";
/// Registrations kept at once, finished and expired ones included.
const MAX_RUNS: usize = 4096;
/// How long a run is remembered after it expires, so it cannot register again.
const RETENTION: Duration = Duration::from_secs(24 * 3600);
/// Runs registered without proof that are kept at once, so that they can
/// never fill the registry and keep proven runs out.
pub const MAX_UNPROVEN_RUNS: usize = MAX_RUNS / 4;
/// The longest identifier a run registered without proof may choose.
pub const MAX_RUN_NAME: usize = 128;
/// Models a record keeps totals for; usage of any further model only counts
/// in the run's totals.
const MAX_MODELS: usize = 16;

/// Token counts in the shape of an agent run summary's `tokens`: `input` is
/// the uncached part, `reasoning` is included in `output`, and `total` is
/// what caps are charged.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Tokens {
    pub input: u64,
    pub cache_read: u64,
    pub output: u64,
    pub reasoning: u64,
    pub total: u64,
}

impl Tokens {
    pub(crate) fn add(&mut self, other: &Tokens) {
        self.input = self.input.saturating_add(other.input);
        self.cache_read = self.cache_read.saturating_add(other.cache_read);
        self.output = self.output.saturating_add(other.output);
        self.reasoning = self.reasoning.saturating_add(other.reasoning);
        self.total = self.total.saturating_add(other.total);
    }
}

/// What one response used, as `token_count` reported it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    pub tokens: Tokens,
    /// The model upstream says served the response.
    pub model: Option<String>,
    /// Of `tokens.input`, those written to a prompt cache, which are priced
    /// apart but not recorded apart.
    pub cache_write: u64,
}

/// The limits a run is registered with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub ttl: Duration,
    pub concurrency: usize,
    /// What the run may spend at list price, in millionths of a USD.
    pub spend_cap: Option<u64>,
}

/// Millionths of a USD, written in USD as `/usage` writes its spend.
fn usd<S: Serializer>(micros: &u64, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_f64(*micros as f64 / 1e6)
}

/// A run's spend cap and what it has used of it, at list price as `/usage`
/// prices spend ([`crate::prices`]), in USD in a record and in millionths of
/// one here. `remaining` is the cap less what is spent and reserved.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Spend {
    pub currency: &'static str,
    pub basis: &'static str,
    /// The date of the price table.
    pub prices: &'static str,
    #[serde(serialize_with = "usd")]
    pub cap: u64,
    /// What the responses settled so far cost.
    #[serde(serialize_with = "usd")]
    pub spent: u64,
    /// The most that requests in flight can cost, and what is kept for
    /// good of each whose cost never became known: a response that failed,
    /// ended before its usage or named a model without a price.
    #[serde(serialize_with = "usd")]
    pub reserved: u64,
    #[serde(serialize_with = "usd")]
    pub remaining: u64,
    /// When the record was read, as the figures stood then.
    pub read_at_unix: u64,
}

impl Spend {
    fn new(cap: u64) -> Self {
        Self {
            currency: "USD",
            basis: "list",
            prices: prices::PRICES,
            cap,
            spent: 0,
            reserved: 0,
            remaining: cap,
            read_at_unix: 0,
        }
    }

    /// Reserve `most` if it is within what remains.
    fn reserve(&mut self, most: u64) -> bool {
        let fits = most <= self.remaining;
        if fits {
            self.reserved += most;
            self.remaining -= most;
        }
        fits
    }

    /// Release `reserved` and charge what it turned out to cost instead.
    fn settle(&mut self, reserved: u64, cost: u64) {
        self.reserved = self.reserved.saturating_sub(reserved);
        self.spent = self.spent.saturating_add(cost);
        self.remaining = self
            .cap
            .saturating_sub(self.spent.saturating_add(self.reserved));
    }
}

/// A GitHub Actions job in a run attempt, as its verified OIDC token names
/// it, and that token's unique id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunIdentity {
    pub repository: String,
    pub repository_id: u64,
    pub run_id: u64,
    pub run_attempt: u64,
    /// Tells the jobs of one run apart, such as a matrix's.
    pub check_run_id: Option<u64>,
    pub jti: String,
    /// The `job_workflow_ref` claim: the workflow that runs the job.
    pub workflow_ref: String,
    /// The `job_workflow_sha` claim: the commit of that workflow.
    pub workflow_sha: Option<String>,
    /// The `workflow_ref` claim: the workflow the run started from, which
    /// for a reusable workflow is its caller.
    pub entry_workflow_ref: String,
    pub repository_owner_id: u64,
    pub event_name: String,
    pub actor: Option<String>,
    pub admitted_by: Admitted,
    /// The consumer of the entry that admitted it.
    pub consumer: Consumer,
}

/// The form of policy entry that admitted a run's OIDC token, by its key
/// in the policy file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Admitted {
    /// A workflow the policy names, in its own repository.
    Workflows,
    /// A named workflow run from a repository `callers` admits.
    CalledWorkflows,
    /// Any workflow of a repository the policy admits.
    AnyWorkflow,
}

impl Admitted {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Workflows => "workflows",
            Self::CalledWorkflows => "called_workflows",
            Self::AnyWorkflow => "any_workflow",
        }
    }
}

impl RunIdentity {
    fn key(&self) -> RunKey {
        RunKey::Github {
            repository_id: self.repository_id,
            run_id: self.run_id,
            run_attempt: self.run_attempt,
            check_run_id: self.check_run_id,
        }
    }
}

/// The identifier of a run registered without proof, which its caller
/// chose: nothing vouches for it. It is short and of letters, digits, `.`,
/// `_` and `-` only, so it can go in a log line or a subject as it is.
#[derive(Clone, Debug, Hash, PartialEq, Eq, Serialize)]
pub struct RunName(String);

impl RunName {
    pub fn new(name: &str) -> Option<Self> {
        let valid = !name.is_empty()
            && name.len() <= MAX_RUN_NAME
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        valid.then(|| Self(name.to_owned()))
    }
}

/// How many runs may register without proof: `max` in any `window`, from
/// all callers together.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Quota {
    pub max: usize,
    pub window: Duration,
}

impl Quota {
    /// The most runs registered within this quota that are remembered at
    /// once, when each lasts `ttl`. A quota that keeps this within
    /// `MAX_UNPROVEN_RUNS` never finds the registry full.
    pub fn most_remembered(&self, ttl: Duration) -> usize {
        let remembered = (ttl + RETENTION).as_nanos();
        let windows = remembered.div_ceil(self.window.as_nanos().max(1));
        usize::try_from(windows)
            .unwrap_or(usize::MAX)
            .saturating_mul(self.max)
    }
}

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub enum RunKey {
    /// A job its GitHub Actions OIDC token named.
    Github {
        repository_id: u64,
        run_id: u64,
        run_attempt: u64,
        check_run_id: Option<u64>,
    },
    /// A run registered without proof, by the name its caller chose.
    Unproven(RunName),
}

impl RunKey {
    /// The run as an authenticated subject, which budgets are keyed on. A
    /// proven run's names the job by ids only, so it is stable and unique
    /// per job. The prefix tells the two kinds apart wherever a subject is
    /// logged, and keeps a chosen name from ever being a proven run's.
    pub fn subject(&self) -> String {
        match self {
            Self::Github {
                repository_id,
                run_id,
                run_attempt,
                check_run_id: Some(check_run_id),
            } => format!("github-run:{repository_id}/{run_id}/{run_attempt}/{check_run_id}"),
            Self::Github {
                repository_id,
                run_id,
                run_attempt,
                check_run_id: None,
            } => format!("github-run:{repository_id}/{run_id}/{run_attempt}"),
            Self::Unproven(RunName(name)) => format!("unproven-run:{name}"),
        }
    }

    pub fn is_unproven(&self) -> bool {
        matches!(self, Self::Unproven(_))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RunState {
    Active,
    Finished,
    Expired,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The run finished or expired since the token was presented.
    Closed,
    Busy,
}

/// Why a run with a spend cap may not send a request.
#[derive(Debug, PartialEq, Eq)]
pub enum SpendRefusal {
    /// The price table has no price for the model it names.
    Unpriced,
    /// The most it can cost is more than remains.
    OverCap,
}

#[derive(Debug, PartialEq, Eq)]
pub enum RegisterError {
    AlreadyRegistered,
    Full,
    /// The quota of registrations without proof is used up for now.
    OverQuota,
}

/// What a run registered with, and so which run a record is of.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "proof", rename_all = "kebab-case")]
pub enum Proof {
    /// A verified GitHub Actions OIDC token, whose claims these are.
    GithubOidc {
        repository: String,
        repository_id: u64,
        run_id: u64,
        run_attempt: u64,
        check_run_id: Option<u64>,
        workflow_ref: String,
        workflow_sha: Option<String>,
        entry_workflow_ref: String,
        repository_owner_id: u64,
        event_name: String,
        actor: Option<String>,
        admitted_by: Admitted,
    },
    /// Nothing: `run` is whatever the caller said.
    #[serde(rename = "none")]
    Unproven { run: RunName },
}

/// A run's usage record, returned to its job and logged when it ends. It
/// holds identifiers, model names and numbers and, for a proven run, names
/// from its token (repository, refs, actor). Under a policy that admits
/// more than it lists, whoever it admits chose those: escape them where
/// they are rendered.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RunRecord {
    pub schema: &'static str,
    /// `proof` and, beside it, what names the run.
    #[serde(flatten)]
    pub proof: Proof,
    pub state: RunState,
    pub registered_at_unix: u64,
    pub expires_at_unix: u64,
    pub finished_at_unix: Option<u64>,
    /// Responses whose usage `token_count` reported.
    pub requests: u64,
    /// Successful responses whose usage never arrived, as when the client
    /// left mid-stream. The run's `token_rate_limit` rule keeps what it
    /// reserved for them.
    pub unmetered: u64,
    pub tokens: Tokens,
    /// `tokens`, by the model upstream says served each response.
    pub models: BTreeMap<String, Tokens>,
    /// Only for a run registered with a spend cap.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spend: Option<Spend>,
}

impl RunRecord {
    /// The record as it stands now, to hand out or log.
    fn read(&self) -> Self {
        let mut record = self.clone();
        if let Some(spend) = &mut record.spend {
            spend.read_at_unix = unix_now();
        }
        record
    }

    fn add(&mut self, usage: Usage) {
        self.requests += 1;
        self.tokens.add(&usage.tokens);
        let Some(model) = usage.model else {
            return;
        };
        if let Some(tokens) = self.models.get_mut(&model) {
            tokens.add(&usage.tokens);
        } else if self.models.len() < MAX_MODELS {
            self.models.insert(model, usage.tokens);
        }
    }
}

struct Run {
    record: RunRecord,
    token_hash: [u8; 32],
    /// The id of the OIDC token that registered the run, which may register
    /// it again to replace a token whose response was lost. A run
    /// registered without proof has none: nothing could tell its caller
    /// from another, so it never registers again.
    jti: Option<String>,
    consumer: Consumer,
    concurrency: usize,
    expires: Instant,
    retain_until: Instant,
    in_flight: usize,
}

#[derive(Default)]
struct State {
    runs: HashMap<RunKey, Run>,
    tokens: HashMap<[u8; 32], RunKey>,
    /// When each registration without proof still inside its quota's
    /// window was admitted, oldest first.
    unproven: VecDeque<Instant>,
}

/// The runs registered with this process, shared by every chain whose
/// `run_token` filter names the same registry.
#[derive(Default)]
pub struct Runs {
    state: Mutex<State>,
}

/// Registries by name. They outlive the filters, which a config reload
/// rebuilds, so runs survive a reload.
static REGISTRIES: LazyLock<Mutex<HashMap<String, Arc<Runs>>>> = LazyLock::new(Mutex::default);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn token_hash(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn log_record(record: &RunRecord) {
    match serde_json::to_string(&record.read()) {
        Ok(json) => info!(record = %json, "run usage"),
        Err(_) => info!(run = ?record.proof, "run usage unavailable"),
    }
}

fn new_token() -> (String, [u8; 32]) {
    let token = format!("{TOKEN_PREFIX}{}", hex::encode(rand::random::<[u8; 32]>()));
    let hash = token_hash(&token);
    (token, hash)
}

impl Runs {
    /// The registry called `name`, created on first use.
    pub fn named(name: &str) -> Arc<Self> {
        Arc::clone(lock(&REGISTRIES).entry(name.to_owned()).or_default())
    }

    fn state(&self, now: Instant) -> MutexGuard<'_, State> {
        let mut state = lock(&self.state);
        state.prune(now);
        state
    }

    /// Register a job's run, once, and mint its bearer token. The same OIDC
    /// token (by `jti`) registering an active run again gets a new token for
    /// it, replacing the old one, so a job whose response was lost can retry;
    /// the run keeps its usage and limits.
    pub fn register(
        &self,
        identity: RunIdentity,
        limits: Limits,
        now: Instant,
    ) -> Result<(String, RunRecord), RegisterError> {
        let mut state = self.state(now);
        let key = identity.key();
        let (token, hash) = new_token();
        if let Some(run) = state.runs.get_mut(&key) {
            if run.jti.as_deref() != Some(identity.jti.as_str())
                || run.record.state != RunState::Active
            {
                return Err(RegisterError::AlreadyRegistered);
            }
            let old = std::mem::replace(&mut run.token_hash, hash);
            let record = run.record.read();
            state.tokens.remove(&old);
            state.tokens.insert(hash, key);
            info!(run_id = identity.run_id, "run token replaced");
            return Ok((token, record));
        }
        if state.runs.len() >= MAX_RUNS {
            return Err(RegisterError::Full);
        }
        info!(
            run = %key.subject(),
            run_id = identity.run_id,
            run_attempt = identity.run_attempt,
            // Quoted and escaped: under a permissive policy these are
            // names the party being recorded chose.
            repository = ?identity.repository,
            repository_owner_id = identity.repository_owner_id,
            workflow_ref = ?identity.workflow_ref,
            workflow_sha = ?identity.workflow_sha,
            entry_workflow_ref = ?identity.entry_workflow_ref,
            event_name = ?identity.event_name,
            actor = ?identity.actor,
            admitted_by = identity.admitted_by.as_str(),
            ttl_secs = limits.ttl.as_secs(),
            "run registered"
        );
        let proof = Proof::GithubOidc {
            repository: identity.repository,
            repository_id: identity.repository_id,
            run_id: identity.run_id,
            run_attempt: identity.run_attempt,
            check_run_id: identity.check_run_id,
            workflow_ref: identity.workflow_ref,
            workflow_sha: identity.workflow_sha,
            entry_workflow_ref: identity.entry_workflow_ref,
            repository_owner_id: identity.repository_owner_id,
            event_name: identity.event_name,
            actor: identity.actor,
            admitted_by: identity.admitted_by,
        };
        let run = NewRun {
            key,
            proof,
            jti: Some(identity.jti),
            consumer: identity.consumer,
            token_hash: hash,
        };
        let record = state.insert(run, limits, now);
        Ok((token, record))
    }

    /// Register a run nothing vouches for, under the name its caller chose,
    /// within `quota`. A name registers once: a second registration is
    /// refused while the first is remembered, whoever sends it, so no
    /// caller can take over or re-arm another's run by naming it.
    pub fn register_unproven(
        &self,
        name: RunName,
        client: Option<IpAddr>,
        limits: Limits,
        quota: Quota,
        now: Instant,
    ) -> Result<(String, RunRecord), RegisterError> {
        let mut state = self.state(now);
        let key = RunKey::Unproven(name.clone());
        if state.runs.contains_key(&key) {
            return Err(RegisterError::AlreadyRegistered);
        }
        while let Some(oldest) = state.unproven.front()
            && now.saturating_duration_since(*oldest) >= quota.window
        {
            state.unproven.pop_front();
        }
        if state.unproven.len() >= quota.max {
            return Err(RegisterError::OverQuota);
        }
        let kept = state.runs.keys().filter(|key| key.is_unproven()).count();
        if kept >= MAX_UNPROVEN_RUNS || state.runs.len() >= MAX_RUNS {
            return Err(RegisterError::Full);
        }
        state.unproven.push_back(now);
        info!(
            run = %key.subject(),
            client = ?client,
            ttl_secs = limits.ttl.as_secs(),
            "unproven run registered"
        );
        let (token, hash) = new_token();
        // Whoever it is, it is not the public board's.
        let proof = Proof::Unproven { run: name };
        let run = NewRun {
            key,
            proof,
            jti: None,
            consumer: Consumer::Private,
            token_hash: hash,
        };
        let record = state.insert(run, limits, now);
        Ok((token, record))
    }

    /// The run a bearer token belongs to. A finished or expired run's token
    /// still reads its record, so the job gets it even if the agent finished
    /// the run first, but admits no requests.
    pub fn authenticate(&self, token: &str, now: Instant) -> Option<RunKey> {
        self.state(now).tokens.get(&token_hash(token)).cloned()
    }

    pub fn record(&self, key: &RunKey, now: Instant) -> Option<RunRecord> {
        self.state(now).runs.get(key).map(|run| run.record.read())
    }

    /// End a run: it admits no more requests and its record is final, apart
    /// from requests still in flight. Finishing it again returns the record.
    pub fn finish(&self, key: &RunKey, now: Instant) -> Option<RunRecord> {
        let mut state = self.state(now);
        let run = state.runs.get_mut(key)?;
        if run.record.state == RunState::Active {
            run.record.state = RunState::Finished;
            run.record.finished_at_unix = Some(unix_now());
            log_record(&run.record);
        }
        Some(run.record.read())
    }

    /// Admit a request of an active run within its concurrency.
    pub fn admit(self: &Arc<Self>, key: &RunKey, now: Instant) -> Result<Admission, Refusal> {
        let mut state = self.state(now);
        let run = state.runs.get_mut(key).ok_or(Refusal::Closed)?;
        if run.record.state != RunState::Active {
            return Err(Refusal::Closed);
        }
        if run.in_flight >= run.concurrency {
            return Err(Refusal::Busy);
        }
        run.in_flight += 1;
        Ok(Admission {
            runs: Arc::clone(self),
            key: key.clone(),
            consumer: run.consumer,
            spend_capped: run.record.spend.is_some(),
            reserved: 0,
            success: false,
            usage_free: false,
            settled: false,
        })
    }

    /// Reserve `most` of the run's spend cap, if it has one and that fits.
    fn reserve(&self, key: &RunKey, most: u64) -> bool {
        let mut state = lock(&self.state);
        state.runs.get_mut(key).is_some_and(|run| {
            run.record
                .spend
                .as_mut()
                .is_none_or(|spend| spend.reserve(most))
        })
    }

    /// End a request that reserved `reserved` of its run's spend cap.
    fn settle(&self, key: &RunKey, outcome: Outcome, reserved: u64) {
        let mut state = lock(&self.state);
        let Some(run) = state.runs.get_mut(key) else {
            return;
        };
        run.in_flight = run.in_flight.saturating_sub(1);
        // Only a response whose cost is known gives back its reservation.
        if let Outcome::Metered(usage) = &outcome
            && let Some(spend) = &mut run.record.spend
            && let Some(cost) = prices::cost(usage)
        {
            spend.settle(reserved, cost);
        }
        match outcome {
            Outcome::Metered(usage) => run.record.add(usage),
            Outcome::Unmetered => run.record.unmetered += 1,
            Outcome::Failed => {}
        }
    }
}

enum Outcome {
    Metered(Usage),
    Unmetered,
    /// No tokens used: upstream answered with an error, or the request
    /// uses none, like counting tokens.
    Failed,
}

/// A run about to be registered: who it is and how it authenticates.
struct NewRun {
    key: RunKey,
    proof: Proof,
    jti: Option<String>,
    consumer: Consumer,
    token_hash: [u8; 32],
}

impl State {
    /// Add `run`, which starts now, and return its record.
    fn insert(&mut self, run: NewRun, limits: Limits, now: Instant) -> RunRecord {
        let NewRun {
            key,
            proof,
            jti,
            consumer,
            token_hash,
        } = run;
        let registered = unix_now();
        let record = RunRecord {
            schema: RECORD_SCHEMA,
            proof,
            state: RunState::Active,
            registered_at_unix: registered,
            expires_at_unix: registered.saturating_add(limits.ttl.as_secs()),
            finished_at_unix: None,
            requests: 0,
            unmetered: 0,
            tokens: Tokens::default(),
            models: BTreeMap::new(),
            spend: limits.spend_cap.map(Spend::new),
        };
        self.tokens.insert(token_hash, key.clone());
        self.runs.insert(
            key,
            Run {
                record: record.clone(),
                token_hash,
                jti,
                consumer,
                concurrency: limits.concurrency,
                expires: now + limits.ttl,
                retain_until: now + limits.ttl + RETENTION,
                in_flight: 0,
            },
        );
        record.read()
    }

    /// Expire runs past their deadline and forget old ones.
    fn prune(&mut self, now: Instant) {
        let Self { runs, tokens, .. } = self;
        for run in runs.values_mut() {
            if run.record.state == RunState::Active && now >= run.expires {
                run.record.state = RunState::Expired;
                log_record(&run.record);
            }
        }
        runs.retain(|_, run| {
            let keep = now < run.retain_until;
            if !keep {
                tokens.remove(&run.token_hash);
            }
            keep
        });
    }
}

/// A request admitted for its run, holding one of its concurrency slots
/// until its response ends. Dropped unsettled, as when the client goes away
/// mid-stream, a successful response counts as unmetered.
pub struct Admission {
    runs: Arc<Runs>,
    key: RunKey,
    /// Whose budget the run's use counts against.
    pub consumer: Consumer,
    /// The run has a spend cap, so the request must [`reserve`] before it
    /// goes upstream.
    ///
    /// [`reserve`]: Admission::reserve
    spend_capped: bool,
    /// What it reserved of the run's spend cap.
    reserved: u64,
    /// Upstream answered with a success status.
    pub success: bool,
    /// The request uses no tokens, like counting them, whatever upstream
    /// reports or however its response ends.
    pub usage_free: bool,
    settled: bool,
}

impl Admission {
    /// Whether the run registered without proof.
    pub fn is_unproven(&self) -> bool {
        self.key.is_unproven()
    }

    pub fn is_spend_capped(&self) -> bool {
        self.spend_capped
    }

    /// Reserve the most the request can cost, for `model` with a prompt of
    /// at most `input` tokens and at most `output` generated, of what
    /// remains of the run's spend cap. Refused, it must not go upstream.
    pub fn reserve(&mut self, model: &str, input: u64, output: u64) -> Result<(), SpendRefusal> {
        let most = prices::most(model, input, output).ok_or(SpendRefusal::Unpriced)?;
        if !self.runs.reserve(&self.key, most) {
            return Err(SpendRefusal::OverCap);
        }
        self.reserved = most;
        Ok(())
    }

    /// Record what upstream reported for the response.
    pub fn settle(mut self, reported: Option<Usage>) {
        self.settled = true;
        let outcome = match reported {
            _ if self.usage_free => Outcome::Failed,
            Some(usage) => Outcome::Metered(usage),
            None if self.success => {
                warn!("successful response without usage");
                Outcome::Unmetered
            }
            None => Outcome::Failed,
        };
        self.runs.settle(&self.key, outcome, self.reserved);
    }
}

impl Drop for Admission {
    fn drop(&mut self) {
        if self.settled {
            return;
        }
        let outcome = if self.success && !self.usage_free {
            warn!("response ended before its usage");
            Outcome::Unmetered
        } else {
            Outcome::Failed
        };
        self.runs.settle(&self.key, outcome, self.reserved);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const WORKFLOW: &str = "owner/repo/.github/workflows/agent.yml@refs/heads/main";

    fn limits() -> Limits {
        Limits {
            ttl: Duration::from_secs(600),
            concurrency: 2,
            spend_cap: None,
        }
    }

    fn identity(run_id: u64) -> RunIdentity {
        RunIdentity {
            repository: "owner/repo".into(),
            repository_id: 7,
            run_id,
            run_attempt: 1,
            check_run_id: None,
            jti: format!("jti-{run_id}"),
            workflow_ref: WORKFLOW.into(),
            workflow_sha: None,
            entry_workflow_ref: WORKFLOW.into(),
            repository_owner_id: 70,
            event_name: "workflow_dispatch".into(),
            actor: None,
            admitted_by: Admitted::Workflows,
            consumer: Consumer::Public,
        }
    }

    fn used(total: u64, model: Option<&str>) -> Option<Usage> {
        Some(Usage {
            tokens: Tokens {
                input: total,
                total,
                ..Tokens::default()
            },
            model: model.map(str::to_owned),
            cache_write: 0,
        })
    }

    fn register(runs: &Runs, run_id: u64, now: Instant) -> (String, RunKey) {
        let (token, _) = runs.register(identity(run_id), limits(), now).unwrap();
        let key = runs.authenticate(&token, now).unwrap();
        (token, key)
    }

    #[test]
    fn registries_are_shared_by_name() {
        let a = Runs::named("runs-test-shared");
        let now = Instant::now();
        let (token, key) = register(&a, 1, now);
        assert_eq!(
            Runs::named("runs-test-shared").authenticate(&token, now),
            Some(key)
        );
        assert_eq!(
            Runs::named("runs-test-other").authenticate(&token, now),
            None
        );
    }

    #[test]
    fn subjects_name_each_job_apart() {
        let runs = Runs::default();
        let now = Instant::now();
        let mut matrix = identity(1);
        matrix.check_run_id = Some(99);
        let mut retry = identity(1);
        retry.run_attempt = 2;
        let subjects: Vec<String> = [identity(1), matrix, retry, identity(2)]
            .into_iter()
            .map(|identity| {
                let (token, _) = runs.register(identity, limits(), now).unwrap();
                runs.authenticate(&token, now).unwrap().subject()
            })
            .collect();
        assert_eq!(
            subjects,
            [
                "github-run:7/1/1",
                "github-run:7/1/1/99",
                "github-run:7/1/2",
                "github-run:7/2/1"
            ]
        );
    }

    #[test]
    fn a_run_registers_once_and_its_token_authenticates_it() {
        let runs = Runs::default();
        let now = Instant::now();
        let (token, record) = runs.register(identity(1), limits(), now).unwrap();
        assert!(token.starts_with(TOKEN_PREFIX) && token.len() == TOKEN_PREFIX.len() + 64);
        assert_eq!(record.expires_at_unix - record.registered_at_unix, 600);
        assert_eq!(record.state, RunState::Active);
        assert!(runs.authenticate(&token, now).is_some());
        assert!(runs.authenticate("praxis-run-guess", now).is_none());
        // Another OIDC token for the same job can't register it again.
        let mut other_token = identity(1);
        other_token.jti = "another".into();
        assert_eq!(
            runs.register(other_token, limits(), now),
            Err(RegisterError::AlreadyRegistered)
        );
    }

    #[test]
    fn the_same_oidc_token_replaces_a_lost_run_token() {
        let runs = Arc::new(Runs::default());
        let now = Instant::now();
        let (lost, key) = register(&runs, 1, now);
        runs.admit(&key, now).unwrap().settle(used(300, None));
        // Other limits in the retry are ignored: the run keeps its own.
        let shorter = Limits {
            ttl: Duration::from_secs(1),
            ..limits()
        };
        let (token, record) = runs.register(identity(1), shorter, now).unwrap();
        assert_ne!(token, lost);
        assert_eq!(
            (
                record.expires_at_unix - record.registered_at_unix,
                record.tokens.total
            ),
            (600, 300)
        );
        assert_eq!(runs.authenticate(&token, now).as_ref(), Some(&key));
        assert_eq!(runs.authenticate(&lost, now), None);
        // Not once the run has ended.
        runs.finish(&key, now);
        assert_eq!(
            runs.register(identity(1), limits(), now),
            Err(RegisterError::AlreadyRegistered)
        );
    }

    #[test]
    fn usage_is_recorded_per_model() {
        let runs = Arc::new(Runs::default());
        let now = Instant::now();
        let (_, key) = register(&runs, 1, now);
        for (total, model) in [(100, Some("a")), (20, Some("b")), (3, Some("a")), (4, None)] {
            runs.admit(&key, now).unwrap().settle(used(total, model));
        }
        // More models than a record keeps count only in the totals.
        for i in 0..MAX_MODELS {
            let model = format!("extra-{i}");
            runs.admit(&key, now).unwrap().settle(used(1, Some(&model)));
        }
        let record = runs.record(&key, now).unwrap();
        assert_eq!(
            (record.requests, record.tokens.total),
            (4 + MAX_MODELS as u64, 127 + MAX_MODELS as u64)
        );
        assert_eq!(record.models.len(), MAX_MODELS);
        assert_eq!(
            (record.models["a"].total, record.models["b"].total),
            (103, 20)
        );
    }

    #[test]
    fn run_concurrency_is_limited_and_dropped_admissions_release() {
        let runs = Arc::new(Runs::default());
        let now = Instant::now();
        let (_, key) = register(&runs, 1, now);
        let a = runs.admit(&key, now).unwrap();
        let _b = runs.admit(&key, now).unwrap();
        assert_eq!(runs.admit(&key, now).err(), Some(Refusal::Busy));
        drop(a);
        let c = runs.admit(&key, now).unwrap();
        drop(c);
        let record = runs.record(&key, now).unwrap();
        assert_eq!((record.requests, record.unmetered), (0, 0));
    }

    #[test]
    fn successful_responses_without_usage_are_unmetered() {
        let runs = Arc::new(Runs::default());
        let now = Instant::now();
        let (_, key) = register(&runs, 1, now);
        // (upstream answered with success, settled or dropped)
        for (success, settled) in [(false, true), (true, true), (false, false), (true, false)] {
            let mut admission = runs.admit(&key, now).unwrap();
            admission.success = success;
            if settled {
                admission.settle(None);
            } else {
                drop(admission);
            }
        }
        // A request that uses no tokens counts as neither, even if
        // upstream reported some or the response ended early.
        for settled in [true, false] {
            let mut admission = runs.admit(&key, now).unwrap();
            (admission.success, admission.usage_free) = (true, true);
            if settled {
                admission.settle(used(5, None));
            } else {
                drop(admission);
            }
        }
        let record = runs.record(&key, now).unwrap();
        assert_eq!(
            (record.requests, record.unmetered, record.tokens.total),
            (0, 2, 0)
        );
        assert_eq!(lock(&runs.state).runs[&key].in_flight, 0);
    }

    /// How a request with a spend cap ends.
    #[derive(Clone, Copy, Debug)]
    enum Ending {
        /// With usage of a priced model: 500 prompt tokens and 20 output
        /// of claude-haiku-4-5 cost 500 * $1 + 20 * $5 per million.
        Priced,
        /// With usage, but of a model the table has no price for.
        UnpricedUsage,
        /// Upstream answered with an error and no usage.
        Failed,
        /// The response started, but ended before its usage.
        Dropped,
    }

    const PRICED: u64 = 600;
    const CAPPED_MODEL: &str = "claude-haiku-4-5";
    /// The most a request of at most 800 prompt tokens and 40 output costs:
    /// every prompt token as a cache write, 800 * $1.25 + 40 * $5.
    const MOST: u64 = 1200;

    #[test]
    fn a_spend_cap_reserves_each_requests_most_and_settles_it_to_its_cost() {
        use Ending::*;
        use SpendRefusal::*;
        // (case, cap, the requests in flight at once with the model each
        // names and how it ends, whether each was admitted, then what is
        // spent and reserved once all have ended)
        let cases = [
            (
                "under the cap",
                MOST * 2,
                vec![(CAPPED_MODEL, Priced)],
                vec![Ok(())],
                PRICED,
                0,
            ),
            (
                "exactly the cap",
                MOST,
                vec![(CAPPED_MODEL, Priced)],
                vec![Ok(())],
                PRICED,
                0,
            ),
            (
                "one unit short",
                MOST - 1,
                vec![(CAPPED_MODEL, Priced)],
                vec![Err(OverCap)],
                0,
                0,
            ),
            (
                "concurrent reservations",
                MOST * 3 - 1,
                vec![(CAPPED_MODEL, Priced); 3],
                vec![Ok(()), Ok(()), Err(OverCap)],
                PRICED * 2,
                0,
            ),
            (
                "an unpriced model",
                MOST * 2,
                vec![("claude-test", Priced)],
                vec![Err(Unpriced)],
                0,
                0,
            ),
            (
                "a failed upstream call",
                MOST * 2,
                vec![(CAPPED_MODEL, Failed)],
                vec![Ok(())],
                0,
                MOST,
            ),
            (
                "a response cut short",
                MOST * 2,
                vec![(CAPPED_MODEL, Dropped)],
                vec![Ok(())],
                0,
                MOST,
            ),
            (
                "usage of an unpriced model",
                MOST * 2,
                vec![(CAPPED_MODEL, UnpricedUsage)],
                vec![Ok(())],
                0,
                MOST,
            ),
        ];
        for (case, cap, requests, admitted, spent, reserved) in cases {
            let runs = Arc::new(Runs::default());
            let now = Instant::now();
            let limits = Limits {
                concurrency: requests.len(),
                spend_cap: Some(cap),
                ..limits()
            };
            let (token, _) = runs.register(identity(1), limits, now).unwrap();
            let key = runs.authenticate(&token, now).unwrap();
            let mut in_flight = Vec::new();
            let mut results = Vec::new();
            for (model, ending) in requests {
                let mut admission = runs.admit(&key, now).unwrap();
                assert!(admission.is_spend_capped(), "{case}");
                let result = admission.reserve(model, 800, 40);
                if result.is_ok() {
                    in_flight.push((admission, ending));
                }
                results.push(result);
            }
            assert_eq!(results, admitted, "{case}");
            let held = runs.record(&key, now).unwrap().spend.unwrap();
            assert_eq!(held.reserved, MOST * in_flight.len() as u64, "{case}");
            for (mut admission, ending) in in_flight {
                let usage = |model: &str| Usage {
                    tokens: Tokens {
                        input: 500,
                        output: 20,
                        total: 520,
                        ..Tokens::default()
                    },
                    model: Some(model.to_owned()),
                    cache_write: 0,
                };
                admission.success = !matches!(ending, Failed);
                match ending {
                    Priced => admission.settle(Some(usage(CAPPED_MODEL))),
                    UnpricedUsage => admission.settle(Some(usage("claude-test"))),
                    Failed => admission.settle(None),
                    Dropped => drop(admission),
                }
            }
            let record = runs.record(&key, now).unwrap();
            let spend = record.spend.unwrap();
            assert_eq!(
                (spend.cap, spend.spent, spend.reserved, spend.remaining),
                (cap, spent, reserved, cap - spent - reserved),
                "{case}"
            );
            assert_eq!(lock(&runs.state).runs[&key].in_flight, 0, "{case}");
        }
    }

    #[test]
    fn a_spend_cap_is_the_runs_own_and_shows_in_its_record() {
        let runs = Arc::new(Runs::default());
        let now = Instant::now();
        // Without one the record is as it was, and nothing is reserved.
        let (_, uncapped) = register(&runs, 1, now);
        let admission = runs.admit(&uncapped, now).unwrap();
        assert!(!admission.is_spend_capped());
        admission.settle(used(5, Some(CAPPED_MODEL)));
        let record = runs.record(&uncapped, now).unwrap();
        assert_eq!(record.spend, None);
        let json = serde_json::to_value(&record).unwrap();
        assert!(json.get("spend").is_none());

        let capped = Limits {
            spend_cap: Some(2_500_000),
            ..limits()
        };
        let (_, record) = runs.register(identity(2), capped, now).unwrap();
        let json = serde_json::to_value(&record).unwrap();
        let read_at = json["spend"]["read_at_unix"].as_u64().unwrap();
        assert!(read_at >= record.registered_at_unix);
        assert_eq!(
            json["spend"],
            json!({
                "currency": "USD",
                "basis": "list",
                "prices": prices::PRICES,
                "cap": 2.5,
                "spent": 0.0,
                "reserved": 0.0,
                "remaining": 2.5,
                "read_at_unix": read_at,
            })
        );
        // A retry with the same OIDC token keeps the run's cap and use.
        let key = runs
            .authenticate(&runs.register(identity(2), limits(), now).unwrap().0, now)
            .unwrap();
        let mut admission = runs.admit(&key, now).unwrap();
        admission.reserve(CAPPED_MODEL, 800, 40).unwrap();
        let (_, record) = runs.register(identity(2), capped, now).unwrap();
        assert_eq!(record.spend.unwrap().reserved, MOST);
        drop(admission);
    }

    #[test]
    fn finished_and_expired_runs_admit_nothing_and_block_reregistration() {
        let runs = Arc::new(Runs::default());
        let now = Instant::now();
        let (token, key) = register(&runs, 1, now);
        let in_flight = runs.admit(&key, now).unwrap();
        let record = runs.finish(&key, now).unwrap();
        assert_eq!(record.state, RunState::Finished);
        assert!(record.finished_at_unix.is_some());
        assert_eq!(runs.finish(&key, now).unwrap(), record);
        // The token still names the run, for its record, but admits nothing.
        assert_eq!(runs.authenticate(&token, now).as_ref(), Some(&key));
        assert_eq!(runs.admit(&key, now).err(), Some(Refusal::Closed));
        // A request admitted before the finish is still recorded.
        in_flight.settle(used(5, None));
        assert_eq!(runs.record(&key, now).unwrap().tokens.total, 5);
        assert_eq!(
            runs.register(identity(1), limits(), now),
            Err(RegisterError::AlreadyRegistered)
        );

        let (token, key) = register(&runs, 2, now);
        let expired = now + Duration::from_secs(600);
        assert_eq!(runs.authenticate(&token, expired).as_ref(), Some(&key));
        assert_eq!(runs.record(&key, expired).unwrap().state, RunState::Expired);
        assert_eq!(runs.admit(&key, expired).err(), Some(Refusal::Closed));
        // Forgotten after the retention period, so the registry stays bounded.
        let forgotten = expired + RETENTION;
        assert!(runs.authenticate(&token, forgotten).is_none());
        assert!(runs.record(&key, forgotten).is_none());
        assert!(lock(&runs.state).tokens.is_empty());
    }

    const QUOTA: Quota = Quota {
        max: 2,
        window: Duration::from_secs(60),
    };

    fn unproven(runs: &Runs, name: &str, now: Instant) -> Result<String, RegisterError> {
        let name = RunName::new(name).unwrap();
        runs.register_unproven(name, None, limits(), QUOTA, now)
            .map(|(token, _)| token)
    }

    #[test]
    fn a_chosen_run_name_is_short_and_plain() {
        let longest = "a".repeat(MAX_RUN_NAME);
        let too_long = "a".repeat(MAX_RUN_NAME + 1);
        let cases = [
            ("job-1", true),
            ("37530692561.1_retry", true),
            (longest.as_str(), true),
            ("", false),
            (too_long.as_str(), false),
            ("a b", false),
            ("a/b", false),
            ("a:b", false),
            ("a\nb", false),
            ("a\"b", false),
            ("\u{e9}", false),
        ];
        for (name, valid) in cases {
            assert_eq!(RunName::new(name).is_some(), valid, "{name:?}");
        }
    }

    #[test]
    fn an_unproven_run_is_a_run_like_any_other_under_a_subject_of_its_own_kind() {
        let runs = Arc::new(Runs::default());
        let now = Instant::now();
        let token = unproven(&runs, "7", now).unwrap();
        let key = runs.authenticate(&token, now).unwrap();
        // Never the subject of a proven run, whatever name is chosen.
        assert_eq!(key.subject(), "unproven-run:7");
        assert!(key.is_unproven());
        let (_, proven) = register(&runs, 7, now);
        assert!(!proven.is_unproven());
        // The same lifetime, concurrency and metering as a proven run.
        let a = runs.admit(&key, now).unwrap();
        let b = runs.admit(&key, now).unwrap();
        assert_eq!(runs.admit(&key, now).err(), Some(Refusal::Busy));
        a.settle(used(100, Some("m")));
        b.settle(used(20, None));
        let record = runs.finish(&key, now).unwrap();
        assert_eq!(runs.admit(&key, now).err(), Some(Refusal::Closed));
        assert_eq!(
            (record.state, record.requests, record.tokens.total),
            (RunState::Finished, 2, 120)
        );
        assert_eq!(record.expires_at_unix - record.registered_at_unix, 600);
        // A record says which kind of run it is of.
        let json = serde_json::to_value(&record).unwrap();
        assert_eq!(
            (&json["proof"], &json["run"]),
            (&json!("none"), &json!("7"))
        );
        assert!(json.get("repository").is_none() && json.get("run_id").is_none());
        let json = serde_json::to_value(runs.record(&proven, now).unwrap()).unwrap();
        assert_eq!(
            (&json["proof"], &json["run_id"], &json["repository"]),
            (&json!("github-oidc"), &json!(7), &json!("owner/repo"))
        );
        assert!(json.get("run").is_none());
    }

    #[test]
    fn a_chosen_run_name_registers_once_while_it_is_remembered() {
        let runs = Arc::new(Runs::default());
        let now = Instant::now();
        let token = unproven(&runs, "job", now).unwrap();
        let key = runs.authenticate(&token, now).unwrap();
        // Unlike a proven run's, a lost token is not replaced: nothing
        // tells the caller that lost it from any other.
        assert_eq!(
            unproven(&runs, "job", now),
            Err(RegisterError::AlreadyRegistered)
        );
        assert_eq!(runs.authenticate(&token, now), Some(key.clone()));
        runs.finish(&key, now);
        assert_eq!(
            unproven(&runs, "job", now),
            Err(RegisterError::AlreadyRegistered)
        );
        // Refused registrations used none of the quota.
        let token = unproven(&runs, "other", now).unwrap();
        let other = runs.authenticate(&token, now).unwrap();
        let expired = now + Duration::from_secs(600);
        assert_eq!(
            runs.record(&other, expired).unwrap().state,
            RunState::Expired
        );
        assert_eq!(
            unproven(&runs, "other", expired),
            Err(RegisterError::AlreadyRegistered)
        );
        // Once forgotten, the name is free again.
        assert!(unproven(&runs, "job", expired + RETENTION).is_ok());
    }

    #[test]
    fn a_quota_says_how_many_of_its_runs_are_remembered_at_once() {
        let hour = Duration::from_secs(3600);
        // (registrations, their window, a run's lifetime, runs remembered)
        let cases = [
            // A day's retention and six hours' life: thirty windows.
            (8, hour, 6 * hour, 240),
            (34, hour, 6 * hour, 1020),
            (35, hour, 6 * hour, 1050),
            // A window in progress counts whole.
            (1, 7 * hour, 6 * hour, 5),
            (1, 31 * hour, 6 * hour, 1),
            (8, Duration::from_secs(60), 6 * hour, 14400),
            (usize::MAX, hour, hour, usize::MAX),
        ];
        for (max, window, ttl, remembered) in cases {
            let quota = Quota { max, window };
            assert_eq!(quota.most_remembered(ttl), remembered, "{quota:?}");
        }
    }

    #[test]
    fn unproven_registrations_are_limited_per_window_and_proven_ones_are_not() {
        // By name, as each filter a reload builds finds the registry: the
        // quota is the registry's, so a reload does not refill it.
        let registry = || Runs::named("runs-test-quota");
        let start = Instant::now();
        // (seconds since the start, name, admitted)
        let steps = [
            (0, "a", true),
            (10, "b", true),
            (20, "c", false),
            (59, "c", false),
            // "a" has left the window.
            (60, "c", true),
            (61, "d", false),
            (70, "d", true),
            (71, "e", false),
        ];
        for (secs, name, admitted) in steps {
            let now = start + Duration::from_secs(secs);
            let expected = if admitted {
                Ok(())
            } else {
                Err(RegisterError::OverQuota)
            };
            assert_eq!(
                unproven(&registry(), name, now).map(drop),
                expected,
                "{name}"
            );
            assert!(registry().register(identity(secs), limits(), now).is_ok());
        }
    }

    #[test]
    fn unproven_runs_never_fill_the_registry() {
        let runs = Runs::default();
        let now = Instant::now();
        let quota = Quota {
            max: usize::MAX,
            window: Duration::from_secs(60),
        };
        let register = |i: usize| {
            let name = RunName::new(&format!("run-{i}")).unwrap();
            runs.register_unproven(name, None, limits(), quota, now)
                .map(drop)
        };
        for i in 0..MAX_UNPROVEN_RUNS {
            assert_eq!(register(i), Ok(()), "{i}");
        }
        assert_eq!(register(MAX_UNPROVEN_RUNS), Err(RegisterError::Full));
        assert!(runs.register(identity(1), limits(), now).is_ok());
    }
}
