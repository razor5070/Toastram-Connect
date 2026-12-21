//! Account ABI v2. All handles are checked integer IDs, including result handles.
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    panic::{catch_unwind, AssertUnwindSafe},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, LazyLock, Mutex,
    },
    time::Instant,
};
use toastlink_core::account::{
    AccountClient, Actor, ConversationOp, DeviceGrant, Error, IssuedLogin, MemorySource,
    PrivateMemory, Proposal, ProposalStep, Session, Turn, VisualKind,
};
use uuid::Uuid;

pub(crate) struct State {
    client: AccountClient,
    pending: Option<DeviceGrant>,
    issued: Option<IssuedLogin>,
    pub(crate) session: Option<Session>,
}
pub(crate) enum Object {
    Client(Arc<Mutex<State>>),
    Bytes(Vec<u8>),
    // Relay ABI v1 (relay.rs): the relay keeps its account for token renewal.
    Relay(Arc<toastlink_core::relay::Relay>, Arc<Mutex<State>>),
    Stream(
        Arc<Mutex<toastlink_core::relay::ChatStream>>,
        toastlink_core::relay::Canceller,
    ),
    // Contract V2 operation (operation.rs). Dropping the last reference
    // cancels it if it is still open.
    Operation(Arc<toastlink_core::account::operation::Operation>),
}
pub(crate) static OBJECTS: LazyLock<Mutex<HashMap<u64, Object>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static NEXT: AtomicU64 = AtomicU64::new(1);
pub(crate) fn insert(obj: Object) -> Result<u64, Error> {
    let id = NEXT
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
        .map_err(|_| Error::Storage)?;
    OBJECTS.lock().map_err(|_| Error::Storage)?.insert(id, obj);
    Ok(id)
}
fn error(e: Error) -> i32 {
    match e {
        Error::Origin => 2,
        Error::Protocol => 3,
        Error::Transport => 4,
        Error::Pending => 5,
        Error::SlowDown => 6,
        Error::Denied => 7,
        Error::Expired => 8,
        Error::LoginRequired => 9,
        Error::Conflict => 10,
        Error::NoActivePersona => 11,
        Error::NotFound => 12,
        Error::Storage => 13,
        Error::Quota => 15,
        Error::ResyncRequired => 16,
        Error::StaleSession => 17,
        Error::Rejected(n) => 1000 + i32::from(n),
    }
}
fn serialize_result(result: &Value, visual: bool) -> Result<Vec<u8>, Error> {
    if !visual {
        return serde_json::to_vec(result).map_err(|_| Error::Protocol);
    }
    let size = result
        .get("data_base64")
        .and_then(Value::as_str)
        .ok_or(Error::Protocol)?
        .len();
    if size > 89478488 {
        return Err(Error::Protocol);
    }
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(size + 1024)
        .map_err(|_| Error::Transport)?;
    serde_json::to_writer(&mut bytes, result).map_err(|_| Error::Protocol)?;
    Ok(bytes)
}
std::thread_local! {
    // Per calling thread, per client handle (contract section 11).
    static LAST_ERRORS: std::cell::RefCell<HashMap<u64, Vec<u8>>> =
        std::cell::RefCell::new(HashMap::new());
}
pub(crate) fn remember(handle: u64, code: i32) {
    LAST_ERRORS.with(|errors| {
        let mut errors = errors.borrow_mut();
        if code == 0 {
            errors.remove(&handle);
            return;
        }
        let (status, server) = match toastlink_core::account::last_failure() {
            Some((status, error)) => (json!(status), json!(error)),
            None => (Value::Null, Value::Null),
        };
        if let Ok(bytes) =
            serde_json::to_vec(&json!({"code": code, "http_status": status, "error": server}))
        {
            errors.insert(handle, bytes);
        }
    });
}
pub(crate) fn boundary(f: impl FnOnce() -> Result<(), Error>) -> i32 {
    catch_unwind(AssertUnwindSafe(f))
        .map(|r| r.err().map_or(0, error))
        .unwrap_or(14)
}
pub(crate) unsafe fn input<'a>(data: *const u8, len: usize) -> Result<&'a [u8], Error> {
    if data.is_null() || len == 0 || len > 1_048_576 {
        return Err(Error::Protocol);
    }
    Ok(unsafe { std::slice::from_raw_parts(data, len) })
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Open {
    origin: String,
    ca_pem: Option<String>,
    /// Lower the SDK's 128 MiB in-memory cap for one V2 bounded value or
    /// message (contract section 9.5). Never raises it.
    #[serde(rename = "maxValueBytes")]
    max_value_bytes: Option<u64>,
}
#[no_mangle]
pub unsafe extern "C" fn toast_account_v2_open(data: *const u8, len: usize, out: *mut u64) -> i32 {
    if out.is_null() {
        return 3;
    }
    unsafe {
        *out = 0;
    }
    boundary(|| {
        let arg: Open =
            serde_json::from_slice(unsafe { input(data, len)? }).map_err(|_| Error::Protocol)?;
        let mut client =
            AccountClient::discover(&arg.origin, arg.ca_pem.as_deref().map(str::as_bytes))?;
        if let Some(max) = arg.max_value_bytes {
            client.limit_values(max)?;
        }
        unsafe {
            *out = insert(Object::Client(Arc::new(Mutex::new(State {
                client,
                pending: None,
                issued: None,
                session: None,
            }))))?;
        }
        Ok(())
    })
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Op {
    Authorize {
        device_name: String,
    },
    AuthorizeScoped {
        device_name: String,
        scopes: Vec<String>,
    },
    Conversation {
        action: ConversationOp,
        args: serde_json::Map<String, Value>,
    },
    Poll,
    AnnouncementPoll {},
    AnnouncementClaim {
        id: Uuid,
    },
    AnnouncementAck {
        id: Uuid,
    },
    Restore,
    Identity,
    Disconnect,
    ForgetLocal,
    ListPersonas,
    ActivePersona,
    // Contract V2 discovery (SHARED_PLUGIN_CONTRACT_V2_TRANSPORT.md, section 3).
    Capabilities {},
    Services {},
    // Generic plugin services (ToastRAM SHARED_PLUGIN_CONTRACT_DRAFT.md).
    ServiceDiscovery {},
    ServiceCall {
        service: String,
        operation: String,
        version: u32,
        persona_id: Option<Uuid>,
        args: serde_json::Map<String, Value>,
        operation_id: Option<Uuid>,
    },
    ServiceEvents {
        cursor: Option<String>,
        wait_ms: u64,
    },
    Persona {
        persona_id: Uuid,
    },
    Visuals {
        persona_id: Uuid,
    },
    PersonaPhoto {
        persona_id: Uuid,
        sha256: String,
    },
    VisualAsset {
        persona_id: Uuid,
        kind: VisualKind,
        sha256: String,
        mime: String,
    },
    Blank {
        activate: bool,
    },
    Generate {
        model: String,
        activate: bool,
    },
    Activate {
        persona_id: Uuid,
    },
    Update {
        persona_id: Uuid,
        name: String,
        profile: String,
        expected_revision: u64,
        actor: Actor,
    },
    DeletePersona {
        persona_id: Uuid,
        expected_revision: u64,
        confirm: String,
    },
    SaveMemory {
        persona_id: Uuid,
        content: String,
        weight: f64,
        origin_kind: Option<String>,
        origin_ref: Option<String>,
        turn_id: Option<Uuid>,
        said_by: Option<String>,
    },
    // Where memories came from (ToastRAM docs/MEMORY_CONTRACT.md section 3).
    MemorySources {
        persona_id: Uuid,
        memory_ids: Vec<Uuid>,
    },
    Search {
        persona_id: Uuid,
        query: String,
        limit: u8,
    },
    DeleteMemory {
        persona_id: Uuid,
        memory_id: Uuid,
    },
    RestoreLastMemory {
        persona_id: Uuid,
    },
    // Private and adult memories (ToastRAM docs/MEMORY_CONTRACT.md section 2).
    PrivateMemorySave {
        persona_id: Uuid,
        kind: String,
        content: String,
        origin_kind: Option<String>,
        turn_id: Option<Uuid>,
        said_by: Option<String>,
    },
    PrivateMemoryRecall {
        persona_id: Uuid,
        query: String,
        private_chat: bool,
        limit: Option<u8>,
        turn_id: Option<Uuid>,
    },
    PrivateMemoryList {
        persona_id: Uuid,
        limit: Option<u8>,
        before: Option<Uuid>,
    },
    PrivateMemoryDelete {
        persona_id: Uuid,
        memory_id: Uuid,
    },
    PrivateMemorySetAside {
        persona_id: Uuid,
        memory_id: Uuid,
        kind: String,
    },
    MarkChat {
        persona_id: Uuid,
        conversation_id: Uuid,
        mark: String,
    },
    StoreEvidence {
        persona_id: Uuid,
        answer_id: Uuid,
        revision: u32,
        evidence: Value,
    },
    LoadEvidence {
        persona_id: Uuid,
        answer_id: Uuid,
        revision: u32,
    },
    Prepare {
        persona_id: Option<Uuid>,
        messages: Vec<Value>,
        memory_query: String,
        memory_limit: u8,
        retrieval_mode: Option<String>,
    },
    // Persona Studio (ToastRAM docs/PERSONA_STUDIO.md).
    PersonaStudio {
        persona_id: Uuid,
    },
    PersonaContext {
        persona_id: Uuid,
        query: String,
        version: Option<u8>,
        budget_tokens: Option<u32>,
        examples: Option<u8>,
        knowledge_budget_tokens: Option<u32>,
        with_personas: Option<Vec<Uuid>>,
        work: Option<String>,
        turn: Option<Turn>,
    },
    // Persona Studio rev 4 (ToastRAM docs/PERSONA_STUDIO_V4_API.md section 11).
    PersonaCapabilities {},
    PersonaCard {
        persona_id: Uuid,
    },
    PersonaOffline {
        persona_id: Uuid,
        if_cache_key: Option<String>,
    },
    PersonaLookPhoto {
        persona_id: Uuid,
        photo_id: Uuid,
        sha256: String,
    },
    PersonaLookup {
        persona_id: Uuid,
        query: String,
        knowledge_budget_tokens: Option<u32>,
    },
    ReportContextWindow {
        model: String,
        context_window: u32,
        tokenizer: Option<String>,
    },
    // Section 13: write; a refusal is {"outcome":"refused","reason":...}.
    PersonaPropose {
        persona_id: Uuid,
        kind: String,
        category: Option<String>,
        group: Option<String>,
        value: Option<String>,
        item_id: Option<Uuid>,
        note: Option<String>,
        operation_id: Uuid,
        // Kind "steps" (section 22) only.
        steps: Option<Vec<ProposalStep>>,
        expected_revision: Option<u32>,
    },
    // Section 22: write; the character's word that a step is done.
    PersonaReportStep {
        persona_id: Uuid,
        goal_id: Uuid,
        step_id: Uuid,
        expected_revision: u32,
        operation_id: Uuid,
    },
    // Section 15: write; exactly one of look_id or local_time.
    PersonaSwitchLook {
        persona_id: Uuid,
        look_id: Option<Uuid>,
        local_time: Option<String>,
    },
}
/// Context v1 takes budget_tokens/examples, v2 the fields summed up in `v2_fields`;
/// never mixed.
fn context_version(
    version: Option<u8>,
    budget_tokens: Option<u32>,
    examples: Option<u8>,
    v2_fields: bool,
) -> Result<u8, Error> {
    match version {
        None | Some(1) if !v2_fields => Ok(1),
        Some(2) if budget_tokens.is_none() && examples.is_none() => Ok(2),
        _ => Err(Error::Protocol),
    }
}
impl State {
    fn execute(&mut self, op: Op) -> Result<Value, Error> {
        if self.issued.as_ref().is_some_and(IssuedLogin::expired)
            || matches!(&op, Op::Disconnect | Op::ForgetLocal)
        {
            self.issued = None;
        }
        match op {
            Op::Authorize { device_name } => {
                let grant = self.client.authorize(&device_name)?;
                let meta = json!({"user_code":grant.user_code,"verification_url":grant.verification_url,"expires_in":grant.deadline.saturating_duration_since(Instant::now()).as_secs(),"interval":grant.interval.as_secs()});
                self.issued = None;
                self.pending = Some(grant);
                return Ok(meta);
            }
            Op::AuthorizeScoped {
                device_name,
                scopes,
            } => {
                let grant = self.client.authorize_scoped(&device_name, &scopes)?;
                let meta = json!({"user_code":grant.user_code,"verification_url":grant.verification_url,"expires_in":grant.deadline.saturating_duration_since(Instant::now()).as_secs(),"interval":grant.interval.as_secs()});
                self.issued = None;
                self.pending = Some(grant);
                return Ok(meta);
            }
            Op::Poll => {
                if self.issued.is_none() {
                    let grant = self.pending.as_mut().ok_or(Error::Expired)?;
                    self.issued = Some(IssuedLogin::new(grant.poll()?));
                    self.pending = None;
                }
                let issued = self.issued.as_ref().ok_or(Error::Expired)?;
                let result = self.client.accept_issued(issued);
                let retain = result
                    .as_ref()
                    .err()
                    .is_some_and(|e| IssuedLogin::retryable(*e))
                    && !issued.expired();
                if !retain {
                    self.issued = None;
                }
                let session = result?;
                let identity = json!(session.identity());
                self.session = Some(session);
                return Ok(identity);
            }
            Op::Restore => {
                self.issued = None;
                self.pending = None;
                self.session = None;
                let session = self.client.restore()?;
                let identity = json!(session.identity());
                self.session = Some(session);
                return Ok(identity);
            }
            Op::ForgetLocal => {
                self.client.forget_local()?;
                self.pending = None;
                self.issued = None;
                self.session = None;
                return Ok(Value::Null);
            }
            _ => (),
        }
        let s = self.session.as_mut().ok_or(Error::LoginRequired)?;
        Ok(match op {
            Op::Identity => json!(s.me()?),
            Op::AnnouncementClaim { id } => s.claim_announcement(id)?,
            Op::Conversation { action, args } => s.conversation(action, args)?,
            Op::Disconnect => {
                s.revoke()?;
                self.client.forget_device(s.identity())?;
                self.session = None;
                self.pending = None;
                self.issued = None;
                Value::Null
            }
            Op::ListPersonas => json!(s.personas()?),
            Op::ActivePersona => json!(s.active_persona()?),
            Op::Persona { persona_id } => json!(s.persona(persona_id)?),
            Op::Visuals { persona_id } => json!(s.visuals(persona_id)?),
            Op::PersonaPhoto { persona_id, sha256 } => {
                let bytes = s.persona_photo(persona_id, &sha256)?;
                json!({"sha256":sha256,"mime":"image/png","data_base64":STANDARD.encode(bytes)})
            }
            Op::VisualAsset {
                persona_id,
                kind,
                sha256,
                mime,
            } => {
                let bytes = s.visual_asset(persona_id, kind, &sha256, &mime)?;
                let mut encoded = String::new();
                encoded
                    .try_reserve_exact(4 * bytes.len().div_ceil(3))
                    .map_err(|_| Error::Transport)?;
                STANDARD.encode_string(&bytes, &mut encoded);
                let mut object = serde_json::Map::new();
                object.insert("sha256".into(), Value::String(sha256));
                object.insert("mime".into(), Value::String(mime));
                object.insert("data_base64".into(), Value::String(encoded));
                Value::Object(object)
            }
            Op::Blank { activate } => json!(s.blank(activate)?),
            Op::Generate { model, activate } => json!(s.generate(&model, activate)?),
            Op::Activate { persona_id } => json!(s.activate(persona_id)?),
            Op::Update {
                persona_id,
                name,
                profile,
                expected_revision,
                actor,
            } => json!(s.update(persona_id, &name, &profile, expected_revision, actor)?),
            Op::DeletePersona {
                persona_id,
                expected_revision,
                confirm,
            } => json!(s.delete_persona(persona_id, expected_revision, &confirm)?),
            Op::SaveMemory {
                persona_id,
                content,
                weight,
                origin_kind,
                origin_ref,
                turn_id,
                said_by,
            } => json!(s.save_memory_from(
                persona_id,
                &content,
                weight,
                origin_kind.as_deref(),
                origin_ref.as_deref(),
                MemorySource {
                    turn_id,
                    said_by: said_by.as_deref(),
                },
            )?),
            Op::MemorySources {
                persona_id,
                memory_ids,
            } => s.memory_sources(persona_id, &memory_ids)?,
            Op::Search {
                persona_id,
                query,
                limit,
            } => json!(s.search(persona_id, &query, limit)?),
            Op::DeleteMemory {
                persona_id,
                memory_id,
            } => json!(s.delete_memory(persona_id, memory_id)?),
            Op::RestoreLastMemory { persona_id } => {
                json!({"memory_id":s.restore_last_memory(persona_id)?})
            }
            Op::PrivateMemorySave {
                persona_id,
                kind,
                content,
                origin_kind,
                turn_id,
                said_by,
            } => s.private_memory(
                persona_id,
                &PrivateMemory::Save {
                    kind: &kind,
                    content: &content,
                    origin_kind: origin_kind.as_deref(),
                    source: MemorySource {
                        turn_id,
                        said_by: said_by.as_deref(),
                    },
                },
            )?,
            Op::PrivateMemoryRecall {
                persona_id,
                query,
                private_chat,
                limit,
                turn_id,
            } => s.private_memory(
                persona_id,
                &PrivateMemory::Recall {
                    query: &query,
                    private_chat,
                    limit,
                    turn_id,
                },
            )?,
            Op::PrivateMemoryList {
                persona_id,
                limit,
                before,
            } => s.private_memory(persona_id, &PrivateMemory::List { limit, before })?,
            Op::PrivateMemoryDelete {
                persona_id,
                memory_id,
            } => s.private_memory(persona_id, &PrivateMemory::Delete { memory_id })?,
            Op::PrivateMemorySetAside {
                persona_id,
                memory_id,
                kind,
            } => s.private_memory(
                persona_id,
                &PrivateMemory::SetAside {
                    memory_id,
                    kind: &kind,
                },
            )?,
            Op::MarkChat {
                persona_id,
                conversation_id,
                mark,
            } => s.private_memory(
                persona_id,
                &PrivateMemory::MarkChat {
                    conversation_id,
                    mark: &mark,
                },
            )?,
            Op::StoreEvidence {
                persona_id,
                answer_id,
                revision,
                evidence,
            } => s.store_evidence(persona_id, answer_id, revision, &evidence)?,
            Op::LoadEvidence {
                persona_id,
                answer_id,
                revision,
            } => s.load_evidence(persona_id, answer_id, revision)?,
            Op::Prepare {
                persona_id,
                messages,
                memory_query,
                memory_limit,
                retrieval_mode,
            } => json!(s.prepare_with_retrieval_mode(
                persona_id,
                &messages,
                &memory_query,
                memory_limit,
                retrieval_mode.as_deref()
            )?),
            Op::PersonaStudio { persona_id } => s.persona_studio(persona_id)?,
            Op::PersonaContext {
                persona_id,
                query,
                version,
                budget_tokens,
                examples,
                knowledge_budget_tokens,
                with_personas,
                work,
                turn,
            } => {
                let v2_fields = knowledge_budget_tokens.is_some()
                    || with_personas.is_some()
                    || work.is_some()
                    || turn.is_some();
                match context_version(version, budget_tokens, examples, v2_fields)? {
                    1 => s.persona_context(persona_id, &query, budget_tokens, examples)?,
                    _ => s.persona_context_v2(
                        persona_id,
                        &query,
                        knowledge_budget_tokens,
                        with_personas.as_deref().unwrap_or_default(),
                        work.as_deref(),
                        turn.as_ref(),
                    )?,
                }
            }
            Op::PersonaCapabilities {} => s.persona_capabilities()?,
            Op::PersonaCard { persona_id } => s.persona_card(persona_id)?,
            Op::PersonaOffline {
                persona_id,
                if_cache_key,
            } => s.persona_offline(persona_id, if_cache_key.as_deref())?,
            Op::PersonaLookPhoto {
                persona_id,
                photo_id,
                sha256,
            } => {
                let bytes = s.persona_look_photo(persona_id, photo_id, &sha256)?;
                json!({"sha256":sha256,"mime":"image/jpeg","data_base64":STANDARD.encode(bytes)})
            }
            Op::PersonaLookup {
                persona_id,
                query,
                knowledge_budget_tokens,
            } => s.persona_lookup(persona_id, &query, knowledge_budget_tokens)?,
            Op::ReportContextWindow {
                model,
                context_window,
                tokenizer,
            } => s.report_context_window(&model, context_window, tokenizer.as_deref())?,
            Op::PersonaPropose {
                persona_id,
                kind,
                category,
                group,
                value,
                item_id,
                note,
                operation_id,
                steps,
                expected_revision,
            } => s.persona_propose(
                persona_id,
                &Proposal {
                    kind: &kind,
                    category: category.as_deref(),
                    group: group.as_deref(),
                    value: value.as_deref(),
                    item_id,
                    note: note.as_deref(),
                    operation_id,
                    steps: steps.as_deref(),
                    expected_revision,
                },
            )?,
            Op::PersonaReportStep {
                persona_id,
                goal_id,
                step_id,
                expected_revision,
                operation_id,
            } => s.persona_report_step(
                persona_id,
                goal_id,
                step_id,
                expected_revision,
                operation_id,
            )?,
            Op::PersonaSwitchLook {
                persona_id,
                look_id,
                local_time,
            } => s.persona_switch_look(persona_id, look_id, local_time.as_deref())?,
            _ => return Err(Error::Protocol),
        })
    }
}
#[no_mangle]
pub unsafe extern "C" fn toast_account_v2_call(
    handle: u64,
    data: *const u8,
    len: usize,
    out: *mut u64,
) -> i32 {
    if out.is_null() {
        return 3;
    }
    unsafe {
        *out = 0;
    }
    toastlink_core::account::clear_last_failure();
    let code = boundary(|| {
        // Only conversation requests may use the expanded history payload limit.
        if data.is_null() || len == 0 || len > 9 * 1024 * 1024 + 4096 {
            return Err(Error::Protocol);
        }
        let raw = unsafe { std::slice::from_raw_parts(data, len) };
        let strict = toastlink_core::payload::parse_json_strict(raw, 9 * 1024 * 1024 + 4096)
            .map_err(|_| Error::Protocol)?;
        let op: Op = serde_json::from_value(strict).map_err(|_| Error::Protocol)?;
        if len > 1_048_576 && !matches!(&op, Op::Conversation { .. }) {
            return Err(Error::Protocol);
        }
        let client = match OBJECTS.lock().map_err(|_| Error::Storage)?.get(&handle) {
            Some(Object::Client(c)) => c.clone(),
            _ => return Err(Error::Protocol),
        };
        let visual_result = matches!(&op, Op::VisualAsset { .. });
        let result = match op {
            Op::Conversation { action, args } => {
                let request = {
                    let mut state = client.lock().map_err(|_| Error::Storage)?;
                    state
                        .session
                        .as_mut()
                        .ok_or(Error::LoginRequired)?
                        .conversation_request(action, args)?
                };
                let (binding, result) = request.wait();
                let mut state = client.lock().map_err(|_| Error::Storage)?;
                state
                    .session
                    .as_mut()
                    .ok_or(Error::LoginRequired)?
                    .finish_conversation(binding, result)?
            }
            Op::AnnouncementPoll {} | Op::AnnouncementAck { .. } => {
                let request = {
                    let mut state = client.lock().map_err(|_| Error::Storage)?;
                    let session = state.session.as_mut().ok_or(Error::LoginRequired)?;
                    match op {
                        Op::AnnouncementPoll {} => session.announcement_poll_request()?,
                        Op::AnnouncementAck { id } => session.announcement_ack_request(id)?,
                        _ => return Err(Error::Protocol),
                    }
                };
                let response = request.wait();
                let mut state = client.lock().map_err(|_| Error::Storage)?;
                state
                    .session
                    .as_mut()
                    .ok_or(Error::LoginRequired)?
                    .finish_announcement(response)?
            }
            Op::Capabilities {} | Op::Services {} => {
                let request = {
                    let mut state = client.lock().map_err(|_| Error::Storage)?;
                    state
                        .session
                        .as_mut()
                        .ok_or(Error::LoginRequired)?
                        .transport_discovery(matches!(op, Op::Services {}))?
                };
                request.wait()?
            }
            // Built under the lock, sent without it: an events long-poll must
            // not block other calls on the same account handle.
            Op::ServiceDiscovery {} | Op::ServiceCall { .. } | Op::ServiceEvents { .. } => {
                let request = {
                    let mut state = client.lock().map_err(|_| Error::Storage)?;
                    let session = state.session.as_mut().ok_or(Error::LoginRequired)?;
                    match op {
                        Op::ServiceDiscovery {} => session.service_discovery_request()?,
                        Op::ServiceCall {
                            service,
                            operation,
                            version,
                            persona_id,
                            args,
                            operation_id,
                        } => session.service_call_request(
                            &service,
                            &operation,
                            version,
                            persona_id,
                            args,
                            operation_id,
                        )?,
                        Op::ServiceEvents { cursor, wait_ms } => {
                            session.service_events_request(cursor, wait_ms)?
                        }
                        _ => return Err(Error::Protocol),
                    }
                };
                let response = request.wait();
                let mut state = client.lock().map_err(|_| Error::Storage)?;
                state
                    .session
                    .as_mut()
                    .ok_or(Error::LoginRequired)?
                    .finish_service(response)?
            }
            other => client.lock().map_err(|_| Error::Storage)?.execute(other)?,
        };
        unsafe {
            *out = insert(Object::Bytes(serialize_result(&result, visual_result)?))?;
        }
        Ok(())
    });
    remember(handle, code);
    code
}
/// Detail of this thread's last failed call on `handle`:
/// `{"code","http_status","error"}`, or null after a success.
#[no_mangle]
pub unsafe extern "C" fn toast_account_v2_last_error(handle: u64, out: *mut u64) -> i32 {
    if out.is_null() {
        return 3;
    }
    unsafe {
        *out = 0;
    }
    boundary(|| {
        if !matches!(
            OBJECTS.lock().map_err(|_| Error::Storage)?.get(&handle),
            Some(Object::Client(_) | Object::Relay(..))
        ) {
            return Err(Error::Protocol);
        }
        let bytes = LAST_ERRORS
            .with(|errors| errors.borrow().get(&handle).cloned())
            .unwrap_or_else(|| b"null".to_vec());
        unsafe {
            *out = insert(Object::Bytes(bytes))?;
        }
        Ok(())
    })
}
/// Long-poll one finite SSE notification without holding the account session lock.
#[no_mangle]
pub unsafe extern "C" fn toast_account_v2_conversation_events(
    handle: u64,
    after: u64,
    out: *mut u64,
) -> i32 {
    if out.is_null() {
        return 3;
    }
    unsafe {
        *out = 0;
    }
    boundary(|| {
        let client = match OBJECTS.lock().map_err(|_| Error::Storage)?.get(&handle) {
            Some(Object::Client(c)) => c.clone(),
            _ => return Err(Error::Protocol),
        };
        let request = {
            let mut state = client.lock().map_err(|_| Error::Storage)?;
            state
                .session
                .as_mut()
                .ok_or(Error::LoginRequired)?
                .conversation_event_request(after)?
        };
        let result = request.wait()?;
        unsafe {
            *out = insert(Object::Bytes(
                serde_json::to_vec(&result).map_err(|_| Error::Protocol)?,
            ))?;
        }
        Ok(())
    })
}
#[no_mangle]
pub unsafe extern "C" fn toast_account_v2_copy(
    handle: u64,
    dst: *mut u8,
    cap: usize,
    len: *mut usize,
) -> i32 {
    if len.is_null() {
        return 3;
    }
    unsafe {
        *len = 0;
    }
    boundary(|| {
        let map = OBJECTS.lock().map_err(|_| Error::Storage)?;
        let Some(Object::Bytes(data)) = map.get(&handle) else {
            return Err(Error::Protocol);
        };
        unsafe {
            *len = data.len();
        }
        if dst.is_null() && cap == 0 {
            return Ok(());
        }
        if dst.is_null() || cap < data.len() {
            return Err(Error::Protocol);
        }
        unsafe {
            std::ptr::copy_nonoverlapping(data.as_ptr(), dst, data.len());
        }
        Ok(())
    })
}
#[no_mangle]
pub extern "C" fn toast_account_v2_release(handle: u64) -> i32 {
    LAST_ERRORS.with(|errors| errors.borrow_mut().remove(&handle));
    boundary(|| {
        let removed = OBJECTS
            .lock()
            .map_err(|_| Error::Storage)?
            .remove(&handle)
            .ok_or(Error::Protocol)?;
        if let Object::Stream(_, canceller) = &removed {
            // Releasing a stream closes its connection.
            canceller.cancel();
        }
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn toast_account_v2_forget_local(data: *const u8, len: usize) -> i32 {
    boundary(|| {
        let arg: Open =
            serde_json::from_slice(unsafe { input(data, len)? }).map_err(|_| Error::Protocol)?;
        AccountClient::forget_offline(&arg.origin, arg.ca_pem.as_deref().map(str::as_bytes))
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn generic_error_numbers_are_additive_and_distinct() {
        assert_eq!(error(Error::Conflict), 10);
        assert_eq!(error(Error::Quota), 15);
        assert_eq!(error(Error::ResyncRequired), 16);
        assert_eq!(error(Error::StaleSession), 17);
        for action in [
            "generic_capabilities",
            "generic_receipt",
            "generic_sync_state",
            "record_get",
            "checkpoint_get",
        ] {
            assert!(serde_json::from_value::<Op>(
                json!({"op":"conversation","action":action,"args":{}})
            )
            .is_ok());
        }
        let raw =
            br#"{"op":"conversation","action":"generic_capabilities","args":{"x":{"a":1,"a":2}}}"#;
        assert!(toastlink_core::payload::parse_json_strict(raw, 4096).is_err());
    }
    #[test]
    fn announcement_operations_are_strict() {
        assert!(matches!(
            serde_json::from_str::<super::Op>(r#"{"op":"announcement_poll"}"#).unwrap(),
            super::Op::AnnouncementPoll {}
        ));
        assert!(serde_json::from_str::<super::Op>(
            r#"{"op":"announcement_poll","account_id":"forged"}"#
        )
        .is_err());
        assert!(serde_json::from_str::<super::Op>(r#"{"op":"announcement_ack"}"#).is_err());
    }
    #[test]
    fn conversation_abi_parses_explicit_scopes_and_allowlisted_operations() {
        assert!(serde_json::from_str::<Op>(r#"{"op":"authorize_scoped","device_name":"desktop","scopes":["profile","conversation.read"]}"#).is_ok());
        assert!(serde_json::from_str::<Op>(
            r#"{"op":"conversation","action":"changes","args":{"after":0}}"#
        )
        .is_ok());
        assert!(serde_json::from_str::<Op>(
            r#"{"op":"conversation","action":"arbitrary_url","args":{}}"#
        )
        .is_err());
    }

    use super::*;
    #[test]
    fn persona_studio_ops_parse_strictly() {
        let persona = Uuid::new_v4();
        assert!(matches!(
            serde_json::from_value::<Op>(json!({"op":"persona_studio","persona_id":persona})),
            Ok(Op::PersonaStudio { persona_id }) if persona_id == persona
        ));
        assert!(matches!(
            serde_json::from_value::<Op>(json!({"op":"persona_context","persona_id":persona,
                                                 "query":"hows the fam"})),
            Ok(Op::PersonaContext {
                budget_tokens: None,
                examples: None,
                ..
            })
        ));
        assert!(matches!(
            serde_json::from_value::<Op>(json!({"op":"persona_context","persona_id":persona,
                                                 "query":"x","budget_tokens":1500,"examples":3})),
            Ok(Op::PersonaContext {
                budget_tokens: Some(1500),
                examples: Some(3),
                ..
            })
        ));
        for bad in [
            json!({"op":"persona_context","persona_id":persona}),
            json!({"op":"persona_context","persona_id":persona,"query":"x","extra":1}),
            json!({"op":"persona_context","persona_id":persona,"query":"x","examples":300}),
            json!({"op":"persona_studio","persona_id":"not-a-uuid"}),
        ] {
            assert!(serde_json::from_value::<Op>(bad).is_err());
        }
    }
    #[test]
    fn studio_rev4_ops_parse_strictly() {
        let persona = Uuid::new_v4();
        assert!(matches!(
            serde_json::from_value::<Op>(json!({"op":"persona_context","persona_id":persona,
                "query":"x","version":2,"knowledge_budget_tokens":1200})),
            Ok(Op::PersonaContext {
                version: Some(2),
                knowledge_budget_tokens: Some(1200),
                with_personas: None,
                work: None,
                ..
            })
        ));
        assert!(matches!(
            serde_json::from_value::<Op>(json!({"op":"persona_context","persona_id":persona,
                "query":"x","version":2,"with_personas":[persona],"work":"auto"})),
            Ok(Op::PersonaContext { with_personas: Some(p), work: Some(w), .. })
                if p == [persona] && w == "auto"
        ));
        assert!(matches!(
            serde_json::from_value::<Op>(json!({"op":"persona_capabilities"})),
            Ok(Op::PersonaCapabilities {})
        ));
        assert!(matches!(
            serde_json::from_value::<Op>(json!({"op":"persona_card","persona_id":persona})),
            Ok(Op::PersonaCard { persona_id }) if persona_id == persona
        ));
        assert!(matches!(
            serde_json::from_value::<Op>(json!({"op":"persona_offline","persona_id":persona,
                "if_cache_key":"1.2.3.4"})),
            Ok(Op::PersonaOffline {
                if_cache_key: Some(_),
                ..
            })
        ));
        assert!(matches!(
            serde_json::from_value::<Op>(json!({"op":"report_context_window","model":"qwen3:8b",
                "context_window":32768})),
            Ok(Op::ReportContextWindow {
                context_window: 32768,
                tokenizer: None,
                ..
            })
        ));
        assert!(matches!(
            serde_json::from_value::<Op>(json!({"op":"persona_look_photo","persona_id":persona,
                "photo_id":persona,"sha256":"a".repeat(64)})),
            Ok(Op::PersonaLookPhoto { photo_id, .. }) if photo_id == persona
        ));
        assert!(matches!(
            serde_json::from_value::<Op>(json!({"op":"private_memory_recall","persona_id":persona,
                "query":"lake","private_chat":true})),
            Ok(Op::PrivateMemoryRecall {
                private_chat: true,
                limit: None,
                ..
            })
        ));
        assert!(matches!(
            serde_json::from_value::<Op>(json!({"op":"mark_chat","persona_id":persona,
                "conversation_id":persona,"mark":"adult"})),
            Ok(Op::MarkChat { .. })
        ));
        assert!(matches!(
            serde_json::from_value::<Op>(json!({"op":"persona_lookup","persona_id":persona,
                "query":"fish"})),
            Ok(Op::PersonaLookup {
                knowledge_budget_tokens: None,
                ..
            })
        ));
        for bad in [
            json!({"op":"persona_look_photo","persona_id":persona,"photo_id":"../x",
                "sha256":"a"}),
            json!({"op":"persona_look_photo","persona_id":persona,"photo_id":persona}),
            json!({"op":"persona_lookup","persona_id":persona}),
            json!({"op":"private_memory_recall","persona_id":persona,"query":"x"}),
            json!({"op":"private_memory_save","persona_id":persona,"kind":"private",
                "content":"x","private":true}),
            json!({"op":"persona_lookup","persona_id":persona,"query":"x","budget_tokens":1}),
            json!({"op":"persona_capabilities","persona_id":persona}),
            json!({"op":"persona_card"}),
            json!({"op":"persona_offline","persona_id":persona,"etag":"x"}),
            json!({"op":"report_context_window","model":"m"}),
            json!({"op":"report_context_window","model":"m","context_window":-1}),
            json!({"op":"persona_propose","persona_id":persona,"kind":"add"}),
            json!({"op":"persona_propose","persona_id":persona,"kind":"add","operation_id":"x"}),
            json!({"op":"persona_propose","persona_id":persona,"kind":"remove",
                "operation_id":persona,"author":"owner"}),
            json!({"op":"persona_propose","persona_id":persona,"kind":"steps","item_id":persona,
                "expected_revision":4,"operation_id":persona,"steps":[{"text":"x","done":true}]}),
            json!({"op":"persona_report_step","persona_id":persona,"goal_id":persona,
                "step_id":persona,"operation_id":persona}),
            json!({"op":"persona_report_step","persona_id":persona,"goal_id":persona,
                "step_id":persona,"expected_revision":4,"operation_id":persona,"basis":"verified"}),
            json!({"op":"persona_switch_look","persona_id":persona,"look_id":"x"}),
            json!({"op":"persona_switch_look","persona_id":persona,"look_id":persona,"extra":1}),
            json!({"op":"persona_context","persona_id":persona,"query":"x","version":300}),
            json!({"op":"persona_context","persona_id":persona,"query":"x","version":2,
                "with_personas":["x"]}),
            json!({"op":"persona_context","persona_id":persona,"query":"x","version":2,"work":1}),
            json!({"op":"persona_context","persona_id":persona,"query":"x","version":2,
                "turn":{"who":"x"}}),
            json!({"op":"memory_sources","persona_id":persona}),
            json!({"op":"memory_sources","persona_id":persona,"memory_ids":["x"]}),
            json!({"op":"save_memory","persona_id":persona,"content":"x","weight":0.5,"turn_id":"x"}),
        ] {
            assert!(serde_json::from_value::<Op>(bad).is_err());
        }
        assert!(matches!(
            serde_json::from_value::<Op>(json!({"op":"persona_propose","persona_id":persona,
                "kind":"remove","item_id":persona,"operation_id":persona})),
            Ok(Op::PersonaPropose {
                item_id: Some(_),
                value: None,
                ..
            })
        ));
        assert!(matches!(
            serde_json::from_value::<Op>(json!({"op":"persona_propose","persona_id":persona,
                "kind":"steps","item_id":persona,"expected_revision":4,"operation_id":persona,
                "steps":[{"step_id":persona,"text":"Read"},{"text":"Bind"}]})),
            Ok(Op::PersonaPropose { steps: Some(steps), .. }) if steps.len() == 2
        ));
        assert!(
            serde_json::from_value::<Op>(json!({"op":"persona_report_step",
            "persona_id":persona,"goal_id":persona,"step_id":persona,"expected_revision":4,
            "operation_id":persona}))
            .is_ok()
        );
        assert_eq!(context_version(None, Some(10), Some(1), false), Ok(1));
        assert_eq!(context_version(Some(1), None, None, false), Ok(1));
        assert_eq!(context_version(Some(2), None, None, true), Ok(2));
        assert_eq!(context_version(Some(2), None, None, false), Ok(2));
        for (v, b, e, k) in [
            (Some(2), Some(10), None, false),
            (Some(2), None, Some(1), true),
            (Some(1), None, None, true),
            (None, None, None, true),
            (Some(3), None, None, false),
        ] {
            assert_eq!(context_version(v, b, e, k), Err(Error::Protocol));
        }
    }
    #[test]
    fn last_error_is_per_thread_and_per_client() {
        let stored = |handle| LAST_ERRORS.with(|e| e.borrow().get(&handle).cloned());
        toastlink_core::account::clear_last_failure();
        remember(7001, 3);
        remember(7002, 12);
        let local: Value = serde_json::from_slice(&stored(7001).unwrap()).unwrap();
        assert_eq!(
            local,
            json!({"code": 3, "http_status": null, "error": null})
        );
        assert!(
            std::thread::spawn(move || LAST_ERRORS.with(|e| e.borrow().get(&7001).is_none()))
                .join()
                .unwrap()
        );
        remember(7001, 0);
        assert!(stored(7001).is_none());
        assert!(stored(7002).is_some());
        // Only client handles have details.
        let bytes = insert(Object::Bytes(vec![1])).unwrap();
        let mut out = 0;
        assert_eq!(unsafe { toast_account_v2_last_error(bytes, &mut out) }, 3);
        assert_eq!(
            unsafe { toast_account_v2_last_error(bytes, std::ptr::null_mut()) },
            3
        );
        assert_eq!(toast_account_v2_release(bytes), 0);
    }
    #[test]
    fn prepare_preserves_legacy_requests_and_accepts_hybrid_mode() {
        let mut request = json!({
            "op": "prepare", "persona_id": null,
            "messages": [], "memory_query": "topic", "memory_limit": 20
        });
        assert!(matches!(
            serde_json::from_value::<Op>(request.clone()),
            Ok(Op::Prepare {
                memory_limit: 20,
                retrieval_mode: None,
                ..
            })
        ));
        request["retrieval_mode"] = json!("semantic_hybrid");
        assert!(matches!(
            serde_json::from_value::<Op>(request),
            Ok(Op::Prepare { memory_limit: 20, retrieval_mode: Some(mode), .. })
                if mode == "semantic_hybrid"
        ));
    }

    #[test]
    fn save_memory_accepts_supplied_and_omitted_origin_fields() {
        let persona = Uuid::new_v4();
        let legacy = json!({
            "op":"save_memory", "persona_id":persona,
            "content":"hello", "weight":0.5
        });
        assert!(matches!(
            serde_json::from_value::<Op>(legacy),
            Ok(Op::SaveMemory { persona_id, origin_kind: None, origin_ref: None, .. })
                if persona_id == persona
        ));
        let annotated = json!({
            "op":"save_memory", "persona_id":persona,
            "content":"hello", "weight":0.5,
            "origin_kind":"user_saved", "origin_ref":"turn:123"
        });
        assert!(matches!(
            serde_json::from_value::<Op>(annotated),
            Ok(Op::SaveMemory { origin_kind: Some(kind), origin_ref: Some(reference), .. })
                if kind == "user_saved" && reference == "turn:123"
        ));
        let with_extra = json!({
            "op":"save_memory", "persona_id":persona,
            "content":"hello", "weight":0.5,
            "origin_kind":"assistant_saved", "unexpected":"value"
        });
        assert!(serde_json::from_value::<Op>(with_extra).is_err());
    }

    #[test]
    fn unified_visual_operations_are_strictly_scoped() {
        let persona = Uuid::new_v4();
        let manifest = json!({"op":"visuals","persona_id":persona});
        assert!(matches!(serde_json::from_value::<Op>(manifest.clone()),
            Ok(Op::Visuals { persona_id }) if persona_id == persona));
        let mut extra = manifest;
        extra["account_id"] = json!("untrusted");
        assert!(serde_json::from_value::<Op>(extra).is_err());
        let request = json!({"op":"visual_asset","persona_id":persona,
            "kind":"sprites","sha256":"a".repeat(64),"mime":"image/png"});
        assert!(matches!(serde_json::from_value::<Op>(request.clone()),
            Ok(Op::VisualAsset { persona_id, kind: VisualKind::Sprites, .. }) if persona_id == persona));
        for kind in ["../other", "expansion"] {
            let mut invalid = request.clone();
            invalid["kind"] = json!(kind);
            assert!(serde_json::from_value::<Op>(invalid).is_err());
        }
        assert!(serde_json::from_value::<Op>(json!({
            "op":"expansion_manifest","persona_id":persona
        }))
        .is_err());
    }

    #[test]
    fn restore_last_memory_operation_parses_and_rejects_extra_fields() {
        let persona = Uuid::new_v4();
        let operation = serde_json::json!({
            "op":"restore_last_memory", "persona_id":persona
        });
        assert!(matches!(
            serde_json::from_value::<Op>(operation),
            Ok(Op::RestoreLastMemory { persona_id }) if persona_id == persona
        ));
        let extra = serde_json::json!({
            "op":"restore_last_memory", "persona_id":persona, "account_id":"untrusted"
        });
        assert!(serde_json::from_value::<Op>(extra).is_err());
    }

    #[test]
    fn bounded_inputs_and_owned_result_lifetime() {
        let mut out = 17;
        assert_eq!(
            unsafe { toast_account_v2_open(std::ptr::null(), 0, &mut out) },
            3
        );
        assert_eq!(out, 0);
        let invalid = [0xff];
        assert_eq!(
            unsafe { toast_account_v2_open(invalid.as_ptr(), invalid.len(), &mut out) },
            3
        );
        let handle = insert(Object::Bytes(b"ok".to_vec())).unwrap();
        let mut len = 0;
        let mut buf = [0; 2];
        assert_eq!(
            unsafe { toast_account_v2_copy(handle, buf.as_mut_ptr(), 1, &mut len) },
            3
        );
        assert_eq!(len, 2);
        assert_eq!(
            unsafe { toast_account_v2_copy(handle, buf.as_mut_ptr(), 2, &mut len) },
            0
        );
        assert_eq!(&buf, b"ok");
        assert_eq!(toast_account_v2_release(handle), 0);
        assert_eq!(
            unsafe { toast_account_v2_copy(handle, buf.as_mut_ptr(), 2, &mut len) },
            3
        );
        assert_eq!(len, 0);
    }
}
