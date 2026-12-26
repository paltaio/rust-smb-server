//! Per-frame dispatch: parse header, route to handler, sign response, encode.

use std::borrow::Cow;
use std::sync::Arc;

use crate::proto::auth::ntlm::Identity;
use crate::proto::crypto::encrypt::{is_transform, transform_session_id};
use crate::proto::crypto::{PreauthIntegrity, SessionCipher, TRANSFORM_HEADER_LEN, sign};
use crate::proto::framing::MAX_FRAME_PAYLOAD;
use crate::proto::header::{
    Command, HeaderTail, SMB2_FLAGS_ASYNC_COMMAND, SMB2_FLAGS_RELATED_OPERATIONS,
    SMB2_FLAGS_SERVER_TO_REDIR, SMB2_FLAGS_SIGNED, SMB2_HEADER_LEN, Smb2Header,
};
use crate::proto::messages::{Dialect, ErrorResponse, FileId};
use tracing::{Instrument, debug, debug_span, error, warn};

use crate::conn::chain;
use crate::conn::credits::{CreditWindow, charge_covers};
use crate::conn::limits::supports_multi_credit;
use crate::conn::related::{RelatedContext, needs_session, needs_tree};
use crate::conn::state::{Connection, Session};
use crate::files::AfterSend;
use crate::handlers::{self, Outcome, Pending};
use crate::ntstatus;
use crate::server::ServerState;

/// Result of a handler: a complete (unsigned) response payload + the NTSTATUS
/// to set in the header. The dispatcher patches the header, applies signing
/// (if required), and ships the bytes.
pub struct HandlerResponse {
    /// Encoded body, followed by any READ data.
    pub body: Vec<u8>,
    pub(crate) read_data: bytes::Bytes,
    /// NTSTATUS for the response header.
    pub status: u32,
    /// Optional override for `tree_id` on the response header (e.g.
    /// TREE_CONNECT returns the freshly minted tree id).
    pub override_tree_id: Option<u32>,
    /// Optional override for `session_id` on the response header (e.g.
    /// SESSION_SETUP returns the freshly minted session id).
    pub override_session_id: Option<u64>,
    /// If true, the dispatcher will not sign the response. Used for
    /// pre-session-setup messages where no key exists yet.
    pub skip_signing: bool,
    /// The final SESSION_SETUP request ends the 3.1.1 preauth hash. The
    /// session keys derived from that hash sign the success response.
    pub take_preauth_snapshot_for_session: Option<u64>,
    /// Lease breaks held back until this response is queued.
    pub(crate) after_send: Vec<AfterSend>,
}

impl HandlerResponse {
    pub fn ok(body: Vec<u8>) -> Self {
        Self {
            body,
            read_data: bytes::Bytes::new(),
            status: ntstatus::STATUS_SUCCESS,
            override_tree_id: None,
            override_session_id: None,
            skip_signing: false,
            take_preauth_snapshot_for_session: None,
            after_send: Vec::new(),
        }
    }

    pub fn err(status: u32) -> Self {
        let er = ErrorResponse::status(status);
        let mut buf = Vec::new();
        er.write_to(&mut buf).expect("error response encodes");
        Self {
            status,
            ..Self::ok(buf)
        }
    }
}

/// One response of a frame, before the responses are joined.
struct Reply {
    bytes: Vec<u8>,
    signing_key: Option<[u8; 16]>,
    must_sign: bool,
    /// The session the response is encrypted for and its keys, when it
    /// must be encrypted.
    cipher: Option<(u64, Arc<SessionCipher>)>,
    after_send: Vec<AfterSend>,
    form: ReplyForm,
}

/// How a response header is formed: a response sent at once, the interim
/// response of a request that completes later (MS-SMB2 3.3.4.2), or that
/// request's final response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReplyForm {
    Sync,
    Interim(u64),
    Final(u64),
}

/// What answering a request needs from it, kept so a request completed
/// later is answered as it would have been at once: signed with the key of
/// the session it came on even after a LOGOFF, and encrypted the same way.
#[derive(Clone)]
pub(crate) struct ReplyCtx {
    hdr: Smb2Header,
    session: Option<Arc<tokio::sync::RwLock<Session>>>,
    cipher: Option<Arc<SessionCipher>>,
    encrypted: bool,
}

impl ReplyCtx {
    async fn new(conn: &Connection, hdr: &Smb2Header, encrypted: bool) -> Self {
        let session = conn.sessions.read().await.get(&hdr.session_id).cloned();
        let cipher = response_cipher(hdr, encrypted, session.as_ref()).await;
        Self {
            hdr: *hdr,
            session,
            cipher,
            encrypted,
        }
    }

    /// The response `resp` in `form`. Credits go with the interim response
    /// of an asynchronous request, so its final response grants none
    /// (MS-SMB2 3.3.4.1.2, 3.3.4.3, 3.3.4.4); an interim response is never
    /// signed (MS-SMB2 3.3.4.2).
    async fn build(
        &self,
        conn: &Arc<Connection>,
        mut resp: HandlerResponse,
        form: ReplyForm,
    ) -> Reply {
        let interim = matches!(form, ReplyForm::Interim(_));
        let must_sign = self.hdr.command == Command::SessionSetup
            && resp.status == ntstatus::STATUS_SUCCESS
            && !resp.skip_signing
            && !interim;
        resp.skip_signing |= interim || (!must_sign && (self.cipher.is_some() || self.encrypted));
        let after_send = std::mem::take(&mut resp.after_send);
        let granted = match form {
            ReplyForm::Final(_) => 0,
            ReplyForm::Sync | ReplyForm::Interim(_) => grant_credits(conn, &self.hdr),
        };
        let (bytes, signing_key) =
            build_response_bytes(conn, &self.hdr, resp, self.session.as_ref(), granted, form).await;
        let mut reply = Reply {
            bytes,
            signing_key,
            must_sign,
            cipher: self.cipher.clone().map(|c| (self.hdr.session_id, c)),
            after_send,
            form,
        };
        // Revocation can remove the new session while SESSION_SETUP waits
        // for the previous session's opens to close.
        if reply.must_sign && reply.signing_key.is_none() {
            let mut error = HandlerResponse::err(ntstatus::STATUS_USER_SESSION_DELETED);
            error.skip_signing = true;
            (reply.bytes, reply.signing_key) =
                build_response_bytes(conn, &self.hdr, error, None, granted, form).await;
            reply.must_sign = false;
        }
        reply
    }
}

/// The frame answering a request frame.
pub(crate) struct Outgoing {
    pub bytes: Vec<u8>,
    /// Dropped once `bytes` is queued, which sends the lease breaks held
    /// back until then.
    pub after_send: Vec<AfterSend>,
    /// The rest of the chain, after a request that went asynchronous; runs
    /// once `bytes`, which ends with its interim response, is queued.
    pub continuation: Option<Continuation>,
}

impl Outgoing {
    fn plain(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            after_send: Vec::new(),
            continuation: None,
        }
    }
}

/// The requests of one frame and how far they have run.
struct Chain<'a> {
    frame: Cow<'a, [u8]>,
    requests: Vec<chain::Request>,
    next: usize,
    /// Requests already run out of order: CANCELs taken ahead of the
    /// request they follow, once it went asynchronous.
    handled: Vec<bool>,
    related: RelatedContext,
    chain_failure: Option<u32>,
    encrypted: bool,
    /// The chain runs after an asynchronous request, beside the reader.
    continued: bool,
}

impl Chain<'_> {
    /// The requests not yet run, without the bytes of those that have, for
    /// a continuation to keep.
    fn rest(self) -> Chain<'static> {
        let done = self.next.min(self.requests.len());
        let cut = self.requests[..done]
            .last()
            .map_or(0, |request| request.range.end);
        let requests = self.requests[done..]
            .iter()
            .map(|request| chain::Request {
                header: request.header,
                range: request.range.start - cut..request.range.end - cut,
            })
            .collect();
        Chain {
            frame: Cow::Owned(self.frame[cut..].to_vec()),
            requests,
            next: 0,
            handled: self.handled[done..].to_vec(),
            related: self.related,
            chain_failure: self.chain_failure,
            encrypted: self.encrypted,
            continued: true,
        }
    }
}

/// A request that went asynchronous, with what its final response needs.
struct Suspended {
    pending: Pending,
    ctx: ReplyCtx,
    /// The request as it ran, related ids filled in.
    request: Vec<u8>,
}

/// The part of a compound frame that runs after a request in it went
/// asynchronous (MS-SMB2 3.3.5.2.7.2): that request's final response and
/// the responses of the requests after it go out in a frame of their own.
pub(crate) struct Continuation {
    chain: Chain<'static>,
    transform: Option<(u64, Arc<SessionCipher>)>,
    suspended: Suspended,
}

impl Continuation {
    /// Waits for the asynchronous request, then runs the rest of the chain
    /// and sends what it answers. Another request that goes asynchronous
    /// ends that frame with its interim response and is waited for in turn.
    pub(crate) async fn run(self, server: Arc<ServerState>, conn: Arc<Connection>) {
        let Continuation {
            mut chain,
            transform,
            mut suspended,
        } = self;
        loop {
            let Suspended {
                pending,
                ctx,
                request,
            } = suspended;
            let async_id = pending.op.async_id;
            let resp = pending.work.await;
            conn.pending.finish(async_id);
            let reply = ctx.build(&conn, resp, ReplyForm::Final(async_id)).await;
            let mut replies = Vec::new();
            let remaining = chain.requests.len() - chain.next;
            push_reply(
                &conn,
                &mut replies,
                reply,
                &ctx.hdr,
                remaining,
                chain.encrypted,
            )
            .await;
            let pushed = &replies.last().expect("just pushed").bytes;
            chain.related.update(ctx.hdr.command, &request, pushed);
            let next = run_chain(&server, &conn, &mut chain, &mut replies).await;
            match finish_frame(&conn, replies, transform.clone()).await {
                Some((bytes, after_send)) => {
                    if conn.outbound.send(bytes).await.is_err() {
                        return;
                    }
                    drop(after_send);
                }
                None => {
                    conn.outbound.kill();
                    return;
                }
            }
            match next {
                Some(next) => {
                    chain = chain.rest();
                    suspended = next;
                }
                None => return,
            }
        }
    }
}

/// Top-level frame dispatch. Returns the frame to push into the writer
/// channel, or `None` if the request elicits no response (CANCEL).
pub(crate) async fn dispatch_frame(
    server: &Arc<ServerState>,
    conn: &Arc<Connection>,
    frame: &[u8],
) -> Option<Outgoing> {
    // SMB1 multi-protocol bootstrap (MS-SMB2 §3.3.5.3.1). The only SMB1 we
    // accept: a NEGOTIATE_REQUEST listing "SMB 2.???" or "SMB 2.002", as the
    // first request on the connection (3.3.5.3).
    if is_smb1_negotiate(frame) {
        // Its MessageId counts as 0 (MS-SMB2 3.3.5.2.3).
        if conn.dialect.read().await.is_some() || !lock_credits(conn).consume(0, 1) {
            warn!("SMB1 NEGOTIATE is not the first request; closing connection");
            conn.request_disconnect();
            return None;
        }
        let reply = handle_smb1_multi_protocol(server, conn, frame).await;
        if reply.is_none() {
            warn!("SMB1 NEGOTIATE without an SMB2 dialect; closing connection");
            conn.request_disconnect();
        }
        return reply.map(Outgoing::plain);
    }
    let (frame, transform) = if is_transform(frame) {
        match decrypt_frame(conn, frame).await {
            Ok((message, session_id, cipher)) => (Cow::Owned(message), Some((session_id, cipher))),
            Err(reason) => {
                warn!(%reason, "encrypted message refused; closing connection");
                conn.request_disconnect();
                return None;
            }
        }
    } else {
        (Cow::Borrowed(frame), None)
    };
    let dialect = *conn.dialect.read().await;
    let requests = match chain::split(&frame, dialect).and_then(|requests| match &transform {
        Some((session_id, _)) => chain::check_encrypted(&requests, *session_id).map(|()| requests),
        None => Ok(requests),
    }) {
        Ok(requests) => requests,
        Err(reason) => {
            warn!(%reason, "malformed frame; closing connection");
            conn.request_disconnect();
            return None;
        }
    };
    if let Err(message_id) = consume_message_ids(conn, &requests, dialect) {
        warn!(
            message_id,
            "MessageId outside the window; closing connection"
        );
        conn.request_disconnect();
        return None;
    }

    // A chain whose first request is marked related fails as a whole
    // (MS-SMB2 3.3.5.2.7.2).
    let chain_failure = (requests[0].header.flags & SMB2_FLAGS_RELATED_OPERATIONS != 0)
        .then_some(ntstatus::STATUS_INVALID_PARAMETER);
    let mut chain = Chain {
        frame,
        handled: vec![false; requests.len()],
        requests,
        next: 0,
        related: RelatedContext::default(),
        chain_failure,
        encrypted: transform.is_some(),
        continued: false,
    };
    let mut replies = Vec::new();
    let suspended = run_chain(server, conn, &mut chain, &mut replies).await;
    let (bytes, after_send) = finish_frame(conn, replies, transform.clone()).await?;
    let continuation = suspended.map(|suspended| Continuation {
        chain: chain.rest(),
        transform,
        suspended,
    });
    Some(Outgoing {
        bytes,
        after_send,
        continuation,
    })
}

/// Runs the chain's requests from where it stopped, adding their responses
/// to `replies`, until it ends or a request goes asynchronous; that one's
/// interim response is the last reply then.
async fn run_chain(
    server: &Arc<ServerState>,
    conn: &Arc<Connection>,
    chain: &mut Chain<'_>,
    replies: &mut Vec<Reply>,
) -> Option<Suspended> {
    let mut preauth: Option<(usize, PreauthReply)> = None;
    while chain.next < chain.requests.len() {
        let index = chain.next;
        chain.next += 1;
        if chain.handled[index] {
            continue;
        }
        let request = &chain.requests[index];
        let mut req_hdr = request.header;
        // Hash the challenge before a later SESSION_SETUP uses it. Only
        // CANCEL can leave the challenge last, without compound padding.
        if req_hdr.command != Command::Cancel
            && let Some((index, hash)) = preauth.take()
        {
            hash.finish(conn, &mut replies[index].bytes, true).await;
        }
        let range = request.range.clone();
        let remaining = chain.requests.len() - chain.next;
        let received = &chain.frame[range.clone()];
        let mut sub_frame = Cow::Borrowed(received);
        let mut failure = chain.chain_failure;
        if failure.is_none()
            && req_hdr.flags & SMB2_FLAGS_RELATED_OPERATIONS != 0
            && let Err(f) = chain.related.apply_borrowed(&mut sub_frame, &mut req_hdr)
        {
            failure = Some(f.status);
            if f.rest_of_chain {
                chain.chain_failure = Some(f.status);
            }
        }
        // The rest of a chain runs beside the reader once a request in it
        // went asynchronous, so nothing that has to run in order with the
        // connection's other frames, as the 3.1.1 preauth hash does, runs
        // there.
        if failure.is_none()
            && chain.continued
            && matches!(req_hdr.command, Command::Negotiate | Command::SessionSetup)
        {
            failure = Some(ntstatus::STATUS_INVALID_PARAMETER);
        }

        match failure {
            Some(_) if req_hdr.command == Command::Cancel => {}
            Some(status) => {
                debug!(
                    command = ?req_hdr.command,
                    status,
                    "related request fails without running"
                );
                let ctx = ReplyCtx::new(conn, &req_hdr, chain.encrypted).await;
                let reply = ctx
                    .build(conn, HandlerResponse::err(status), ReplyForm::Sync)
                    .await;
                push_reply(conn, replies, reply, &req_hdr, remaining, chain.encrypted).await;
            }
            None => {
                // The request and the rest of the frame stay in memory while
                // this request waits.
                let retained = chain.frame.len() - range.start;
                let dispatched = dispatch_one(
                    server,
                    conn,
                    &sub_frame,
                    received,
                    chain.encrypted,
                    retained,
                )
                .await;
                let reply = match dispatched {
                    None => continue,
                    Some(Dispatched::Done(reply)) => reply,
                    Some(Dispatched::Preauth(reply, hash)) => {
                        preauth = Some((replies.len(), hash));
                        reply
                    }
                    Some(Dispatched::Pending(pending, ctx)) => {
                        let async_id = pending.op.async_id;
                        // An indefinite wait would also hold up every
                        // later request in the chain, including an unlock.
                        if matches!(req_hdr.command, Command::ChangeNotify | Command::Lock)
                            && remaining > 0
                        {
                            conn.pending.finish(async_id);
                            drop(pending);
                            let error = HandlerResponse::err(ntstatus::STATUS_INTERNAL_ERROR);
                            ctx.build(conn, error, ReplyForm::Sync).await
                        } else if fits(replies, ERROR_RESPONSE_ROOM, remaining) {
                            let interim = ctx
                                .build(
                                    conn,
                                    HandlerResponse::err(ntstatus::STATUS_PENDING),
                                    ReplyForm::Interim(async_id),
                                )
                                .await;
                            push_reply(
                                conn,
                                replies,
                                interim,
                                &req_hdr,
                                remaining,
                                chain.encrypted,
                            )
                            .await;
                            let request = sub_frame.into_owned();
                            take_cancels(server, conn, chain).await;
                            return Some(Suspended {
                                pending,
                                ctx,
                                request,
                            });
                        } else {
                            // No room for an interim response: the request
                            // fails at once.
                            conn.pending.finish(async_id);
                            drop(pending);
                            let error = HandlerResponse::err(ntstatus::STATUS_INVALID_PARAMETER);
                            ctx.build(conn, error, ReplyForm::Sync).await
                        }
                    }
                };
                push_reply(conn, replies, reply, &req_hdr, remaining, chain.encrypted).await;
                let pushed = &replies.last().expect("just pushed").bytes;
                chain.related.update(req_hdr.command, &sub_frame, pushed);
            }
        }
    }
    if let Some((index, hash)) = preauth {
        let has_next = index + 1 < replies.len();
        hash.finish(conn, &mut replies[index].bytes, has_next).await;
    }
    None
}

/// Runs the CANCELs compounded after a request that just went
/// asynchronous, so they can reach it (MS-SMB2 3.3.5.16). A CANCEL marked
/// related, or one that fails its checks, runs in its turn instead.
async fn take_cancels(server: &Arc<ServerState>, conn: &Arc<Connection>, chain: &mut Chain<'_>) {
    for index in chain.next..chain.requests.len() {
        let request = &chain.requests[index];
        if request.header.command != Command::Cancel
            || request.header.flags & SMB2_FLAGS_RELATED_OPERATIONS != 0
        {
            continue;
        }
        let received = &chain.frame[request.range.clone()];
        if dispatch_one(server, conn, received, received, chain.encrypted, 0)
            .await
            .is_none()
        {
            chain.handled[index] = true;
        }
    }
}

/// Whether a response of `len` bytes fits in the frame after `replies`,
/// with room kept for an error response to each of the `remaining`
/// requests after it.
fn fits(replies: &[Reply], len: usize, remaining: usize) -> bool {
    let response_len = replies
        .iter()
        .fold(0, |sum, r| align_8(sum) + r.bytes.len());
    align_8(response_len) + len + remaining * ERROR_RESPONSE_ROOM + TRANSFORM_HEADER_LEN
        <= MAX_FRAME_PAYLOAD as usize
}

/// Adds `reply` to the replies of a frame. A response that does not fit is
/// replaced by an error response. A CREATE replaced that way closes the
/// open it made first, so the client is left with no open or lease it was
/// not told about.
async fn push_reply(
    conn: &Arc<Connection>,
    replies: &mut Vec<Reply>,
    mut reply: Reply,
    req_hdr: &Smb2Header,
    remaining: usize,
    encrypted: bool,
) {
    if !fits(replies, reply.bytes.len(), remaining) {
        warn!(
            len = reply.bytes.len(),
            "response does not fit in one frame"
        );
        if req_hdr.command == Command::Create
            && read_u32(&reply.bytes, 0x08) == ntstatus::STATUS_SUCCESS
            && let Some(file_id) = created_file_id(&reply.bytes)
            && let Ok(tree) = handlers::shared::lookup_session_tree(conn, req_hdr).await
        {
            handlers::shared::discard_open(&tree, file_id).await;
        }
        drop(std::mem::take(&mut reply.after_send));
        let mut error = HandlerResponse::err(ntstatus::STATUS_INVALID_PARAMETER);
        error.skip_signing = encrypted || reply.cipher.is_some();
        let granted = read_u16(&reply.bytes, 0x0E);
        let (bytes, signing_key) =
            build_response_bytes(conn, req_hdr, error, None, granted, reply.form).await;
        reply.bytes = bytes;
        reply.signing_key = signing_key;
        reply.must_sign = false;
    }
    replies.push(reply);
}

/// FileId of a CREATE response.
fn created_file_id(response: &[u8]) -> Option<FileId> {
    let at = SMB2_HEADER_LEN + 64;
    let bytes = response.get(at..at + 16)?;
    Some(FileId::new(read_u64(bytes, 0), read_u64(bytes, 8)))
}

/// Joins the replies of a frame and encrypts the frame when it must be.
/// Returns the frame and the guards to drop once it is queued, or `None`
/// for no replies. Failure to sign or encrypt the frame closes the
/// connection and returns `None`.
async fn finish_frame(
    conn: &Connection,
    mut replies: Vec<Reply>,
    transform: Option<(u64, Arc<SessionCipher>)>,
) -> Option<(Vec<u8>, Vec<AfterSend>)> {
    if replies.is_empty() {
        return None;
    }
    // A reply to an encrypted message is encrypted with the keys it came
    // with; otherwise the frame is encrypted when one of its responses must
    // be (MS-SMB2 3.3.4.1.4).
    let cipher = transform.or_else(|| replies.iter().find_map(|r| r.cipher.clone()));
    let after_send = replies
        .iter_mut()
        .flat_map(|r| std::mem::take(&mut r.after_send))
        .collect();
    let out = stitch_responses(conn, replies, cipher.is_some()).await?;
    let Some((session_id, cipher)) = cipher else {
        return Some((out, after_send));
    };
    match cipher.encrypt(session_id, &out) {
        Ok(encrypted) => Some((encrypted, after_send)),
        Err(e) => {
            error!(error = %e, "cannot encrypt response; closing connection");
            conn.request_disconnect();
            None
        }
    }
}

/// Preauth state after a handshake request.
enum PreauthReply {
    Negotiate,
    SessionSetup(PreauthIntegrity),
}

impl PreauthReply {
    async fn finish(self, conn: &Connection, bytes: &mut Vec<u8>, has_next: bool) {
        // A challenge replaced by a frame-size error ends the exchange.
        if matches!(self, Self::SessionSetup(_))
            && read_u32(bytes, 0x08) != ntstatus::STATUS_MORE_PROCESSING_REQUIRED
        {
            return;
        }
        if has_next {
            pad_response(bytes, 0);
        }
        match self {
            Self::Negotiate => conn
                .preauth
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .update(bytes),
            Self::SessionSetup(mut hash) => {
                hash.update(bytes);
                let sid = read_u64(bytes, 0x28);
                conn.session_preauth.write().await.insert(sid, hash);
            }
        }
    }
}

/// What handling one request produced.
enum Dispatched {
    Done(Reply),
    Preauth(Reply, PreauthReply),
    /// The request completes later; the context builds its responses.
    Pending(Pending, ReplyCtx),
}

/// Decrypts an encrypted message (MS-SMB2 3.3.5.2.1.1) and returns the SMB2
/// message inside, its TRANSFORM_HEADER SessionId and that session's keys.
/// Every failure closes the connection.
async fn decrypt_frame(
    conn: &Connection,
    frame: &[u8],
) -> Result<(Vec<u8>, u64, Arc<SessionCipher>), String> {
    if conn.cipher.read().await.is_none() {
        return Err("encryption is not negotiated".into());
    }
    let session_id = transform_session_id(frame).ok_or("message shorter than its header")?;
    let session = conn
        .sessions
        .read()
        .await
        .get(&session_id)
        .cloned()
        .ok_or(format!("unknown session {session_id:#x}"))?;
    let cipher = session
        .read()
        .await
        .cipher
        .clone()
        .ok_or("session has no encryption keys")?;
    let message = cipher.decrypt(frame).map_err(|e| e.to_string())?;
    Ok((message, session_id, cipher))
}

/// Takes each request's MessageIds out of the connection's window: one id,
/// or CreditCharge ids for a multi-credit request on SMB 2.1 and 3.x. CANCEL
/// takes none (MS-SMB2 3.3.5.2.3). Fails with the first MessageId that is not
/// available.
fn consume_message_ids(
    conn: &Connection,
    requests: &[chain::Request],
    dialect: Option<Dialect>,
) -> Result<(), u64> {
    let mut window = lock_credits(conn);
    for request in requests {
        let hdr = &request.header;
        if hdr.command == Command::Cancel {
            continue;
        }
        let count = if supports_multi_credit(dialect) {
            u64::from(hdr.credit_charge.max(1))
        } else {
            1
        };
        if !window.consume(hdr.message_id, count) {
            return Err(hdr.message_id);
        }
    }
    Ok(())
}

fn lock_credits(conn: &Connection) -> std::sync::MutexGuard<'_, CreditWindow> {
    conn.credits
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Credits to grant in the response to `req_hdr`.
fn grant_credits(conn: &Connection, req_hdr: &Smb2Header) -> u16 {
    lock_credits(conn).grant(
        req_hdr.credit_request_response,
        req_hdr.command == Command::Negotiate,
    )
}

/// Reuses the first reply's buffer. Each signature covers its own message
/// through the padding before the next header.
async fn stitch_responses(
    conn: &Connection,
    responses: Vec<Reply>,
    encrypted: bool,
) -> Option<Vec<u8>> {
    let algo = if !encrypted || responses.iter().any(|reply| reply.must_sign) {
        Some(*conn.signing_algo.read().await)
    } else {
        None
    };
    let mut out = Vec::new();
    let response_count = responses.len();

    for (index, reply) in responses.into_iter().enumerate() {
        if reply.must_sign && reply.signing_key.is_none() {
            error!("missing required signing key, closing connection");
            conn.request_disconnect();
            return None;
        }
        let start = out.len();
        if index == 0 {
            out = reply.bytes;
        } else {
            out.extend_from_slice(&reply.bytes);
        }
        if index + 1 < response_count {
            pad_response(&mut out, start);
        }
        if let (Some(algo), Some(key)) = (algo, reply.signing_key)
            && (!encrypted || reply.must_sign)
        {
            let message = &mut out[start..];
            message[0x10] |= SMB2_FLAGS_SIGNED as u8;
            if let Err(e) = sign(message, &key, algo) {
                error!(error = %e, "cannot sign response; closing connection");
                conn.request_disconnect();
                return None;
            }
        }
    }
    Some(out)
}

fn pad_response(out: &mut Vec<u8>, start: usize) {
    out.resize(align_8(out.len()), 0);
    let next = (out.len() - start) as u32;
    out[start + 0x14..start + 0x18].copy_from_slice(&next.to_le_bytes());
}

/// Bytes an error response takes in a compound response: the header and
/// the 8-byte ERROR body.
const ERROR_RESPONSE_ROOM: usize = SMB2_HEADER_LEN + 8;

const fn align_8(n: usize) -> usize {
    (n + 7) & !7
}

fn read_u16(buf: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([buf[offset], buf[offset + 1]])
}

pub(crate) fn read_u32(buf: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(buf[offset..offset + 4].try_into().expect("4 bytes"))
}

pub(crate) fn read_u64(buf: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(buf[offset..offset + 8].try_into().expect("8 bytes"))
}

/// Handles one request. `frame` is the request with related-operation ids
/// filled in; `received` is the same request as it arrived, which is what
/// the client signed and hashed; `encrypted` tells whether it arrived
/// encrypted; `retained` is the size of the request and the requests
/// compounded after it.
async fn dispatch_one(
    server: &Arc<ServerState>,
    conn: &Arc<Connection>,
    frame: &[u8],
    received: &[u8],
    encrypted: bool,
    retained: usize,
) -> Option<Dispatched> {
    let (req_hdr, body_bytes) = match Smb2Header::parse(frame) {
        Ok(p) => p,
        Err(e) => {
            warn!(error = %e, "failed to parse header");
            return None;
        }
    };

    let cmd = req_hdr.command;
    let mid = req_hdr.message_id;
    let sid = req_hdr.session_id;
    let tid = req_hdr.tree_id().unwrap_or(0);

    let span = debug_span!("dispatch", cmd = ?cmd, mid, sid, tid);
    async move {
        debug!("dispatch start");

        // The request's session, kept so LOGOFF's response can still be
        // signed with its key after the handler removes it.
        let ctx = ReplyCtx::new(conn, &req_hdr, encrypted).await;
        let request_session = ctx.session.clone();
        let reply = async |resp: HandlerResponse| ctx.build(conn, resp, ReplyForm::Sync).await;

        // An encrypted request is not signed; its decryption checked it.
        if !encrypted
            && let Err(status) = verify_request_signature(server, conn, &req_hdr, received).await
        {
            return Some(Dispatched::Done(reply(HandlerResponse::err(status)).await));
        }
        if let Err(status) =
            check_encryption(server, conn, &req_hdr, encrypted, request_session.as_ref()).await
        {
            return Some(Dispatched::Done(reply(HandlerResponse::err(status)).await));
        }

        // CANCEL is fire-and-forget - no response.
        if cmd == Command::Cancel {
            debug!("CANCEL received; no response");
            conn.pending.cancel(&req_hdr);
            return None;
        }

        let dialect = *conn.dialect.read().await;
        let malformed = !chain::body_is_well_formed(cmd, body_bytes);
        if malformed {
            warn!("request body does not match its StructureSize");
        }
        let undercharged = supports_multi_credit(dialect)
            && !charge_covers(req_hdr.credit_charge, chain::payload_size(cmd, body_bytes));
        if undercharged {
            warn!(
                credit_charge = req_hdr.credit_charge,
                "CreditCharge does not cover the payload"
            );
        }
        if malformed || undercharged {
            return Some(Dispatched::Done(
                reply(HandlerResponse::err(ntstatus::STATUS_INVALID_PARAMETER)).await,
            ));
        }

        let mut session_preauth = None;

        // 3.1.1 preauth is connection-scoped for NEGOTIATE, then per
        // SESSION_SETUP authentication exchange.
        if cmd == Command::Negotiate {
            let mut p = conn
                .preauth
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            p.update(received);
        } else if cmd == Command::SessionSetup
            && dialect == Some(crate::proto::messages::Dialect::Smb311)
        {
            let mut p = take_session_preauth(conn, req_hdr.session_id).await;
            p.update(received);
            session_preauth = Some(p);
        }

        if cmd == Command::SessionSetup {
            drop_stale_auths(conn, server.config.limits.handshake_timeout).await;
        }
        let resp = match handlers::dispatch_command(
            server, conn, &req_hdr, body_bytes, encrypted, retained,
        )
        .await
        {
            Outcome::Done(resp) => resp,
            Outcome::Pending(pending) => {
                debug!(async_id = pending.op.async_id, "request pending");
                return Some(Dispatched::Pending(pending, ctx.clone()));
            }
        };
        if cmd == Command::SessionSetup {
            track_pending_auth(conn, &req_hdr, &resp);
        }

        // If the handler asked for a preauth snapshot (3.1.1), take it now.
        if let Some(sid) = resp.take_preauth_snapshot_for_session {
            let snap = session_preauth
                .as_ref()
                .expect("SMB 3.1.1 SessionSetup snapshot requires per-session preauth")
                .snapshot();
            // Stash on the session - the handler already created it.
            let sessions = conn.sessions.read().await;
            if let Some(sess_arc) = sessions.get(&sid) {
                let mut sess = sess_arc.write().await;
                sess.preauth_snapshot = Some(snap);
                // For 3.1.1, derive the session keys from the snapshot.
                let dialect = *conn.dialect.read().await;
                if dialect == Some(crate::proto::messages::Dialect::Smb311) {
                    sess.signing_key =
                        crate::proto::crypto::signing_key_311(&sess.session_base_key, &snap);
                    if let Some(cipher) = *conn.cipher.read().await
                        && !sess.is_anonymous()
                    {
                        sess.cipher = Some(Arc::new(SessionCipher::derive(
                            cipher,
                            &sess.session_base_key,
                            Some(&snap),
                        )));
                    }
                }
            }
        }

        let response = reply(resp).await;
        if cmd == Command::Negotiate {
            return Some(Dispatched::Preauth(response, PreauthReply::Negotiate));
        }
        if let Some(hash) = session_preauth {
            return Some(Dispatched::Preauth(
                response,
                PreauthReply::SessionSetup(hash),
            ));
        }
        Some(Dispatched::Done(response))
    }
    .instrument(span)
    .await
}

/// The session keys a response is encrypted with (MS-SMB2 3.3.4.1.4): any
/// reply to an encrypted request; on an encrypted session, every reply but
/// NEGOTIATE and SESSION_SETUP; on a tree of an encrypted share, every
/// reply but those and TREE_CONNECT.
async fn response_cipher(
    hdr: &Smb2Header,
    encrypted: bool,
    session: Option<&Arc<tokio::sync::RwLock<Session>>>,
) -> Option<Arc<SessionCipher>> {
    let sess = session?.read().await;
    let cipher = sess.cipher.clone()?;
    if encrypted {
        return Some(cipher);
    }
    if matches!(hdr.command, Command::Negotiate | Command::SessionSetup) {
        return None;
    }
    if sess.encrypt_data {
        return Some(cipher);
    }
    if hdr.command == Command::TreeConnect {
        return None;
    }
    let tree = sess.trees.read().await.get(&hdr.tree_id()?).cloned()?;
    let encrypted_share = tree.read().await.share.encrypt_data;
    encrypted_share.then_some(cipher)
}

/// Refuses an unencrypted request on a session or on a tree whose traffic
/// is encrypted (MS-SMB2 3.3.5.2.9, 3.3.5.2.11). On SMB 3.0 and 3.0.2 that
/// holds only while RejectUnencryptedAccess is set. A session that cannot
/// encrypt is refused on an encrypted share while it is set.
async fn check_encryption(
    server: &ServerState,
    conn: &Connection,
    hdr: &Smb2Header,
    encrypted: bool,
    session: Option<&Arc<tokio::sync::RwLock<Session>>>,
) -> Result<(), u32> {
    let Some(session) = session else {
        return Ok(());
    };
    if encrypted || !needs_session(hdr.command) {
        return Ok(());
    }
    let reject = server.auth.settings.reject_unencrypted_access;
    let required = reject || *conn.dialect.read().await == Some(Dialect::Smb311);
    let sess = session.read().await;
    if sess.encrypt_data && required {
        warn!(command = ?hdr.command, "unencrypted request on an encrypted session");
        return Err(ntstatus::STATUS_ACCESS_DENIED);
    }
    if !needs_tree(hdr.command) {
        return Ok(());
    }
    let Some(tree) = sess
        .trees
        .read()
        .await
        .get(&hdr.tree_id().unwrap_or(0))
        .cloned()
    else {
        return Ok(());
    };
    let encrypted_share = tree.read().await.share.encrypt_data;
    let refused = if sess.cipher.is_some() {
        required
    } else {
        reject
    };
    if encrypted_share && refused {
        warn!(command = ?hdr.command, "unencrypted request on an encrypted share");
        return Err(ntstatus::STATUS_ACCESS_DENIED);
    }
    Ok(())
}

/// Drops SESSION_SETUP exchanges that started more than `timeout` ago, so
/// abandoned ones do not use up the connection's pending slots.
async fn drop_stale_auths(conn: &Connection, timeout: std::time::Duration) {
    let stale: Vec<u64> = {
        let mut started = conn
            .pending_auth_started
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let stale = started
            .iter()
            .filter(|(_, at)| at.elapsed() >= timeout)
            .map(|(&id, _)| id)
            .collect();
        for id in &stale {
            started.remove(id);
        }
        stale
    };
    if stale.is_empty() {
        return;
    }
    debug!(
        count = stale.len(),
        "dropping unfinished SESSION_SETUP exchanges"
    );
    let mut pending = conn.pending_auths.write().await;
    let mut preauth = conn.session_preauth.write().await;
    for id in stale {
        pending.remove(&id);
        preauth.remove(&id);
    }
}

/// Notes when a SESSION_SETUP exchange starts, and forgets it once it ends.
fn track_pending_auth(conn: &Connection, req_hdr: &Smb2Header, resp: &HandlerResponse) {
    let mut started = conn
        .pending_auth_started
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if resp.status == ntstatus::STATUS_MORE_PROCESSING_REQUIRED {
        let id = resp.override_session_id.unwrap_or(req_hdr.session_id);
        started.entry(id).or_insert_with(std::time::Instant::now);
    } else {
        started.remove(&req_hdr.session_id);
    }
}

async fn take_session_preauth(conn: &Arc<Connection>, session_id: u64) -> PreauthIntegrity {
    if session_id != 0
        && let Some(preauth) = conn.session_preauth.write().await.remove(&session_id)
    {
        return preauth;
    }

    conn.preauth
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone()
}

async fn verify_request_signature(
    _server: &Arc<ServerState>,
    conn: &Arc<Connection>,
    hdr: &Smb2Header,
    frame: &[u8],
) -> Result<(), u32> {
    if hdr.command == Command::Negotiate {
        if hdr.flags & SMB2_FLAGS_SIGNED != 0 {
            return Err(ntstatus::STATUS_INVALID_PARAMETER);
        }
        return Ok(());
    }
    if hdr.session_id == 0 {
        return Ok(());
    }
    let sessions = conn.sessions.read().await;
    let sess_arc = match sessions.get(&hdr.session_id) {
        Some(s) => s.clone(),
        None => {
            // Unknown session.
            if hdr.flags & SMB2_FLAGS_SIGNED == 0 {
                return Ok(());
            }
            return Err(ntstatus::STATUS_USER_SESSION_DELETED);
        }
    };
    drop(sessions);

    if hdr.flags & SMB2_FLAGS_SIGNED != 0 {
        let sess = sess_arc.read().await;
        if matches!(sess.identity, Identity::Anonymous) {
            return Ok(());
        }
        let key = sess.signing_key;
        drop(sess);
        let algo = *conn.signing_algo.read().await;
        if let Err(e) = crate::proto::crypto::verify(frame, &key, algo) {
            warn!(error = %e, "request signature verification failed");
            return Err(ntstatus::STATUS_ACCESS_DENIED);
        }
    } else if hdr.command != Command::SessionSetup {
        let sess = sess_arc.read().await;
        let need = sess.signing_required && !matches!(sess.identity, Identity::Anonymous);
        drop(sess);
        if need {
            warn!(?hdr.command, "missing required signature on request");
            return Err(ntstatus::STATUS_ACCESS_DENIED);
        }
    }
    Ok(())
}

/// Encodes the unsigned reply and keeps its signing key even if LOGOFF
/// has already removed the session from the table.
async fn build_response_bytes(
    conn: &Connection,
    req_hdr: &Smb2Header,
    handler_resp: HandlerResponse,
    request_session: Option<&Arc<tokio::sync::RwLock<crate::conn::state::Session>>>,
    granted: u16,
    form: ReplyForm,
) -> (Vec<u8>, Option<[u8; 16]>) {
    let mut hdr = *req_hdr;
    hdr.credit_request_response = granted;
    hdr.flags |= SMB2_FLAGS_SERVER_TO_REDIR;
    hdr.flags &= !SMB2_FLAGS_SIGNED;
    hdr.next_command = 0;
    hdr.channel_sequence_status = handler_resp.status;
    match form {
        ReplyForm::Sync => {
            hdr.flags &= !SMB2_FLAGS_ASYNC_COMMAND;
            hdr.tail = HeaderTail::sync(
                handler_resp
                    .override_tree_id
                    .unwrap_or_else(|| req_hdr.tree_id().unwrap_or(0)),
            );
        }
        ReplyForm::Interim(async_id) | ReplyForm::Final(async_id) => {
            hdr.flags |= SMB2_FLAGS_ASYNC_COMMAND;
            if matches!(form, ReplyForm::Final(_)) {
                // The final response starts its own frame.
                hdr.flags &= !SMB2_FLAGS_RELATED_OPERATIONS;
            }
            hdr.tail = HeaderTail::async_(async_id);
        }
    }
    if let Some(sid) = handler_resp.override_session_id {
        hdr.session_id = sid;
    }
    hdr.signature = [0u8; 16];

    let request_was_signed = req_hdr.flags & SMB2_FLAGS_SIGNED != 0;
    // A successful SESSION_SETUP can be the first message signed with the new key.
    let is_session_setup_success =
        req_hdr.command == Command::SessionSetup && handler_resp.status == ntstatus::STATUS_SUCCESS;
    let mut signing_key = None;
    if !handler_resp.skip_signing
        && hdr.session_id != 0
        && (request_was_signed || is_session_setup_success)
    {
        let current = conn.sessions.read().await.get(&hdr.session_id).cloned();
        let session = current.or_else(|| {
            request_session
                .filter(|_| hdr.session_id == req_hdr.session_id)
                .cloned()
        });
        if let Some(sess_arc) = session {
            let sess = sess_arc.read().await;
            let is_anon = matches!(sess.identity, Identity::Anonymous);
            if !is_anon && sess.signing_key != [0u8; 16] {
                signing_key = Some(sess.signing_key);
            }
        }
    }
    let mut out = Vec::with_capacity(
        SMB2_HEADER_LEN + handler_resp.body.len() + handler_resp.read_data.len(),
    );
    if let Err(e) = hdr.write(&mut out) {
        error!(error = %e, "failed to encode response header");
        return (Vec::new(), None);
    }
    out.extend_from_slice(&handler_resp.body);
    out.extend_from_slice(&handler_resp.read_data);

    (out, signing_key)
}

/// Detect and answer an SMB1 multi-protocol NEGOTIATE_REQUEST.
///
/// SMB1 frame layout for the request we accept:
/// * `[0..4]`  - magic `0xFF 'S' 'M' 'B'`
/// * `[4]`     - command (0x72 = SMB_COM_NEGOTIATE)
/// * `[5..32]` - rest of SMB1 header (status, flags, pid, tid, mid ...)
/// * `[32]`    - `WordCount` (0 for NEGOTIATE)
/// * `[33..35]` - `ByteCount` (u16 LE)
/// * `[35..]`  - dialect strings, each `0x02 <ASCII> 0x00`.
///
/// Returns `Some(reply_bytes)` only for a SMB1 NEGOTIATE that lists at least
/// one SMB2 dialect we recognise, and sets Connection.NegotiateDialect to
/// 0x02FF ("SMB 2.???") or 0x0202 ("SMB 2.002" alone).
async fn handle_smb1_multi_protocol(
    server: &Arc<ServerState>,
    conn: &Arc<Connection>,
    frame: &[u8],
) -> Option<Vec<u8>> {
    if frame.len() < 35 {
        return None;
    }
    let body_start = 33; // 32-byte header + 1-byte WordCount(=0)
    let byte_count = u16::from_le_bytes([frame[body_start], frame[body_start + 1]]) as usize;
    let blob_start = body_start + 2;
    let blob_end = (blob_start + byte_count).min(frame.len());
    let blob = &frame[blob_start..blob_end];

    let mut wants_wildcard = false;
    let mut wants_smb202 = false;
    let mut i = 0;
    while i < blob.len() {
        if blob[i] != 0x02 {
            break;
        }
        i += 1;
        let nul = match blob[i..].iter().position(|&b| b == 0) {
            Some(p) => p,
            None => break,
        };
        let s = std::str::from_utf8(&blob[i..i + nul]).unwrap_or("");
        match s {
            "SMB 2.???" => wants_wildcard = true,
            "SMB 2.002" => wants_smb202 = true,
            _ => {}
        }
        i += nul + 1;
    }

    let dialect = if wants_wildcard {
        Dialect::Smb2Wildcard
    } else if wants_smb202 {
        Dialect::Smb202
    } else {
        return None;
    };
    let chosen = dialect.as_u16();

    debug!(
        chosen = %format_args!("0x{chosen:04X}"),
        "SMB1 multi-protocol negotiate"
    );

    // Synthesize a request header so build_response_bytes can mint the
    // SERVER_TO_REDIR response. Per MS-SMB2 §3.3.5.3.1 the response uses
    // message_id=0, tree_id=0xFFFF, session_id=0.
    let req_hdr = Smb2Header {
        command: Command::Negotiate,
        message_id: 0,
        session_id: 0,
        tail: HeaderTail::Sync {
            reserved: 0,
            tree_id: 0xFFFF,
        },
        ..Default::default()
    };
    let resp = handlers::negotiate::multi_protocol_response(server, conn, chosen).await;
    if resp.status == ntstatus::STATUS_SUCCESS {
        *conn.dialect.write().await = Some(dialect);
    }
    let granted = grant_credits(conn, &req_hdr);
    Some(
        build_response_bytes(conn, &req_hdr, resp, None, granted, ReplyForm::Sync)
            .await
            .0,
    )
}

fn is_smb1_negotiate(frame: &[u8]) -> bool {
    frame.len() >= 5 && frame[0..4] == [0xFF, b'S', b'M', b'B'] && frame[4] == 0x72
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conn::state::{Session, TreeConnect};
    use crate::proto::crypto::{Cipher, SigningAlgo, sign::SIGN_CALLS, verify};
    use crate::proto::messages::{
        CloseRequest, CreateRequest, Dialect, FileId, LogoffRequest, QueryInfoRequest,
    };
    use crate::tests::memfs::MemFsBackend;
    use crate::{Access, Share, SmbServer};
    use tokio::sync::RwLock;
    use uuid::Uuid;

    fn test_conn() -> Arc<Connection> {
        Arc::new(Connection::new(Uuid::nil(), 1024 * 1024, 1024 * 1024))
    }

    const KEY: [u8; 16] = [0x42; 16];
    const RELATED_FILE_ID: FileId = FileId::new(u64::MAX, u64::MAX);

    /// Server with alice signed in on session 1 and connected to `home` on
    /// tree 1, signing with `KEY`.
    async fn signed_session() -> (Arc<ServerState>, Arc<Connection>) {
        session_with_file(b"data").await
    }

    async fn session_with_file(data: &[u8]) -> (Arc<ServerState>, Arc<Connection>) {
        let server = SmbServer::builder()
            .listen("127.0.0.1:0".parse().unwrap())
            .user("alice", "password")
            .share(
                Share::new("home", MemFsBackend::new().with_file("f.txt", data))
                    .user("alice", Access::ReadWrite),
            )
            .build()
            .expect("build");
        let state = server.state();
        let conn = test_conn();
        *conn.dialect.write().await = Some(Dialect::Smb300);
        *conn.signing_algo.write().await = SigningAlgo::AesCmac;
        {
            let mut credits = conn.credits.lock().expect("credits");
            assert!(credits.consume(0, 1));
            credits.grant(64, false);
        }

        let identity = Identity::User {
            user: "alice".to_string(),
            domain: String::new(),
        };
        let session = Session::new(identity, [0; 16], KEY, true, None);
        let share = state.find_share("home").await.expect("share");
        let tree = TreeConnect::new(1, share, Access::ReadWrite);
        session
            .trees
            .write()
            .await
            .insert(1, Arc::new(RwLock::new(tree)));
        conn.sessions
            .write()
            .await
            .insert(1, Arc::new(RwLock::new(session)));
        (state, conn)
    }

    /// Signed requests chained into one compound frame; every request after
    /// the first is related.
    fn signed_compound(requests: &[(Command, Vec<u8>)]) -> Vec<u8> {
        let mut frame = Vec::new();
        for (index, (command, body)) in requests.iter().enumerate() {
            let last = index + 1 == requests.len();
            let mut flags = SMB2_FLAGS_SIGNED;
            if index > 0 {
                flags |= SMB2_FLAGS_RELATED_OPERATIONS;
            }
            let hdr = Smb2Header {
                credit_charge: 1,
                command: *command,
                credit_request_response: 1,
                flags,
                message_id: index as u64 + 10,
                tail: HeaderTail::sync(1),
                session_id: 1,
                ..Default::default()
            };
            let mut msg = Vec::new();
            hdr.write(&mut msg).expect("header");
            msg.extend_from_slice(body);
            if !last {
                msg.resize(align_8(msg.len()), 0);
                let next = msg.len() as u32;
                msg[0x14..0x18].copy_from_slice(&next.to_le_bytes());
            }
            sign(&mut msg, &KEY, SigningAlgo::AesCmac).expect("sign");
            frame.extend_from_slice(&msg);
        }
        frame
    }

    fn create_body(path: &str) -> Vec<u8> {
        let name = crate::utils::utf16le(path);
        let mut create = Vec::new();
        CreateRequest {
            structure_size: 57,
            security_flags: 0,
            requested_oplock_level: 0,
            impersonation_level: 2,
            smb_create_flags: 0,
            reserved: 0,
            desired_access: 0x0012_0089,
            file_attributes: 0,
            share_access: 0x0000_0007,
            create_disposition: 1,
            create_options: 0,
            name_offset: 0x78,
            name_length: name.len() as u16,
            create_contexts_offset: 0,
            create_contexts_length: 0,
            name,
            create_contexts: vec![],
        }
        .write_to(&mut create)
        .expect("create");
        create
    }

    /// CREATE f.txt, then related QUERY_INFO and CLOSE on the new FileId.
    /// The QUERY_INFO response, 76 bytes, is padded in the compound.
    fn create_query_close() -> Vec<u8> {
        let mut query = Vec::new();
        QueryInfoRequest {
            structure_size: 41,
            info_type: 1,
            file_information_class: crate::info_class::FILE_EA_INFORMATION,
            output_buffer_length: 4096,
            input_buffer_offset: 0,
            reserved: 0,
            input_buffer_length: 0,
            additional_information: 0,
            flags: 0,
            file_id: RELATED_FILE_ID,
            input_buffer: vec![],
        }
        .write_to(&mut query)
        .expect("query");
        let mut close = Vec::new();
        CloseRequest {
            structure_size: 24,
            flags: 0,
            reserved: 0,
            file_id: RELATED_FILE_ID,
        }
        .write_to(&mut close)
        .expect("close");
        signed_compound(&[
            (Command::Create, create_body("f.txt")),
            (Command::QueryInfo, query),
            (Command::Close, close),
        ])
    }

    /// Each response in a compound frame: (status, bytes up to the next).
    fn split_responses(frame: &[u8]) -> Vec<(u32, &[u8])> {
        let mut out = Vec::new();
        let mut rest = frame;
        loop {
            let next = read_u32(rest, 0x14) as usize;
            let len = if next == 0 { rest.len() } else { next };
            out.push((read_u32(rest, 0x08), &rest[..len]));
            if next == 0 {
                return out;
            }
            rest = &rest[next..];
        }
    }

    #[tokio::test]
    async fn signed_related_compound_requests_are_accepted() {
        let (state, conn) = signed_session().await;
        let frame = dispatch_frame(&state, &conn, &create_query_close())
            .await
            .expect("response")
            .bytes;
        let statuses: Vec<u32> = split_responses(&frame).iter().map(|r| r.0).collect();
        assert_eq!(statuses, [ntstatus::STATUS_SUCCESS; 3]);
    }

    #[tokio::test]
    async fn compound_responses_are_signed_over_their_padding() {
        let (state, conn) = signed_session().await;
        let frame = dispatch_frame(&state, &conn, &create_query_close())
            .await
            .expect("response")
            .bytes;
        for (index, (_, response)) in split_responses(&frame).into_iter().enumerate() {
            assert_ne!(read_u32(response, 0x10) & SMB2_FLAGS_SIGNED, 0);
            assert!(
                verify(response, &KEY, SigningAlgo::AesCmac).is_ok(),
                "response {index} signature"
            );
        }
    }

    #[tokio::test]
    async fn standalone_response_reuses_the_reply_buffer() {
        let (_, conn) = signed_session().await;
        let request = signed_compound(&[(Command::Echo, vec![4, 0, 0, 0])]);
        let (hdr, _) = Smb2Header::parse(&request).unwrap();
        let ctx = ReplyCtx::new(&conn, &hdr, false).await;
        let echo = HandlerResponse::ok(vec![4, 0, 0, 0]);
        let reply = ctx.build(&conn, echo, ReplyForm::Sync).await;
        let buffer = reply.bytes.as_ptr();
        let (frame, _) = finish_frame(&conn, vec![reply], None).await.unwrap();
        assert_eq!(frame.as_ptr(), buffer);
        verify(&frame, &KEY, SigningAlgo::AesCmac).unwrap();
    }

    #[tokio::test]
    async fn standalone_read_avoids_redundant_copies() {
        use crate::conn::writer::{response_queue, writer_task};
        use crate::proto::framing::decode_frame;
        use crate::proto::messages::{ReadResponse, WriteRequest, WriteResponse};
        use crate::tests::allocations::MIB_ALLOCATIONS;
        use std::time::Duration;
        use tokio::io::AsyncReadExt;
        use tokio::net::{TcpListener, TcpStream};

        const MIB: usize = 1024 * 1024;
        // Overwrite an existing extent so file growth is outside the measurement.
        let (state, conn) = session_with_file(&vec![0; MIB]).await;
        let mut create = CreateRequest::parse(&create_body("f.txt")).unwrap();
        create.desired_access |= crate::access_mask::FILE_WRITE_DATA;
        let mut body = Vec::new();
        create.write_to(&mut body).unwrap();
        let open = signed_compound(&[(Command::Create, body)]);
        let created = dispatch_frame(&state, &conn, &open).await.unwrap();
        let id = created_file_id(&created.bytes).unwrap();

        let request = |command, message_id, data: &[u8]| {
            let hdr = Smb2Header {
                command,
                credit_charge: 16,
                credit_request_response: 16,
                message_id,
                tail: HeaderTail::sync(1),
                session_id: 1,
                flags: SMB2_FLAGS_SIGNED,
                ..Default::default()
            };
            let mut frame = Vec::new();
            hdr.write(&mut frame).unwrap();
            // READ and WRITE share the length, offset and FileId fields.
            let mut body = [0u8; 48];
            body[..2].copy_from_slice(&49u16.to_le_bytes());
            if command == Command::Write {
                body[2..4].copy_from_slice(&WriteRequest::STANDARD_DATA_OFFSET.to_le_bytes());
            }
            body[4..8].copy_from_slice(&(MIB as u32).to_le_bytes());
            body[16..24].copy_from_slice(&id.persistent.to_le_bytes());
            body[24..32].copy_from_slice(&id.volatile.to_le_bytes());
            frame.extend_from_slice(&body);
            frame.extend_from_slice(data);
            sign(&mut frame, &KEY, SigningAlgo::AesCmac).unwrap();
            frame
        };
        let data = crate::tests::data::pattern(MIB, 37);
        let write = request(Command::Write, 11, &data);
        let read = request(Command::Read, 27, &[0]);

        MIB_ALLOCATIONS.set(0);
        let written = dispatch_frame(&state, &conn, &write).await.unwrap();
        let write_allocs = MIB_ALLOCATIONS.get();
        let (hdr, body) = Smb2Header::parse(&written.bytes).unwrap();
        assert_eq!(hdr.channel_sequence_status, ntstatus::STATUS_SUCCESS);
        assert_eq!(WriteResponse::parse(body).unwrap().count as usize, MIB);

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (_, writer) = tokio::io::split(listener.accept().await.unwrap().0);
        let (tx, rx) = response_queue();
        let mut wire = vec![0; 4 + ReadResponse::STANDARD_DATA_OFFSET as usize + MIB];

        // Dispatch, the in-memory backend and the writer all run on this thread.
        MIB_ALLOCATIONS.set(0);
        let reply = dispatch_frame(&state, &conn, &read).await.unwrap();
        tx.send(reply.bytes).await.unwrap();
        drop(tx);
        let ((), received) = tokio::join!(
            writer_task(writer, rx, Duration::from_secs(5)),
            client.read_exact(&mut wire)
        );
        received.unwrap();
        let read_allocs = MIB_ALLOCATIONS.get();
        let (frame, rest) = decode_frame(&wire).unwrap();
        assert!(rest.is_empty());
        verify(frame, &KEY, SigningAlgo::AesCmac).unwrap();
        let (hdr, body) = Smb2Header::parse(frame).unwrap();
        assert_eq!(hdr.channel_sequence_status, ntstatus::STATUS_SUCCESS);
        assert_eq!(ReadResponse::parse(body).unwrap().data, data);
        eprintln!("allocations >= 1 MiB: READ {read_allocs}, WRITE {write_allocs}");
        assert!(read_allocs <= 2, "backend read and response buffer");
        assert_eq!(write_allocs, 0, "WRITE borrows the request data");
    }

    async fn enable_encryption(conn: &Connection, required: bool) -> SessionCipher {
        let cipher = Cipher::Aes128Ccm;
        *conn.cipher.write().await = Some(cipher);
        let session = conn.sessions.read().await[&1].clone();
        let mut session = session.write().await;
        session.cipher = Some(Arc::new(SessionCipher::new(cipher, &[1; 16], &[2; 16])));
        session.encrypt_data = required;
        SessionCipher::new(cipher, &[2; 16], &[1; 16])
    }

    #[tokio::test]
    async fn signed_response_signs_exactly_once() {
        use crate::conn::writer::response_queue;
        use crate::proto::messages::ChangeNotifyRequest;

        fn check_signed(message: &[u8]) {
            assert_ne!(read_u32(message, 0x10) & SMB2_FLAGS_SIGNED, 0);
            verify(message, &KEY, SigningAlgo::AesCmac).unwrap();
        }

        let echo = signed_compound(&[(Command::Echo, vec![4, 0, 0, 0])]);
        let compound = create_query_close();
        let mut notify = Vec::new();
        ChangeNotifyRequest {
            structure_size: 32,
            flags: 0,
            output_buffer_length: 4096,
            file_id: RELATED_FILE_ID,
            completion_filter: 1,
            reserved: 0,
        }
        .write_to(&mut notify)
        .unwrap();
        let watch = signed_compound(&[
            (Command::Create, create_body("")),
            (Command::ChangeNotify, notify),
        ]);

        // Exclude request signatures. Dispatch and continuation run on this test's thread.
        SIGN_CALLS.set(0);
        let (state, conn) = signed_session().await;
        let reply = dispatch_frame(&state, &conn, &echo).await.unwrap();
        assert_eq!(read_u32(&reply.bytes, 0x08), ntstatus::STATUS_SUCCESS);
        check_signed(&reply.bytes);
        let standalone = SIGN_CALLS.replace(0);

        let (state, conn) = signed_session().await;
        let reply = dispatch_frame(&state, &conn, &compound).await.unwrap();
        let responses = split_responses(&reply.bytes);
        assert_eq!(responses.len(), 3);
        assert_eq!(responses[1].1.len(), 80);
        for (status, message) in responses {
            assert_eq!(status, ntstatus::STATUS_SUCCESS);
            check_signed(message);
        }
        let chained = SIGN_CALLS.replace(0);

        let (state, conn) = signed_session().await;
        let (tx, mut rx) = response_queue();
        conn.outbound.attach(tx);
        let reply = dispatch_frame(&state, &conn, &watch).await.unwrap();
        let responses = split_responses(&reply.bytes);
        check_signed(responses[0].1);
        let (interim, _) = Smb2Header::parse(responses[1].1).unwrap();
        assert_eq!(interim.channel_sequence_status, ntstatus::STATUS_PENDING);
        assert_ne!(interim.flags & SMB2_FLAGS_RELATED_OPERATIONS, 0);
        assert_eq!(interim.flags & SMB2_FLAGS_SIGNED, 0);
        let before_wait = SIGN_CALLS.replace(0);
        conn.pending.cancel(&interim);
        reply.continuation.unwrap().run(state, conn).await;
        let completed = rx.try_recv().unwrap();
        assert_eq!(read_u32(&completed, 0x08), ntstatus::STATUS_CANCELLED);
        let (header, _) = Smb2Header::parse(&completed).unwrap();
        assert_eq!(header.async_id(), interim.async_id());
        assert_eq!(header.flags & SMB2_FLAGS_RELATED_OPERATIONS, 0);
        check_signed(&completed);
        let continuation = SIGN_CALLS.replace(0);

        let (state, conn) = signed_session().await;
        let client = enable_encryption(&conn, false).await;
        let request = client.encrypt(1, &echo).unwrap();
        let reply = dispatch_frame(&state, &conn, &request).await.unwrap();
        let plaintext = client.decrypt(&reply.bytes).unwrap();
        assert_eq!(read_u32(&plaintext, 0x10) & SMB2_FLAGS_SIGNED, 0);
        let encrypted = SIGN_CALLS.replace(0);

        assert_eq!(
            [standalone, chained, before_wait, continuation, encrypted],
            [1, 3, 1, 1, 0],
            "standalone, compound, CREATE + pending, continuation, encrypted"
        );
    }

    #[tokio::test]
    async fn one_encrypted_reply_keeps_the_whole_compound_unsigned() {
        let (state, conn) = signed_session().await;
        let client = enable_encryption(&conn, true).await;
        // SESSION_SETUP alone would get a signed error. ECHO requires encryption.
        let request = signed_compound(&[
            (Command::SessionSetup, vec![]),
            (Command::Echo, vec![4, 0, 0, 0]),
        ]);
        SIGN_CALLS.set(0);
        let reply = dispatch_frame(&state, &conn, &request).await.unwrap();
        let plaintext = client.decrypt(&reply.bytes).unwrap();
        let responses = split_responses(&plaintext);
        assert_eq!(responses.len(), 2);
        assert_eq!(responses[0].0, ntstatus::STATUS_INVALID_PARAMETER);
        assert_eq!(responses[1].0, ntstatus::STATUS_SUCCESS);
        for (_, message) in responses {
            assert_eq!(read_u32(message, 0x10) & SMB2_FLAGS_SIGNED, 0);
            assert_eq!(&message[48..64], &[0; 16]);
        }
        assert_eq!(SIGN_CALLS.get(), 0);
    }

    #[tokio::test]
    async fn missing_required_signing_key_discards_the_frame_and_disconnects() {
        let (_, conn) = signed_session().await;
        let hdr = Smb2Header {
            command: Command::SessionSetup,
            session_id: 1,
            ..Default::default()
        };
        let ctx = ReplyCtx::new(&conn, &hdr, false).await;
        let mut reply = ctx
            .build(&conn, HandlerResponse::ok(Vec::new()), ReplyForm::Sync)
            .await;
        assert!(reply.must_sign);
        reply.signing_key = None;
        assert!(stitch_responses(&conn, vec![reply], true).await.is_none());
        assert!(conn.disconnect_requested());
    }

    #[tokio::test]
    async fn encrypted_setup_overflow_leaves_the_replacement_error_unsigned() {
        let (_, conn) = signed_session().await;
        let hdr = Smb2Header {
            command: Command::SessionSetup,
            flags: SMB2_FLAGS_SIGNED,
            session_id: 1,
            ..Default::default()
        };
        let ctx = ReplyCtx::new(&conn, &hdr, false).await;
        let mut reply = ctx
            .build(&conn, HandlerResponse::ok(Vec::new()), ReplyForm::Sync)
            .await;
        reply.bytes.resize(MAX_FRAME_PAYLOAD as usize, 0);
        let mut replies = Vec::new();
        push_reply(&conn, &mut replies, reply, &hdr, 0, false).await;

        SIGN_CALLS.set(0);
        let response = stitch_responses(&conn, replies, true).await.unwrap();
        assert_eq!(read_u32(&response, 8), ntstatus::STATUS_INVALID_PARAMETER);
        assert_eq!(read_u32(&response, 0x10) & SMB2_FLAGS_SIGNED, 0);
        assert_eq!(SIGN_CALLS.get(), 0);
    }

    #[tokio::test]
    async fn logoff_response_is_signed() {
        let (state, conn) = signed_session().await;
        let mut body = Vec::new();
        LogoffRequest::default()
            .write_to(&mut body)
            .expect("logoff");
        let request = signed_compound(&[(Command::Logoff, body)]);
        let response = dispatch_frame(&state, &conn, &request)
            .await
            .expect("response")
            .bytes;
        assert_eq!(read_u32(&response, 0x08), ntstatus::STATUS_SUCCESS);
        assert_ne!(read_u32(&response, 0x10) & SMB2_FLAGS_SIGNED, 0);
        assert!(verify(&response, &KEY, SigningAlgo::AesCmac).is_ok());
        assert!(conn.sessions.read().await.is_empty());
    }

    fn negotiated_preauth() -> PreauthIntegrity {
        let mut preauth = PreauthIntegrity::new();
        preauth.update(b"negotiate request");
        preauth.update(b"negotiate response");
        preauth
    }

    fn setup_body(token: Vec<u8>, previous_session_id: u64) -> Vec<u8> {
        use crate::proto::messages::SessionSetupRequest;

        let mut setup = Vec::new();
        SessionSetupRequest {
            structure_size: 25,
            flags: 0,
            security_mode: 1,
            capabilities: 0,
            channel: 0,
            security_buffer_offset: 88,
            security_buffer_length: token.len() as u16,
            previous_session_id,
            security_buffer: token,
        }
        .write_to(&mut setup)
        .unwrap();
        setup
    }

    fn setup(message_id: u64, session_id: u64, token: Vec<u8>) -> Vec<u8> {
        setup_with_previous(message_id, session_id, token, 0)
    }

    fn setup_with_previous(
        message_id: u64,
        session_id: u64,
        token: Vec<u8>,
        previous_session_id: u64,
    ) -> Vec<u8> {
        let mut msg = Vec::new();
        Smb2Header {
            command: Command::SessionSetup,
            credit_charge: 1,
            credit_request_response: 2,
            message_id,
            session_id,
            ..Default::default()
        }
        .write(&mut msg)
        .unwrap();
        msg.extend(setup_body(token, previous_session_id));
        msg
    }

    fn ntlm_negotiate() -> Vec<u8> {
        use crate::proto::auth::ntlm::{MSG_NEGOTIATE, NTLMSSP_SIGNATURE};

        let mut negotiate = NTLMSSP_SIGNATURE.to_vec();
        negotiate.extend(MSG_NEGOTIATE.to_le_bytes());
        negotiate.extend(0x0008_0201u32.to_le_bytes());
        negotiate.resize(32, 0);
        negotiate
    }

    fn authenticate_alice(challenge: &[u8]) -> (Vec<u8>, [u8; 16]) {
        use crate::proto::auth::ntlm::testing::{AuthMsg, build_auth};

        build_auth(&AuthMsg {
            user: "alice",
            password: "password",
            challenge: challenge[24..32].try_into().unwrap(),
            ..Default::default()
        })
    }

    #[tokio::test]
    async fn session_setup_fails_when_revoked_while_closing_the_previous_session() {
        use crate::proto::messages::{ReadRequest, ReadResponse, SessionSetupResponse};
        use crate::tests::gated::{Gated, Op};
        use crate::tests::peer::{Peer, status};

        let backend = Gated::new(MemFsBackend::new().with_file("f.txt", b"data"));
        let gate = backend.arm(Op::Read);
        let server = SmbServer::builder()
            .listen("127.0.0.1:0".parse().unwrap())
            .user("alice", "password")
            .share(Share::new("home", backend).user("alice", Access::ReadWrite))
            .build()
            .unwrap();
        let state = server.state();
        let mut old = Peer::new(&state, true).await;
        let new = test_conn();
        *new.dialect.write().await = Some(Dialect::Smb311);
        state.active_connections.register(&old.conn).await;
        state.active_connections.register(&new).await;

        let (_, open) = old
            .request(&state, Command::Create, &create_body("f.txt"))
            .await;
        let mut body = Vec::new();
        ReadRequest {
            structure_size: 49,
            padding: ReadResponse::STANDARD_DATA_OFFSET,
            flags: 0,
            length: 4,
            offset: 0,
            file_id: created_file_id(&open).unwrap(),
            minimum_count: 0,
            channel: 0,
            remaining_bytes: 0,
            read_channel_info_offset: 0,
            read_channel_info_length: 0,
            buffer: vec![0],
        }
        .write_to(&mut body)
        .unwrap();
        let (_, request) = old.message(Command::Read, &body);
        let read = old.dispatch(&state, &request);
        tokio::pin!(read);
        tokio::select! {
            () = gate.reached() => {}
            _ = &mut read => panic!("READ finished before reaching the backend"),
        }

        let challenge = dispatch_frame(&state, &new, &setup(0, 0, ntlm_negotiate()))
            .await
            .unwrap();
        let (hdr, body) = Smb2Header::parse(&challenge.bytes).unwrap();
        assert_eq!(
            hdr.channel_sequence_status,
            ntstatus::STATUS_MORE_PROCESSING_REQUIRED
        );
        let challenge = SessionSetupResponse::parse(body).unwrap();
        let (auth, _) = authenticate_alice(&challenge.security_buffer);
        let request = setup_with_previous(1, hdr.session_id, auth, 1);
        let reconnect = dispatch_frame(&state, &new, &request);
        tokio::pin!(reconnect);
        // Closing the old session removes it before waiting for the READ.
        tokio::select! {
            biased;
            _ = &mut reconnect => panic!("SESSION_SETUP finished before the READ"),
            () = std::future::ready(()) => {}
        }
        assert!(old.conn.sessions.read().await.is_empty());
        assert!(new.sessions.read().await.contains_key(&hdr.session_id));
        server.config_handle().remove_user("alice").await.unwrap();
        assert!(new.sessions.read().await.is_empty());

        gate.release();
        assert_eq!(status(&read.await.unwrap()), ntstatus::STATUS_SUCCESS);
        let reply = reconnect.await.unwrap();
        let (hdr, _) = Smb2Header::parse(&reply.bytes).unwrap();
        assert_eq!(hdr.command, Command::SessionSetup);
        assert_eq!(
            (hdr.channel_sequence_status, hdr.flags & SMB2_FLAGS_SIGNED),
            (ntstatus::STATUS_USER_SESSION_DELETED, 0)
        );
    }

    #[tokio::test]
    async fn encrypted_session_setup_renewal_signs_with_the_retained_key() {
        use crate::proto::messages::SessionSetupResponse;

        let (state, conn) = signed_session().await;
        *conn.dialect.write().await = Some(Dialect::Smb311);
        let client = enable_encryption(&conn, true).await;

        SIGN_CALLS.set(0);
        let request = client.encrypt(1, &setup(1, 1, ntlm_negotiate())).unwrap();
        let reply = dispatch_frame(&state, &conn, &request).await.unwrap();
        let plaintext = client.decrypt(&reply.bytes).unwrap();
        let (hdr, body) = Smb2Header::parse(&plaintext).unwrap();
        assert_eq!(
            hdr.channel_sequence_status,
            ntstatus::STATUS_MORE_PROCESSING_REQUIRED
        );
        assert_eq!(hdr.flags & SMB2_FLAGS_SIGNED, 0);
        let challenge = SessionSetupResponse::parse(body).unwrap();
        let (auth, _) = authenticate_alice(&challenge.security_buffer);

        let request = client.encrypt(1, &setup(2, 1, auth)).unwrap();
        let reply = dispatch_frame(&state, &conn, &request).await.unwrap();
        let plaintext = client.decrypt(&reply.bytes).unwrap();
        let (hdr, _) = Smb2Header::parse(&plaintext).unwrap();
        assert_eq!(hdr.channel_sequence_status, ntstatus::STATUS_SUCCESS);
        assert_eq!(hdr.session_id, 1);
        assert_eq!(hdr.flags & SMB2_FLAGS_SIGNED, SMB2_FLAGS_SIGNED);
        assert_eq!(SIGN_CALLS.get(), 1);
        verify(&plaintext, &KEY, SigningAlgo::AesCmac).unwrap();
    }

    #[tokio::test]
    async fn encrypted_compound_signs_only_the_successful_session_setup() {
        use crate::proto::auth::spnego::{self, NegState};
        use crate::proto::crypto::{kdf::smb2_kdf, signing_key_311};
        use crate::proto::messages::SessionSetupResponse;

        let server = SmbServer::builder()
            .listen("127.0.0.1:0".parse().unwrap())
            .user("alice", "password")
            .encrypt_data(true)
            .build()
            .unwrap();
        let state = server.state();
        let conn = test_conn();
        let cipher = Cipher::Aes128Gcm;
        *conn.dialect.write().await = Some(Dialect::Smb311);
        *conn.signing_algo.write().await = SigningAlgo::AesCmac;
        *conn.cipher.write().await = Some(cipher);
        let mut preauth = negotiated_preauth();
        *conn.preauth.lock().unwrap() = preauth.clone();

        let wrap = |msg: &[u8]| {
            spnego::encode_resp_token(NegState::AcceptIncomplete, None, Some(msg), None)
        };
        let init = setup(0, 0, spnego::encode_init_response());
        let reply = dispatch_frame(&state, &conn, &init).await.unwrap();
        assert_eq!(
            read_u32(&reply.bytes, 8),
            ntstatus::STATUS_MORE_PROCESSING_REQUIRED
        );
        preauth.update(&init);
        preauth.update(&reply.bytes);
        let sid = read_u64(&reply.bytes, 0x28);
        let request = setup(1, sid, wrap(&ntlm_negotiate()));
        let reply = dispatch_frame(&state, &conn, &request).await.unwrap();
        assert_eq!(
            read_u32(&reply.bytes, 8),
            ntstatus::STATUS_MORE_PROCESSING_REQUIRED
        );
        preauth.update(&request);
        preauth.update(&reply.bytes);
        let response = SessionSetupResponse::parse(&reply.bytes[SMB2_HEADER_LEN..]).unwrap();
        let challenge = spnego::decode_resp_token(&response.security_buffer)
            .unwrap()
            .response_token
            .unwrap();
        let (auth, session_key) = authenticate_alice(&challenge);
        let mut compound = setup(2, sid, wrap(&auth));
        pad_response(&mut compound, 0);
        preauth.update(&compound);
        Smb2Header {
            command: Command::Echo,
            credit_charge: 1,
            credit_request_response: 1,
            message_id: 3,
            flags: SMB2_FLAGS_RELATED_OPERATIONS,
            session_id: u64::MAX,
            ..Default::default()
        }
        .write(&mut compound)
        .unwrap();
        compound.extend([4, 0, 0, 0]);

        SIGN_CALLS.set(0);
        let reply = dispatch_frame(&state, &conn, &compound).await.unwrap();
        let hash = preauth.snapshot();
        let client = SessionCipher::new(
            cipher,
            &smb2_kdf(&session_key, b"SMBC2SCipherKey\0", &hash),
            &smb2_kdf(&session_key, b"SMBS2CCipherKey\0", &hash),
        );
        let plaintext = client.decrypt(&reply.bytes).unwrap();
        let responses = split_responses(&plaintext);
        assert_eq!(responses.len(), 2);
        let (setup_status, setup) = responses[0];
        let (echo_status, echo) = responses[1];
        assert_eq!(setup_status, ntstatus::STATUS_SUCCESS);
        assert_eq!(echo_status, ntstatus::STATUS_SUCCESS);
        let body = SessionSetupResponse::parse(&setup[SMB2_HEADER_LEN..]).unwrap();
        assert_eq!(body.session_flags, SessionSetupResponse::FLAG_ENCRYPT_DATA);
        assert!(setup.len() > SMB2_HEADER_LEN + 8 + body.security_buffer.len());
        assert_eq!(read_u32(echo, 0x10) & SMB2_FLAGS_SIGNED, 0);
        assert_eq!(
            (read_u32(setup, 0x10) & SMB2_FLAGS_SIGNED, SIGN_CALLS.get()),
            (SMB2_FLAGS_SIGNED, 1)
        );
        verify(
            setup,
            &signing_key_311(&session_key, &hash),
            SigningAlgo::AesCmac,
        )
        .unwrap();
    }

    #[tokio::test]
    async fn session_setup_hash_includes_compound_offset_and_padding() {
        let (state, conn) = signed_session().await;
        *conn.dialect.write().await = Some(Dialect::Smb311);
        let mut expected = negotiated_preauth();
        *conn.preauth.lock().unwrap() = expected.clone();
        let setup = setup_body(crate::proto::auth::spnego::encode_init_response(), 0);
        let request = signed_compound(&[
            (Command::SessionSetup, setup.clone()),
            (Command::SessionSetup, setup),
            (Command::Cancel, vec![4, 0, 0, 0]),
        ]);
        let reply = dispatch_frame(&state, &conn, &request).await.unwrap();
        let responses = split_responses(&reply.bytes);
        assert_eq!(responses.len(), 2);
        let requests = split_responses(&request);
        for ((_, request), (status, response)) in requests.into_iter().zip(responses) {
            assert_eq!(status, ntstatus::STATUS_MORE_PROCESSING_REQUIRED);
            expected.update(request);
            expected.update(response);
        }
        let saved = take_session_preauth(&conn, 1).await;
        assert_eq!(saved.snapshot(), expected.snapshot());
    }

    #[tokio::test]
    async fn new_session_setup_preauth_starts_from_negotiate_base() {
        let conn = test_conn();
        let base = negotiated_preauth();
        *conn.preauth.lock().expect("preauth lock") = base.clone();

        let mut first_session = take_session_preauth(&conn, 0).await;
        first_session.update(b"session one request");
        first_session.update(b"session one response");
        conn.session_preauth.write().await.insert(1, first_session);

        let mut second_session = take_session_preauth(&conn, 0).await;
        second_session.update(b"session two request");

        let mut expected = base.clone();
        expected.update(b"session two request");

        let mut polluted = base;
        polluted.update(b"session one request");
        polluted.update(b"session one response");
        polluted.update(b"session two request");

        assert_eq!(second_session.snapshot(), expected.snapshot());
        assert_ne!(second_session.snapshot(), polluted.snapshot());
    }

    #[tokio::test]
    async fn followup_session_setup_consumes_stored_session_preauth() {
        let conn = test_conn();
        let mut stored = negotiated_preauth();
        stored.update(b"session setup request");
        stored.update(b"session setup more-processing response");
        let expected = stored.snapshot();
        conn.session_preauth.write().await.insert(7, stored);

        let got = take_session_preauth(&conn, 7).await;

        assert_eq!(got.snapshot(), expected);
        assert!(!conn.session_preauth.read().await.contains_key(&7));
    }
}
