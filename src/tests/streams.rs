//! Named streams over the dispatcher, on a memory backend that stores
//! them: CREATE dispositions, share modes and locks per stream, deletion,
//! renames, the stream list, and shares that serve none.

use std::sync::Arc;

use async_trait::async_trait;
use uuid::Uuid;

use crate::backend::{BackendCapabilities, Handle, OpenAction, OpenOptions, ShareBackend};
use crate::error::SmbResult;
use crate::ntstatus;
use crate::path::SmbPath;
use crate::proto::header::{Command, SMB2_HEADER_LEN};
use crate::proto::messages::{
    ChangeNotifyRequest, ChangeNotifyResponse, CloseRequest, CloseResponse, CreateContext,
    CreateRequest, CreateResponse, FileId, IoctlRequest, LeaseBreakNotification, LeaseContext,
    LockElement, LockRequest, QueryInfoRequest, QueryInfoResponse, ReadRequest, ReadResponse,
    SetInfoRequest, WriteRequest,
};
use crate::server::ServerState;
use crate::stream::StreamName;
use crate::tests::memfs::MemFsBackend;
use crate::tests::peer::{Peer, header, status};
use crate::{Share, SmbServer};

const READ: u32 = 0x0012_0089;
const WRITE: u32 = 0x0012_0116;
const RW: u32 = READ | WRITE;
const DELETE: u32 = 0x0001_0000;
const SHARE_READ: u32 = 0x1;
const SHARE_WRITE: u32 = 0x2;
const SHARE_DELETE: u32 = 0x4;
const SHARE_ALL: u32 = 0x7;

const COLLISION: u32 = ntstatus::STATUS_OBJECT_NAME_COLLISION;
const INVALID: u32 = ntstatus::STATUS_INVALID_PARAMETER;
const MISMATCH: u32 = ntstatus::STATUS_OBJECT_TYPE_MISMATCH;

const FILE_SUPERSEDE: u32 = 0;
const FILE_OPEN: u32 = 1;
const FILE_CREATE: u32 = 2;
const FILE_OPEN_IF: u32 = 3;
const FILE_OVERWRITE: u32 = 4;
const FILE_OVERWRITE_IF: u32 = 5;

const FILE_DIRECTORY_FILE: u32 = 0x1;
const FILE_DELETE_ON_CLOSE: u32 = 0x1000;

const SUPERSEDED: u32 = 0;
const OPENED: u32 = 1;
const CREATED: u32 = 2;
const OVERWRITTEN: u32 = 3;

const BASIC: u8 = 0x04;
const STANDARD: u8 = 0x05;
const ALL: u8 = 0x12;
const NETWORK_OPEN: u8 = 0x22;
const RENAME: u8 = 0x0A;
const DISPOSITION: u8 = 0x0D;
const ALLOCATION: u8 = 0x13;
const END_OF_FILE: u8 = 0x14;
const STREAMS: u8 = 0x16;
const FS_ATTRIBUTE: u8 = 0x05;
const FILE_NAMED_STREAMS: u32 = 0x0004_0000;

/// A CREATE request, opening an existing file for reading and writing and
/// sharing everything unless set otherwise.
#[derive(Clone, Copy)]
pub(crate) struct Create<'a> {
    name: &'a str,
    access: u32,
    share: u32,
    disposition: u32,
    options: u32,
    lease: u32,
}

impl<'a> Create<'a> {
    pub(crate) fn new(name: &'a str) -> Self {
        Self {
            name,
            access: RW,
            share: SHARE_ALL,
            disposition: FILE_OPEN,
            options: 0,
            lease: 0,
        }
    }

    pub(crate) fn access(self, access: u32, share: u32) -> Self {
        Self {
            access,
            share,
            ..self
        }
    }

    pub(crate) fn disposition(self, disposition: u32) -> Self {
        Self {
            disposition,
            ..self
        }
    }

    pub(crate) fn options(self, options: u32) -> Self {
        Self { options, ..self }
    }

    fn body(&self) -> Vec<u8> {
        let name = crate::utils::utf16le(self.name);
        let mut padded = name.clone();
        padded.resize(padded.len().next_multiple_of(8), 0);
        let mut list = Vec::new();
        if self.lease != 0 {
            list.push(CreateContext {
                name: CreateContext::NAME_RQLS.to_vec(),
                data: LeaseContext {
                    key: [0x5C; 16],
                    state: self.lease,
                    ..LeaseContext::default()
                }
                .encode(),
            });
        }
        let mut contexts = Vec::new();
        CreateContext::encode_chain(&list, &mut contexts).expect("contexts");
        let mut body = Vec::new();
        CreateRequest {
            structure_size: 57,
            security_flags: 0,
            requested_oplock_level: if self.lease != 0 { 0xFF } else { 0 },
            impersonation_level: 2,
            smb_create_flags: 0,
            reserved: 0,
            desired_access: self.access,
            file_attributes: 0,
            share_access: self.share,
            create_disposition: self.disposition,
            create_options: self.options,
            name_offset: 0x78,
            name_length: name.len() as u16,
            create_contexts_offset: if contexts.is_empty() {
                0
            } else {
                0x78 + padded.len() as u32
            },
            create_contexts_length: contexts.len() as u32,
            name: padded,
            create_contexts: contexts,
        }
        .write_to(&mut body)
        .expect("create");
        body
    }
}

/// One connection to the share `home` of `state`.
pub(crate) struct Client {
    peer: Peer,
    state: Arc<ServerState>,
}

impl Client {
    pub(crate) async fn new(state: &Arc<ServerState>) -> Self {
        Self::from_client(state, Uuid::nil()).await
    }

    async fn from_client(state: &Arc<ServerState>, client: Uuid) -> Self {
        Self {
            peer: Peer::from_client(state, false, client).await,
            state: Arc::clone(state),
        }
    }

    async fn send(&mut self, command: Command, body: &[u8]) -> (u32, Vec<u8>) {
        let (_, reply) = self.peer.request(&self.state, command, body).await;
        (status(&reply), reply[SMB2_HEADER_LEN..].to_vec())
    }

    pub(crate) async fn create(&mut self, create: Create<'_>) -> Result<CreateResponse, u32> {
        match self.send(Command::Create, &create.body()).await {
            (0, body) => Ok(CreateResponse::parse(&body).expect("create response")),
            (status, _) => Err(status),
        }
    }

    pub(crate) async fn open(&mut self, create: Create<'_>) -> FileId {
        let name = create.name;
        match self.create(create).await {
            Ok(created) => created.file_id,
            Err(status) => panic!("open {name}: {status:#x}"),
        }
    }

    /// Closes `file_id`, asking for the attributes of the file, and
    /// returns them.
    async fn close_with_attributes(&mut self, file_id: FileId) -> u32 {
        let mut body = Vec::new();
        CloseRequest {
            structure_size: 24,
            flags: 1,
            reserved: 0,
            file_id,
        }
        .write_to(&mut body)
        .expect("close");
        let (status, body) = self.send(Command::Close, &body).await;
        assert_eq!(status, 0);
        CloseResponse::parse(&body)
            .expect("close response")
            .file_attributes
    }

    pub(crate) async fn close(&mut self, file_id: FileId) {
        let mut body = Vec::new();
        CloseRequest {
            structure_size: 24,
            flags: 0,
            reserved: 0,
            file_id,
        }
        .write_to(&mut body)
        .expect("close");
        assert_eq!(self.send(Command::Close, &body).await.0, 0);
    }

    async fn read(&mut self, file_id: FileId, offset: u64, length: u32) -> Result<Vec<u8>, u32> {
        let mut body = Vec::new();
        ReadRequest {
            structure_size: 49,
            padding: ReadResponse::STANDARD_DATA_OFFSET,
            flags: 0,
            length,
            offset,
            file_id,
            minimum_count: 0,
            channel: 0,
            remaining_bytes: 0,
            read_channel_info_offset: 0,
            read_channel_info_length: 0,
            buffer: vec![0],
        }
        .write_to(&mut body)
        .expect("read");
        match self.send(Command::Read, &body).await {
            (0, body) => Ok(ReadResponse::parse(&body).expect("read response").data),
            (status, _) => Err(status),
        }
    }

    async fn write(&mut self, file_id: FileId, offset: u64, data: &[u8]) -> u32 {
        let mut body = Vec::new();
        WriteRequest {
            structure_size: 49,
            data_offset: WriteRequest::STANDARD_DATA_OFFSET,
            length: data.len() as u32,
            offset,
            file_id,
            channel: 0,
            remaining_bytes: 0,
            write_channel_info_offset: 0,
            write_channel_info_length: 0,
            flags: 0,
            data: data.to_vec(),
        }
        .write_to(&mut body)
        .expect("write");
        self.send(Command::Write, &body).await.0
    }

    pub(crate) async fn set_info(&mut self, file_id: FileId, class: u8, buffer: Vec<u8>) -> u32 {
        let mut body = Vec::new();
        SetInfoRequest {
            structure_size: 33,
            info_type: 1,
            file_information_class: class,
            buffer_length: buffer.len() as u32,
            buffer_offset: 0x60,
            reserved: 0,
            additional_information: 0,
            file_id,
            buffer,
        }
        .write_to(&mut body)
        .expect("set info");
        self.send(Command::SetInfo, &body).await.0
    }

    /// Renames `file_id` to `to` with FileRenameInformation.
    pub(crate) async fn rename(&mut self, file_id: FileId, to: &str, replace: bool) -> u32 {
        let buffer = if replace {
            rename_over(to)
        } else {
            rename_to(to)
        };
        self.set_info(file_id, RENAME, buffer).await
    }

    async fn query(
        &mut self,
        file_id: FileId,
        info_type: u8,
        class: u8,
        len: u32,
    ) -> (u32, Vec<u8>) {
        let mut body = Vec::new();
        QueryInfoRequest {
            structure_size: 41,
            info_type,
            file_information_class: class,
            output_buffer_length: len,
            input_buffer_offset: 0,
            reserved: 0,
            input_buffer_length: 0,
            additional_information: 0,
            flags: 0,
            file_id,
            input_buffer: vec![],
        }
        .write_to(&mut body)
        .expect("query info");
        let (status, body) = self.send(Command::QueryInfo, &body).await;
        let buffer = if matches!(status, 0 | ntstatus::STATUS_BUFFER_OVERFLOW) {
            QueryInfoResponse::parse(&body).expect("response").buffer
        } else {
            Vec::new()
        };
        (status, buffer)
    }

    pub(crate) async fn file_info(&mut self, file_id: FileId, class: u8) -> Vec<u8> {
        let (status, buffer) = self.query(file_id, 1, class, 4096).await;
        assert_eq!(status, 0, "class {class}");
        buffer
    }

    async fn lock(&mut self, file_id: FileId, offset: u64, length: u64) -> u32 {
        let mut body = Vec::new();
        LockRequest {
            structure_size: 48,
            lock_count: 1,
            lock_sequence: 0,
            file_id,
            locks: vec![LockElement {
                offset,
                length,
                flags: LockElement::FLAG_EXCLUSIVE_LOCK | LockElement::FLAG_FAIL_IMMEDIATELY,
                reserved: 0,
            }],
        }
        .write_to(&mut body)
        .expect("lock");
        self.send(Command::Lock, &body).await.0
    }

    /// Sends a CHANGE_NOTIFY on the directory `dir` for `filter`, which
    /// has to wait; returns its AsyncId.
    async fn watch(&mut self, dir: FileId, filter: u32) -> u64 {
        self.watch_with(dir, filter, 0).await
    }

    /// Sends a CHANGE_NOTIFY as [`Client::watch`] does, with `flags`.
    async fn watch_with(&mut self, dir: FileId, filter: u32, flags: u16) -> u64 {
        let mut body = Vec::new();
        ChangeNotifyRequest {
            structure_size: 32,
            flags,
            output_buffer_length: 4096,
            file_id: dir,
            completion_filter: filter,
            reserved: 0,
        }
        .write_to(&mut body)
        .expect("change notify");
        let (_, interim) = self
            .peer
            .request(&self.state, Command::ChangeNotify, &body)
            .await;
        assert_eq!(status(&interim), ntstatus::STATUS_PENDING);
        header(&interim).async_id().expect("an AsyncId")
    }

    /// The names the final response to the CHANGE_NOTIFY `async_id`
    /// reports.
    async fn changes(&mut self, async_id: u64) -> Vec<String> {
        let events = self.events(async_id).await;
        events.into_iter().map(|(_, name)| name).collect()
    }

    /// The actions and names the final response to the CHANGE_NOTIFY
    /// `async_id` reports.
    async fn events(&mut self, async_id: u64) -> Vec<(u32, String)> {
        let frame = tokio::time::timeout(std::time::Duration::from_secs(5), self.peer.next())
            .await
            .expect("a final response in time");
        assert_eq!(header(&frame).async_id(), Some(async_id));
        assert_eq!(status(&frame), 0);
        let buf = ChangeNotifyResponse::parse(&frame[SMB2_HEADER_LEN..])
            .expect("notify response")
            .buffer;
        let mut events = Vec::new();
        let mut at = 0;
        loop {
            let next = u32_at(&buf, at) as usize;
            let len = u32_at(&buf, at + 8) as usize;
            let units: Vec<u16> = buf[at + 12..at + 12 + len]
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            events.push((u32_at(&buf, at + 4), String::from_utf16(&units).unwrap()));
            if next == 0 {
                return events;
            }
            at += next;
        }
    }

    async fn fsctl(&mut self, file_id: FileId, ctl_code: u32) -> u32 {
        let mut body = Vec::new();
        IoctlRequest {
            structure_size: 57,
            reserved: 0,
            ctl_code,
            file_id,
            input_offset: 0x78,
            input_count: 0,
            max_input_response: 0,
            output_offset: 0x78,
            output_count: 0,
            max_output_response: 1024,
            flags: IoctlRequest::FLAG_IS_FSCTL,
            reserved2: 0,
            input: Vec::new(),
        }
        .write_to(&mut body)
        .expect("ioctl");
        self.send(Command::Ioctl, &body).await.0
    }

    /// The stream names, sizes and allocation sizes FileStreamInformation
    /// lists for `file_id`.
    async fn streams(&mut self, file_id: FileId) -> Vec<(String, u64, u64)> {
        stream_entries(&self.file_info(file_id, STREAMS).await)
    }
}

fn u32_at(buf: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(buf[at..at + 4].try_into().unwrap())
}

fn u64_at(buf: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(buf[at..at + 8].try_into().unwrap())
}

/// The entries of a FILE_STREAM_INFORMATION buffer, checking that each
/// starts on an 8-byte boundary and the last is not padded.
fn stream_entries(buf: &[u8]) -> Vec<(String, u64, u64)> {
    let mut entries = Vec::new();
    let mut at = 0;
    while at < buf.len() {
        assert_eq!(at % 8, 0);
        let next = u32_at(buf, at) as usize;
        let len = u32_at(buf, at + 4) as usize;
        let units: Vec<u16> = buf[at + 24..at + 24 + len]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        entries.push((
            String::from_utf16(&units).unwrap(),
            u64_at(buf, at + 8),
            u64_at(buf, at + 16),
        ));
        if next == 0 {
            assert_eq!(at + 24 + len, buf.len(), "the last entry is not padded");
            break;
        }
        at += next;
    }
    entries
}

fn entry(name: &str, size: u64) -> (String, u64, u64) {
    (name.to_string(), size, size)
}

pub(crate) fn server_on(share: Share) -> Arc<ServerState> {
    SmbServer::builder()
        .listen("127.0.0.1:0".parse().unwrap())
        .share(share)
        .build()
        .expect("build")
        .state()
}

#[cfg(all(
    unix,
    feature = "localfs",
    any(feature = "encryption", target_os = "linux", target_os = "macos")
))]
pub(crate) async fn delete_pair(backend: impl ShareBackend, first: &str, second: &str) -> [u32; 2] {
    let state = server_on(Share::new("home", backend).public());
    let mut client = Client::new(&state).await;
    let request = Create::new(first)
        .access(READ | DELETE, SHARE_ALL)
        .options(FILE_DELETE_ON_CLOSE);
    let create = match client.create(request).await {
        Ok(opened) => {
            client.close(opened.file_id).await;
            ntstatus::STATUS_SUCCESS
        }
        Err(status) => status,
    };
    let id = client
        .open(Create::new(second).access(READ | DELETE, SHARE_ALL))
        .await;
    let disposition = client.set_info(id, DISPOSITION, vec![1]).await;
    client.close(id).await;
    [create, disposition]
}

/// A server whose public share `home` is `files`, holding `f.txt` with
/// "data" and the directory `d`.
async fn server(files: &MemFsBackend) -> Arc<ServerState> {
    let files = files.clone().with_file("f.txt", b"data");
    let state = server_on(Share::new("home", files).public());
    let mut c = Client::new(&state).await;
    let d = c
        .open(
            Create::new("d")
                .access(READ, SHARE_ALL)
                .disposition(FILE_CREATE)
                .options(FILE_DIRECTORY_FILE),
        )
        .await;
    c.close(d).await;
    state
}

/// Creates `name` holding `data`.
async fn make(c: &mut Client, name: &str, data: &[u8]) {
    let id = c
        .open(Create::new(name).disposition(FILE_OVERWRITE_IF))
        .await;
    assert_eq!(c.write(id, 0, data).await, 0);
    c.close(id).await;
}

#[tokio::test]
async fn a_stream_is_created_with_its_file_and_read_back_by_any_spelling() {
    let files = MemFsBackend::new();
    let state = server(&files).await;
    let mut c = Client::new(&state).await;

    let created = c
        .create(Create::new("new.txt:s").disposition(FILE_OPEN_IF))
        .await
        .unwrap();
    assert_eq!(created.create_action, CREATED);
    assert_eq!(created.oplock_level, 0);
    assert_eq!(files.contents("new.txt"), Some(Vec::new()));
    assert_eq!(files.stream_names("new.txt"), ["s"]);
    assert_eq!(c.write(created.file_id, 0, b"abc").await, 0);
    c.close(created.file_id).await;

    let again = c.create(Create::new("new.txt:S:$data")).await.unwrap();
    assert_eq!(again.create_action, OPENED);
    assert_eq!(again.end_of_file, 3);
    assert_eq!(c.read(again.file_id, 0, 16).await.unwrap(), b"abc");
    c.close(again.file_id).await;
    let base = c.open(Create::new("new.txt")).await;
    assert_eq!(c.read(base, 0, 16).await, Err(ntstatus::STATUS_END_OF_FILE));
    assert_eq!(files.stream_names("new.txt"), ["s"]);
}

#[tokio::test]
async fn a_stream_open_with_write_data_alone_grows_the_stream() {
    const FILE_WRITE_DATA: u32 = 0x2;
    const FILE_WRITE_ATTRIBUTES: u32 = 0x100;
    let files = MemFsBackend::new();
    let state = server(&files).await;
    let mut c = Client::new(&state).await;

    // How macOS sets an extended attribute.
    let id = c
        .open(
            Create::new("f.txt:org.example.k")
                .access(
                    FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES,
                    SHARE_READ | SHARE_DELETE,
                )
                .disposition(FILE_OVERWRITE_IF),
        )
        .await;
    assert_eq!(c.write(id, 0, b"value").await, 0);
    assert_eq!(c.write(id, 5, b"!").await, 0);
    c.close(id).await;
    let id = c.open(Create::new("f.txt:org.example.k")).await;
    assert_eq!(c.read(id, 0, 16).await.unwrap(), b"value!");
    c.close(id).await;
}

#[tokio::test]
async fn dispositions_apply_to_the_stream() {
    let files = MemFsBackend::new();
    let state = server(&files).await;
    let mut c = Client::new(&state).await;
    make(&mut c, "f.txt:s", b"abc").await;

    let fails = [
        (
            "f.txt:s",
            FILE_CREATE,
            0,
            ntstatus::STATUS_OBJECT_NAME_COLLISION,
        ),
        (
            "f.txt:t",
            FILE_OPEN,
            0,
            ntstatus::STATUS_OBJECT_NAME_NOT_FOUND,
        ),
        (
            "f.txt:t",
            FILE_OVERWRITE,
            0,
            ntstatus::STATUS_OBJECT_NAME_NOT_FOUND,
        ),
        (
            "gone.txt:s",
            FILE_OPEN,
            0,
            ntstatus::STATUS_OBJECT_NAME_NOT_FOUND,
        ),
        (
            "gone.txt:s",
            FILE_OVERWRITE,
            0,
            ntstatus::STATUS_OBJECT_NAME_NOT_FOUND,
        ),
        (
            "nodir\\f.txt:s",
            FILE_OPEN_IF,
            0,
            ntstatus::STATUS_OBJECT_PATH_NOT_FOUND,
        ),
        (
            "d:s",
            FILE_OPEN_IF,
            FILE_DIRECTORY_FILE,
            ntstatus::STATUS_NOT_A_DIRECTORY,
        ),
        (
            "f.txt:s:$INDEX_ALLOCATION",
            FILE_OPEN,
            0,
            ntstatus::STATUS_INVALID_PARAMETER,
        ),
    ];
    for (name, disposition, options, expected) in fails {
        let create = Create::new(name).disposition(disposition).options(options);
        assert_eq!(c.create(create).await.err(), Some(expected), "{name}");
    }
    assert_eq!(files.contents("gone.txt"), None);

    let opens = [
        ("f.txt:s", FILE_OPEN, OPENED, 3),
        ("f.txt:s", FILE_OPEN_IF, OPENED, 3),
        ("f.txt:s", FILE_OVERWRITE_IF, OVERWRITTEN, 0),
        ("f.txt:s", FILE_SUPERSEDE, SUPERSEDED, 0),
        ("f.txt:s", FILE_OVERWRITE, OVERWRITTEN, 0),
        ("f.txt:t", FILE_OPEN_IF, CREATED, 0),
        ("f.txt:u", FILE_CREATE, CREATED, 0),
        ("f.txt:v", FILE_OVERWRITE_IF, CREATED, 0),
        ("d:ds", FILE_OPEN_IF, CREATED, 0),
        (":root", FILE_OPEN_IF, CREATED, 0),
    ];
    for (name, disposition, action, size) in opens {
        let created = c
            .create(Create::new(name).disposition(disposition))
            .await
            .unwrap_or_else(|status| panic!("{name} {disposition}: {status:#x}"));
        assert_eq!(created.create_action, action, "{name} {disposition}");
        assert_eq!(created.end_of_file, size, "{name} {disposition}");
        c.close(created.file_id).await;
    }
    assert_eq!(files.contents("f.txt"), Some(b"data".to_vec()));
    assert_eq!(files.stream_names("f.txt"), ["s", "t", "u", "v"]);
    assert_eq!(files.stream_names("d"), ["ds"]);
    assert_eq!(files.stream_names(""), ["root"]);
}

#[tokio::test]
async fn a_stream_of_a_directory_reports_no_directory_attribute() {
    const DIRECTORY: u32 = 0x10;
    const NORMAL: u32 = 0x80;
    let state = server(&MemFsBackend::new()).await;
    let mut c = Client::new(&state).await;
    make(&mut c, "d:ds", b"dir").await;
    make(&mut c, "f.txt:s", b"file").await;

    let d = c
        .open(
            Create::new("d")
                .access(READ, SHARE_ALL)
                .options(FILE_DIRECTORY_FILE),
        )
        .await;
    assert_eq!(u32_at(&c.file_info(d, BASIC).await, 32), DIRECTORY);
    assert_eq!(c.file_info(d, STANDARD).await[21], 1);
    c.close(d).await;

    for (name, size) in [("d:ds", 3), ("f.txt:s", 4)] {
        let created = c.create(Create::new(name)).await.unwrap();
        assert_eq!(created.file_attributes, NORMAL, "{name}");
        assert_eq!(created.end_of_file, size, "{name}");
        let id = created.file_id;
        assert_eq!(u32_at(&c.file_info(id, BASIC).await, 32), NORMAL, "{name}");
        let standard = c.file_info(id, STANDARD).await;
        assert_eq!(u64_at(&standard, 8), size, "{name}");
        assert_eq!(standard[21], 0, "{name}");
        let all = c.file_info(id, ALL).await;
        assert_eq!(u32_at(&all, 32), NORMAL, "{name}");
        assert_eq!(all[40 + 21], 0, "{name}");
        let network_open = c.file_info(id, NETWORK_OPEN).await;
        assert_eq!(u64_at(&network_open, 40), size, "{name}");
        assert_eq!(u32_at(&network_open, 48), NORMAL, "{name}");
        assert_eq!(c.write(id, size, b"!").await, 0, "{name}");
        assert_eq!(c.close_with_attributes(id).await, NORMAL, "{name}");
    }
    let ds = c.open(Create::new("d:ds")).await;
    assert_eq!(c.read(ds, 0, 16).await.unwrap(), b"dir!");
    c.close(ds).await;
}

#[tokio::test]
async fn an_overwrite_of_the_file_removes_its_streams() {
    let files = MemFsBackend::new();
    let state = server(&files).await;
    let mut c = Client::new(&state).await;
    make(&mut c, "f.txt:s", b"abc").await;
    make(&mut c, "f.txt:t", b"x").await;
    let f = c
        .open(Create::new("f.txt").disposition(FILE_SUPERSEDE))
        .await;
    assert!(files.stream_names("f.txt").is_empty());
    assert_eq!(c.streams(f).await, [entry("::$DATA", 0)]);
    c.close(f).await;
    let f = c.open(Create::new("f.txt").disposition(FILE_OPEN_IF)).await;
    make(&mut c, "f.txt:s", b"abc").await;
    c.close(f).await;
    let f = c.open(Create::new("f.txt")).await;
    c.close(f).await;
    assert_eq!(files.stream_names("f.txt"), ["s"], "an open keeps them");
}

#[tokio::test]
async fn share_modes_apply_per_stream() {
    let files = MemFsBackend::new();
    let state = server(&files).await;
    let mut a = Client::new(&state).await;
    let mut b = Client::new(&state).await;
    make(&mut a, "f.txt:s", b"abc").await;

    let base = a.open(Create::new("f.txt").access(RW, 0)).await;
    let stream = b.open(Create::new("f.txt:s").access(RW, 0)).await;
    let other = b
        .open(
            Create::new("f.txt:t")
                .access(RW, 0)
                .disposition(FILE_OPEN_IF),
        )
        .await;
    for name in [
        "f.txt:s",
        "f.txt:S",
        "f.txt:s:$DATA",
        "f.txt",
        "f.txt::$DATA",
    ] {
        let create = Create::new(name).access(READ, SHARE_ALL);
        assert_eq!(
            a.create(create).await.err(),
            Some(ntstatus::STATUS_SHARING_VIOLATION),
            "{name}"
        );
    }
    a.close(base).await;
    b.close(stream).await;
    b.close(other).await;
}

#[tokio::test]
async fn deleting_the_file_excludes_opens_that_do_not_share_delete_on_any_stream() {
    let files = MemFsBackend::new();
    let state = server(&files).await;
    let mut a = Client::new(&state).await;
    make(&mut a, "f.txt:s", b"abc").await;
    let violation = Some(ntstatus::STATUS_SHARING_VIOLATION);

    // An open that may delete the file, then streams that do not share it.
    let deleter = a.open(Create::new("f.txt").access(DELETE, SHARE_ALL)).await;
    let unshared = Create::new("f.txt:s").access(READ, SHARE_READ | SHARE_WRITE);
    assert_eq!(a.create(unshared).await.err(), violation);
    let shared = a.open(Create::new("f.txt:s").access(READ, SHARE_ALL)).await;
    let attributes = a.open(Create::new("f.txt:s").access(0x80, 0)).await;
    a.close(shared).await;
    a.close(attributes).await;
    a.close(deleter).await;

    // A stream that does not share delete, then opens that may delete.
    let holder = a
        .open(Create::new("f.txt:s").access(READ, SHARE_READ))
        .await;
    let delete_file = Create::new("f.txt").access(DELETE, SHARE_ALL);
    assert_eq!(a.create(delete_file).await.err(), violation);
    let delete_data = Create::new("f.txt::$DATA").access(DELETE, SHARE_ALL);
    assert_eq!(a.create(delete_data).await.err(), violation);
    let reader = a.open(Create::new("f.txt").access(READ, SHARE_ALL)).await;
    let other_stream = a
        .open(
            Create::new("f.txt:t")
                .access(DELETE | READ, SHARE_ALL)
                .disposition(FILE_OPEN_IF),
        )
        .await;
    for id in [holder, reader, other_stream] {
        a.close(id).await;
    }
}

#[tokio::test]
async fn a_file_deleted_with_a_stream_open_goes_once_the_stream_closes() {
    let files = MemFsBackend::new();
    let state = server(&files).await;
    let mut a = Client::new(&state).await;
    make(&mut a, "f.txt:s", b"abc").await;

    let stream = a.open(Create::new("f.txt:s").access(READ, SHARE_ALL)).await;
    let deleter = a
        .open(
            Create::new("f.txt")
                .access(DELETE, SHARE_ALL)
                .options(FILE_DELETE_ON_CLOSE),
        )
        .await;
    a.close(deleter).await;
    for name in ["f.txt", "f.txt:s", "f.txt:t"] {
        let create = Create::new(name)
            .access(READ, SHARE_ALL)
            .disposition(FILE_OPEN_IF);
        assert_eq!(
            a.create(create).await.err(),
            Some(ntstatus::STATUS_DELETE_PENDING),
            "{name}"
        );
    }
    assert!(files.contents("f.txt").is_some());
    a.close(stream).await;
    assert_eq!(files.contents("f.txt"), None);
    assert!(files.stream_names("f.txt").is_empty());
    assert_eq!(
        a.create(Create::new("f.txt")).await.err(),
        Some(ntstatus::STATUS_OBJECT_NAME_NOT_FOUND)
    );
}

#[tokio::test]
async fn a_deleted_stream_goes_at_its_last_close_and_leaves_the_file() {
    let files = MemFsBackend::new();
    let state = server(&files).await;
    let mut a = Client::new(&state).await;
    make(&mut a, "f.txt:s", b"abc").await;
    make(&mut a, "f.txt:t", b"x").await;

    // Delete-on-close.
    let doomed = a
        .open(
            Create::new("f.txt:s")
                .access(DELETE | READ, SHARE_ALL)
                .options(FILE_DELETE_ON_CLOSE),
        )
        .await;
    let reader = a.open(Create::new("f.txt:s").access(READ, SHARE_ALL)).await;
    a.close(doomed).await;
    assert_eq!(files.stream_names("f.txt"), ["s", "t"], "still open");
    let create = Create::new("f.txt:S")
        .access(READ, SHARE_ALL)
        .disposition(FILE_CREATE);
    assert_eq!(
        a.create(create).await.err(),
        Some(ntstatus::STATUS_DELETE_PENDING)
    );
    a.close(reader).await;
    assert_eq!(files.stream_names("f.txt"), ["t"]);

    // A delete under another spelling removes the stream as created.
    make(&mut a, "f.txt:Zone", b"z").await;
    let doomed = a
        .open(
            Create::new("f.txt:ZONE")
                .access(DELETE | READ, SHARE_ALL)
                .options(FILE_DELETE_ON_CLOSE),
        )
        .await;
    a.close(doomed).await;
    assert_eq!(files.stream_names("f.txt"), ["t"]);

    // FileDispositionInformation, as macOS removes an extended attribute.
    let t = a
        .open(Create::new("f.txt:t").access(DELETE | READ, 0))
        .await;
    assert_eq!(a.set_info(t, DISPOSITION, vec![1]).await, 0);
    let standard = a.file_info(t, STANDARD).await;
    assert_eq!(standard[20], 1, "DeletePending");
    let base = a.open(Create::new("f.txt").access(READ, SHARE_ALL)).await;
    assert_eq!(a.file_info(base, STANDARD).await[20], 0, "the file stays");
    a.close(t).await;
    assert!(files.stream_names("f.txt").is_empty());
    assert_eq!(a.read(base, 0, 16).await.unwrap(), b"data");
    a.close(base).await;

    // Clearing the flag keeps the stream.
    make(&mut a, "f.txt:u", b"y").await;
    let u = a
        .open(Create::new("f.txt:u").access(DELETE | READ, 0))
        .await;
    assert_eq!(a.set_info(u, DISPOSITION, vec![1]).await, 0);
    assert_eq!(a.set_info(u, DISPOSITION, vec![0]).await, 0);
    a.close(u).await;
    assert_eq!(files.stream_names("f.txt"), ["u"]);
}

#[tokio::test]
async fn a_read_only_file_keeps_its_streams() {
    let files = MemFsBackend::new();
    let state = server(&files).await;
    let mut a = Client::new(&state).await;
    make(&mut a, "f.txt:s", b"abc").await;
    let base = a
        .open(Create::new("f.txt").access(RW | 0x100, SHARE_ALL))
        .await;
    let mut basic = vec![0; 40];
    basic[32] = 0x1;
    assert_eq!(a.set_info(base, BASIC, basic).await, 0);
    a.close(base).await;

    let s = a
        .open(Create::new("f.txt:s").access(DELETE | READ, SHARE_ALL))
        .await;
    assert_eq!(
        a.set_info(s, DISPOSITION, vec![1]).await,
        ntstatus::STATUS_CANNOT_DELETE
    );
    a.close(s).await;
    for access in [READ, crate::access_mask::FILE_WRITE_DATA] {
        let doomed = Create::new("f.txt:s")
            .access(DELETE | access, SHARE_ALL)
            .options(FILE_DELETE_ON_CLOSE);
        assert_eq!(
            a.create(doomed).await.err(),
            Some(ntstatus::STATUS_CANNOT_DELETE)
        );
    }

    // The attribute keeps every stream from being written or made.
    let refused = [
        Create::new("f.txt:s").access(WRITE, SHARE_ALL),
        Create::new("f.txt:s")
            .access(READ, SHARE_ALL)
            .disposition(FILE_OVERWRITE_IF),
        Create::new("f.txt:s")
            .access(READ, SHARE_ALL)
            .disposition(FILE_OVERWRITE),
        Create::new("f.txt:new")
            .access(READ, SHARE_ALL)
            .disposition(FILE_CREATE),
        Create::new("f.txt:new")
            .access(READ, SHARE_ALL)
            .disposition(FILE_OPEN_IF),
    ];
    for create in refused {
        assert_eq!(
            a.create(create).await.err(),
            Some(ntstatus::STATUS_ACCESS_DENIED),
            "{:#x} {}",
            create.access,
            create.disposition
        );
    }
    for disposition in [FILE_OPEN, FILE_OPEN_IF] {
        let s = a
            .open(
                Create::new("f.txt:s")
                    .access(READ, SHARE_ALL)
                    .disposition(disposition),
            )
            .await;
        assert_eq!(a.read(s, 0, 16).await.unwrap(), b"abc");
        a.close(s).await;
    }
    assert_eq!(files.stream_names("f.txt"), ["s"]);

    // A stream of the file is renamed all the same.
    let s = a
        .open(Create::new("f.txt:s").access(READ | DELETE, SHARE_ALL))
        .await;
    assert_eq!(a.rename(s, ":t", false).await, 0);
    a.close(s).await;
    assert_eq!(files.stream_names("f.txt"), ["t"]);
}

#[tokio::test]
async fn an_overwrite_deletes_the_streams_and_waits_for_open_ones() {
    let files = MemFsBackend::new();
    let state = server(&files).await;
    let mut a = Client::new(&state).await;
    let mut b = Client::new(&state).await;
    for disposition in [FILE_OVERWRITE_IF, FILE_OVERWRITE] {
        make(&mut a, "f.txt", b"base-data").await;
        make(&mut a, "f.txt:s", b"stream-data").await;
        make(&mut a, "f.txt:t", b"x").await;
        // The open does not share write or delete; an overwrite goes ahead.
        let held = a
            .open(Create::new("f.txt:s").access(READ, SHARE_READ))
            .await;
        let f = b
            .create(Create::new("f.txt").disposition(disposition))
            .await
            .unwrap();
        assert_eq!(f.create_action, OVERWRITTEN);
        assert_eq!(files.contents("f.txt"), Some(Vec::new()));
        assert_eq!(files.stream_names("f.txt"), ["s"], "{disposition}");
        assert_eq!(
            b.create(Create::new("f.txt:s").access(READ, SHARE_ALL))
                .await
                .err(),
            Some(ntstatus::STATUS_DELETE_PENDING)
        );
        assert_eq!(
            b.streams(f.file_id).await,
            [entry("::$DATA", 0), entry(":s:$DATA", 11)]
        );
        assert_eq!(a.read(held, 0, 64).await.unwrap(), b"stream-data");
        a.close(held).await;
        assert!(files.stream_names("f.txt").is_empty());
        assert_eq!(
            b.create(Create::new("f.txt:s")).await.err(),
            Some(ntstatus::STATUS_OBJECT_NAME_NOT_FOUND)
        );
        b.close(f.file_id).await;
    }
}

#[tokio::test]
async fn a_supersede_waits_for_stream_opens_that_share_delete() {
    let files = MemFsBackend::new();
    let state = server(&files).await;
    let mut a = Client::new(&state).await;
    let mut b = Client::new(&state).await;
    make(&mut a, "f.txt:s", b"stream-data").await;

    let held = a
        .open(Create::new("f.txt:s").access(READ, SHARE_READ))
        .await;
    for access in [RW, RW | DELETE] {
        let create = Create::new("f.txt")
            .access(access, SHARE_ALL)
            .disposition(FILE_SUPERSEDE);
        assert_eq!(
            b.create(create).await.err(),
            Some(ntstatus::STATUS_SHARING_VIOLATION),
            "{access:#x}"
        );
    }
    assert_eq!(files.contents("f.txt"), Some(b"data".to_vec()));
    a.close(held).await;

    let held = a.open(Create::new("f.txt:s").access(READ, SHARE_ALL)).await;
    let f = b
        .create(
            Create::new("f.txt")
                .access(RW | DELETE, SHARE_ALL)
                .disposition(FILE_SUPERSEDE),
        )
        .await
        .unwrap();
    assert_eq!(f.create_action, SUPERSEDED);
    assert_eq!(
        b.create(Create::new("f.txt:s").access(READ, SHARE_ALL))
            .await
            .err(),
        Some(ntstatus::STATUS_DELETE_PENDING)
    );
    assert_eq!(a.read(held, 0, 64).await.unwrap(), b"stream-data");
    a.close(held).await;
    b.close(f.file_id).await;
    assert!(files.stream_names("f.txt").is_empty());
}

/// A FileRenameInformation buffer naming `to`.
fn rename_to(to: &str) -> Vec<u8> {
    let name = crate::utils::utf16le(to);
    let mut buffer = vec![0; 16];
    buffer.extend_from_slice(&(name.len() as u32).to_le_bytes());
    buffer.extend_from_slice(&name);
    buffer
}

/// A FileRenameInformation buffer naming `to`, with ReplaceIfExists set.
fn rename_over(to: &str) -> Vec<u8> {
    let mut buffer = rename_to(to);
    buffer[0] = 1;
    buffer
}

#[tokio::test]
async fn a_backend_access_denial_is_not_retried() {
    let backend = crate::tests::faulty::Faulty::new(MemFsBackend::new().with_file("f", b"x"));
    backend.fail_rename(1, crate::SmbError::AccessDenied);
    let state = server_on(Share::new("home", backend.clone()).public());
    let mut client = Client::new(&state).await;
    let file = client
        .open(Create::new("f").access(DELETE, SHARE_ALL))
        .await;
    let status = tokio::time::timeout(
        std::time::Duration::from_millis(250),
        client.rename(file, "g", false),
    )
    .await
    .expect("ordinary access denial returns immediately");
    assert_eq!(status, ntstatus::STATUS_ACCESS_DENIED);
    assert_eq!(backend.renames(), 1);
    client.close(file).await;
}

#[cfg(feature = "localfs")]
async fn consecutive_renames(backend: impl ShareBackend) {
    let state = server_on(Share::new("home", backend).public());
    let mut owner = Client::new(&state).await;
    let file = owner.open(Create::new("f").access(DELETE, SHARE_ALL)).await;
    for to in ["a much longer name.txt", "second.txt", "last.txt"] {
        assert_eq!(
            owner.rename(file, to, false).await,
            ntstatus::STATUS_SUCCESS,
            "{to}"
        );
    }
    owner.close(file).await;
}

#[cfg(feature = "localfs")]
#[tokio::test]
async fn consecutive_renames_follow_a_changing_file_id() {
    use crate::tests::file_ids::FileIds;

    let td = tempfile::tempdir().unwrap();
    std::fs::write(td.path().join("f"), b"original").unwrap();
    let local = crate::LocalFsBackend::new(td.path()).unwrap();
    consecutive_renames(FileIds::changing_on_rename(local)).await;
    assert_eq!(
        std::fs::read(td.path().join("last.txt")).unwrap(),
        b"original"
    );
}

#[cfg(feature = "localfs")]
fn changing_ids() -> (tempfile::TempDir, Arc<ServerState>) {
    let td = tempfile::tempdir().unwrap();
    std::fs::write(td.path().join("f"), b"original").unwrap();
    let local = crate::LocalFsBackend::new(td.path()).unwrap();
    let ids = crate::tests::file_ids::FileIds::changing_on_rename(local);
    (td, server_on(Share::new("home", ids).public()))
}

#[cfg(feature = "localfs")]
#[tokio::test]
async fn a_changed_file_id_preserves_share_modes() {
    let (_td, state) = changing_ids();
    let mut owner = Client::new(&state).await;
    let mut other = Client::new(&state).await;
    let file = owner
        .open(Create::new("f").access(READ | DELETE, SHARE_READ | SHARE_DELETE))
        .await;
    assert_eq!(owner.rename(file, "renamed.txt", false).await, 0);
    assert_eq!(
        other
            .create(Create::new("renamed.txt").access(WRITE, SHARE_ALL))
            .await
            .err(),
        Some(ntstatus::STATUS_SHARING_VIOLATION)
    );
    owner.close(file).await;
}

#[cfg(feature = "localfs")]
#[tokio::test]
async fn a_changed_file_id_preserves_locks() {
    let (_td, state) = changing_ids();
    let mut owner = Client::new(&state).await;
    let mut other = Client::new(&state).await;
    let file = owner
        .open(Create::new("f").access(RW | DELETE, SHARE_ALL))
        .await;
    assert_eq!(owner.lock(file, 0, 4).await, 0);
    assert_eq!(owner.rename(file, "renamed.txt", false).await, 0);
    let second = other
        .open(Create::new("renamed.txt").access(RW, SHARE_ALL))
        .await;
    assert_eq!(
        other.lock(second, 0, 4).await,
        ntstatus::STATUS_LOCK_NOT_GRANTED
    );
    assert_eq!(
        other.read(second, 0, 4).await,
        Err(ntstatus::STATUS_FILE_LOCK_CONFLICT)
    );
    owner.close(file).await;
    assert_eq!(other.read(second, 0, 4).await.unwrap(), b"orig");
    other.close(second).await;
}

#[cfg(feature = "localfs")]
#[tokio::test]
async fn a_changed_file_id_preserves_delete_on_close() {
    for before in [true, false] {
        let (td, state) = changing_ids();
        let mut owner = Client::new(&state).await;
        let file = owner
            .open(
                Create::new("f")
                    .access(DELETE, SHARE_ALL)
                    .options(if before { FILE_DELETE_ON_CLOSE } else { 0 }),
            )
            .await;
        assert_eq!(owner.rename(file, "renamed.txt", false).await, 0);
        if !before {
            assert_eq!(owner.set_info(file, DISPOSITION, vec![1]).await, 0);
        }
        owner.close(file).await;
        assert!(
            !td.path().join("renamed.txt").try_exists().unwrap(),
            "marked before rename: {before}"
        );
    }
}

#[cfg(all(windows, feature = "localfs"))]
#[tokio::test]
async fn consecutive_renames_on_a_local_volume() {
    let td = crate::tests::util::scratch_dir();
    std::fs::write(td.path().join("f"), b"original").unwrap();
    consecutive_renames(crate::LocalFsBackend::new(td.path()).unwrap()).await;
    let backend = crate::LocalFsBackend::new(td.path()).unwrap();
    let path = crate::tests::util::path;
    backend
        .rename(&path("last.txt"), &path("Last.txt"), false)
        .await
        .unwrap();
    assert_eq!(
        std::fs::read(td.path().join("last.txt")).unwrap(),
        b"original"
    );
}

#[tokio::test]
async fn a_failed_handle_stat_still_protects_a_replacement_at_the_source() {
    use crate::tests::faulty::Faulty;
    use crate::tests::file_ids::FileIds;
    use crate::tests::util::path;

    let files = MemFsBackend::new()
        .with_file("f", b"original")
        .with_file("other", b"replacement");
    let ids = FileIds::new(files.clone());
    let backend = Faulty::new(ids.clone());
    let state = server_on(Share::new("home", backend.clone()).public());
    let mut owner = Client::new(&state).await;
    let file = owner.open(Create::new("f").access(DELETE, SHARE_ALL)).await;
    ids.rename(&path("f"), &path("moved"), false).await.unwrap();
    ids.rename(&path("other"), &path("f"), false).await.unwrap();
    backend.fail_stat(1, crate::SmbError::AccessDenied);
    assert_eq!(
        owner.rename(file, "g", false).await,
        ntstatus::STATUS_OBJECT_NAME_NOT_FOUND
    );
    owner.close(file).await;
    assert_eq!(files.contents("f").unwrap(), b"replacement");
    assert_eq!(files.contents("moved").unwrap(), b"original");
}

mod rename_retries {
    use super::*;
    use crate::backend::{RENAME_WAIT, RetryRename};
    use crate::tests::faulty::Faulty;
    use crate::tests::gated::{Gated, Op};

    fn files() -> Faulty<MemFsBackend> {
        let files = Faulty::new(
            MemFsBackend::new()
                .with_file("f", b"x")
                .with_file("g", b"y"),
        );
        files.fail_rename(1, crate::SmbError::Io(std::io::Error::other(RetryRename)));
        files
    }

    async fn cached(holder: &mut Client) -> FileId {
        let opened = holder
            .create(Create {
                lease: 3,
                ..Create::new("g").access(READ, SHARE_ALL)
            })
            .await
            .unwrap();
        assert_eq!(opened.oplock_level, 0xff);
        opened.file_id
    }

    async fn handle_break(holder: &mut Client) {
        let frame = holder.peer.next().await;
        let notice = LeaseBreakNotification::parse(&frame[SMB2_HEADER_LEN..]).unwrap();
        assert_eq!((notice.current_lease_state, notice.new_lease_state), (3, 1));
    }

    #[tokio::test(start_paused = true)]
    async fn cancel_during_backoff_stops_pending_rename() {
        let files = files();
        let backend = Gated::new(files.clone());
        let refused = backend.arm_after(Op::Rename);
        let state = server_on(Share::new("home", backend).public());
        let mut owner = Client::new(&state).await;
        let mut holder = Client::from_client(&state, Uuid::from_u128(1)).await;
        let file = owner.open(Create::new("f").access(DELETE, SHARE_ALL)).await;
        let target = cached(&mut holder).await;
        assert_eq!(
            owner.rename(file, "g", true).await,
            ntstatus::STATUS_PENDING
        );
        handle_break(&mut holder).await;
        holder.close(target).await;
        refused.reached().await;
        refused.release();
        tokio::task::yield_now().await;
        let cancel = owner
            .peer
            .message_with(Command::Cancel, 2, 1, &[4, 0, 0, 0]);
        assert!(owner.peer.dispatch(&state, &cancel).await.is_none());
        let reply = owner.peer.next().await;
        assert_eq!(status(&reply), ntstatus::STATUS_CANCELLED);
        assert_eq!(files.renames(), 1);
        owner.close(file).await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_handle_break_after_refusal_has_its_own_timeout() {
        let files = files();
        let backend = Gated::new(files.clone());
        let refused = backend.arm_after(Op::Rename);
        let state = server_on(Share::new("home", backend).public());
        let mut owner = Client::new(&state).await;
        let mut holder = Client::from_client(&state, Uuid::from_u128(1)).await;
        let file = owner.open(Create::new("f").access(DELETE, SHARE_ALL)).await;
        let open = async {
            refused.reached().await;
            refused.release();
            cached(&mut holder).await
        };
        let (interim, target) = tokio::join!(owner.rename(file, "g", true), open);
        assert_eq!(interim, ntstatus::STATUS_PENDING);
        // The continuation can sit in the run queue before its first poll.
        tokio::time::advance(RENAME_WAIT).await;
        handle_break(&mut holder).await;
        tokio::time::sleep(RENAME_WAIT + std::time::Duration::from_millis(150)).await;
        holder.close(target).await;
        assert_eq!(status(&owner.peer.next().await), ntstatus::STATUS_SUCCESS);
        assert_eq!(files.renames(), 2);
        owner.close(file).await;
    }

    #[tokio::test]
    async fn retry_timeout_releases_the_lock_during_a_stalled_probe() {
        let files = files();
        let backend = Gated::new(files.clone());
        let refused = backend.arm_after(Op::Rename);
        let state = server_on(Share::new("home", backend.clone()).public());
        let mut owner = Client::new(&state).await;
        let file = owner.open(Create::new("f").access(DELETE, SHARE_ALL)).await;
        let stall = async {
            refused.reached().await;
            let probe = backend.arm_at(Op::Resolve, "g");
            refused.release();
            probe.reached().await;
            probe
        };
        let (result, _probe) = tokio::time::timeout(RENAME_WAIT * 2, async {
            tokio::join!(owner.rename(file, "g", true), stall)
        })
        .await
        .expect("the retry expires during the probe");
        assert_eq!(result, ntstatus::STATUS_ACCESS_DENIED);
        assert_eq!(files.renames(), 1);
        let share = state.find_share("home").await.unwrap();
        drop(
            tokio::time::timeout(RENAME_WAIT, share.files.rename_lock())
                .await
                .unwrap(),
        );
        owner.close(file).await;
    }
}

#[tokio::test]
async fn a_rename_retry_expires_while_a_create_holds_the_lock() {
    use crate::backend::{RENAME_WAIT, RetryRename};
    use crate::tests::faulty::Faulty;
    use crate::tests::gated::{Gated, Op};

    let files = Faulty::new(MemFsBackend::new().with_file("f", b"x"));
    files.fail_rename(1, crate::SmbError::Io(std::io::Error::other(RetryRename)));
    let backend = Gated::new(files.clone());
    let refused = backend.arm_after(Op::Rename);
    let opening = backend.arm_at(Op::Open, "other");
    let state = server_on(Share::new("home", backend).public());
    let mut owner = Client::new(&state).await;
    let mut other = Client::new(&state).await;
    let file = owner.open(Create::new("f").access(DELETE, SHARE_ALL)).await;

    let rename = async {
        let started = std::time::Instant::now();
        let status = tokio::time::timeout(RENAME_WAIT * 2, owner.rename(file, "g", false))
            .await
            .expect("the rename expires while CREATE is still waiting");
        assert!(started.elapsed() >= RENAME_WAIT);
        opening.release();
        status
    };
    let create = async {
        refused.reached().await;
        refused.release();
        other
            .open(Create::new("other").disposition(FILE_CREATE))
            .await
    };
    let (status, created) = tokio::join!(rename, create);
    assert_eq!(status, ntstatus::STATUS_ACCESS_DENIED);
    assert_eq!(files.renames(), 1);
    other.close(created).await;
    owner.close(file).await;
}

#[tokio::test]
async fn a_renamed_file_takes_its_open_streams_along() {
    let files = MemFsBackend::new();
    let state = server(&files).await;
    let mut a = Client::new(&state).await;
    let mut b = Client::new(&state).await;
    make(&mut a, "f.txt:s", b"stream-data").await;
    make(&mut a, "d:ds", b"dir-stream").await;

    for (from, options, to) in [("f.txt", 0, "g.txt"), ("d", FILE_DIRECTORY_FILE, "e")] {
        let stream = if from == "d" { "d:ds" } else { "f.txt:s" };
        // A stream open that does not share delete keeps the file from
        // being opened for deletion, and so from being renamed.
        let unshared = a.open(Create::new(stream).access(READ, SHARE_READ)).await;
        let deleter = Create::new(from)
            .access(DELETE | READ, SHARE_ALL)
            .options(options);
        assert_eq!(
            b.create(deleter).await.err(),
            Some(ntstatus::STATUS_SHARING_VIOLATION),
            "{from}"
        );
        a.close(unshared).await;

        let held = a.open(Create::new(stream).access(READ, SHARE_ALL)).await;
        let renamer = b.open(deleter).await;
        assert_eq!(
            b.set_info(renamer, RENAME, rename_to(to)).await,
            0,
            "{from}"
        );
        b.close(renamer).await;
        let data = a.read(held, 0, 64).await.unwrap();
        let moved = stream.replacen(from, to, 1);
        let again = b.open(Create::new(&moved).access(READ, SHARE_ALL)).await;
        assert_eq!(b.read(again, 0, 64).await.unwrap(), data, "{moved}");
        b.close(again).await;
        a.close(held).await;
    }
    assert_eq!(files.stream_names("g.txt"), ["s"]);
    assert_eq!(files.stream_names("e"), ["ds"]);
}

#[tokio::test]
async fn a_stream_is_renamed_with_every_open_on_it() {
    let files = MemFsBackend::new();
    let state = server(&files).await;
    let mut a = Client::new(&state).await;
    let mut b = Client::new(&state).await;
    make(&mut a, "f.txt:s", b"sdata").await;

    let s = a
        .open(Create::new("f.txt:s").access(RW | DELETE, SHARE_READ | SHARE_DELETE))
        .await;
    let reader = b.open(Create::new("f.txt:S").access(READ, SHARE_ALL)).await;
    assert_eq!(b.lock(reader, 100, 10).await, 0);
    for to in [":t", ":u:$DATA", ":v:$data"] {
        assert_eq!(a.rename(s, to, false).await, 0, "{to}");
    }
    // Its own name, in any case, leaves the stream as it is.
    assert_eq!(a.rename(s, ":V", false).await, 0);
    assert_eq!(files.stream_names("f.txt"), ["v"]);
    assert_eq!(files.contents("f.txt"), Some(b"data".to_vec()));
    assert_eq!(a.read(s, 0, 64).await.unwrap(), b"sdata");
    assert_eq!(b.read(reader, 0, 64).await.unwrap(), b"sdata");

    // The opens, their share modes and their locks are the new name's.
    assert_eq!(
        b.create(Create::new("f.txt:s")).await.err(),
        Some(ntstatus::STATUS_OBJECT_NAME_NOT_FOUND)
    );
    assert_eq!(
        b.create(Create::new("f.txt:V").access(RW, SHARE_ALL))
            .await
            .err(),
        Some(ntstatus::STATUS_SHARING_VIOLATION)
    );
    let other = b.open(Create::new("f.txt:v").access(READ, SHARE_ALL)).await;
    assert_eq!(
        b.lock(other, 100, 1).await,
        ntstatus::STATUS_LOCK_NOT_GRANTED
    );
    let fresh = b
        .open(
            Create::new("f.txt:s")
                .access(RW, 0)
                .disposition(FILE_CREATE),
        )
        .await;
    assert_eq!(b.lock(fresh, 100, 10).await, 0);
    for id in [other, fresh, reader] {
        b.close(id).await;
    }
    a.close(s).await;
    assert_eq!(files.stream_names("f.txt"), ["v", "s"]);
}

#[tokio::test]
async fn stream_renames_refuse_taken_mistyped_and_malformed_targets() {
    let files = MemFsBackend::new();
    let state = server(&files).await;
    let mut a = Client::new(&state).await;
    let mut b = Client::new(&state).await;
    make(&mut a, "f.txt:s", b"sdata").await;
    make(&mut a, "f.txt:full", b"x").await;
    make(&mut a, "f.txt:empty", b"").await;
    make(&mut a, "f.txt:busy", b"").await;
    let busy = b
        .open(Create::new("f.txt:busy").access(READ, SHARE_ALL))
        .await;
    let s = a
        .open(Create::new("f.txt:s").access(RW | DELETE, SHARE_ALL))
        .await;

    let cases = [
        (":full", false, COLLISION),
        (":FULL", true, INVALID),
        (":busy", false, COLLISION),
        (":busy", true, INVALID),
        (":empty", false, COLLISION),
        ("::$DATA", false, COLLISION),
        ("::$DATA", true, INVALID),
        (":x:$INDEX_ALLOCATION", false, MISMATCH),
        (":x:$FOO", false, MISMATCH),
        (":x:", false, INVALID),
        (":a:b:c", false, INVALID),
        (":a\\b", false, INVALID),
        (":", false, INVALID),
        ("g.txt", false, INVALID),
        ("f.txt:x", false, INVALID),
        ("\\g.txt", false, INVALID),
    ];
    for (to, replace, expected) in cases {
        assert_eq!(a.rename(s, to, replace).await, expected, "{to} {replace}");
    }
    assert_eq!(files.stream_names("f.txt"), ["s", "full", "empty", "busy"]);
    assert_eq!(files.contents("g.txt"), None);

    // An empty stream no open is on is replaced.
    assert_eq!(a.rename(s, ":EMPTY", true).await, 0);
    assert_eq!(files.stream_names("f.txt"), ["EMPTY", "full", "busy"]);
    assert_eq!(a.read(s, 0, 64).await.unwrap(), b"sdata");
    b.close(busy).await;

    // A rename needs DELETE access.
    let reader = a
        .open(Create::new("f.txt:full").access(RW, SHARE_ALL))
        .await;
    assert_eq!(
        a.rename(reader, ":y", false).await,
        ntstatus::STATUS_ACCESS_DENIED
    );
}

#[tokio::test]
async fn a_directory_renames_only_its_named_streams() {
    let files = MemFsBackend::new();
    let state = server(&files).await;
    let mut a = Client::new(&state).await;
    make(&mut a, "d:ds", b"dir").await;

    let d = a
        .open(
            Create::new("d")
                .access(READ | DELETE, SHARE_ALL)
                .options(FILE_DIRECTORY_FILE),
        )
        .await;
    let f = a
        .open(Create::new("f.txt").access(RW | DELETE, SHARE_ALL))
        .await;
    let cases = [
        (d, ":x", false, INVALID),
        (d, ":x:$DATA", false, MISMATCH),
        (d, ":x:$INDEX_ALLOCATION", false, INVALID),
        (d, "::$DATA", false, MISMATCH),
        (d, "::$INDEX_ALLOCATION", false, INVALID),
        (f, ":x:$INDEX_ALLOCATION", false, MISMATCH),
    ];
    for (id, to, replace, expected) in cases {
        assert_eq!(a.rename(id, to, replace).await, expected, "{to} {replace}");
    }
    assert_eq!(files.contents("f.txt"), Some(b"data".to_vec()));
    assert!(files.stream_names("f.txt").is_empty());
    a.close(d).await;
    a.close(f).await;

    // A directory's named stream has no default stream to go to.
    let ds = a
        .open(Create::new("d:ds").access(RW | DELETE, SHARE_ALL))
        .await;
    assert_eq!(a.rename(ds, "::$DATA", false).await, INVALID);
    assert_eq!(a.rename(ds, ":de", false).await, 0);
    a.close(ds).await;
    assert_eq!(files.stream_names("d"), ["de"]);
}

#[tokio::test]
async fn frozen_write_time_survives_stream_renames_and_moves() {
    let files = MemFsBackend::new();
    let state = server(&files).await;
    let mut c = Client::new(&state).await;
    let id = c
        .open(Create::new("f.txt").access(RW | DELETE, SHARE_ALL))
        .await;
    let fixed = 130_000_000_000_000_000u64;
    let mut basic = vec![0; 40];
    basic[16..24].copy_from_slice(&fixed.to_le_bytes());
    assert_eq!(c.set_info(id, BASIC, basic).await, 0);
    for (to, replace) in [(":a", false), (":b", false), ("::$DATA", true)] {
        assert_eq!(c.rename(id, to, replace).await, 0);
        assert_eq!(files.times("f.txt").1, fixed, "{to}");
        assert_eq!(c.read(id, 0, 4).await.unwrap(), b"data");
    }
    c.close(id).await;
    assert_eq!(files.times("f.txt").1, fixed);
}

#[tokio::test]
async fn the_default_stream_moves_into_a_named_stream() {
    let files = MemFsBackend::new();
    let state = server(&files).await;
    let mut a = Client::new(&state).await;
    let mut b = Client::new(&state).await;
    make(&mut a, "f.txt:full", b"x").await;
    make(&mut a, "f.txt:empty", b"").await;

    let f = a
        .open(Create::new("f.txt").access(RW | DELETE, SHARE_READ | SHARE_DELETE))
        .await;
    let cases = [
        (":full", false, COLLISION),
        (":full", true, INVALID),
        (":empty", false, COLLISION),
        ("::$DATA", false, COLLISION),
        ("::$DATA", true, 0),
    ];
    for (to, replace, expected) in cases {
        assert_eq!(a.rename(f, to, replace).await, expected, "{to} {replace}");
    }
    // Refused while the default stream has other opens.
    let other = b.open(Create::new("f.txt").access(0x80, SHARE_ALL)).await;
    assert_eq!(a.rename(f, ":x", false).await, INVALID);
    b.close(other).await;
    assert_eq!(files.contents("f.txt"), Some(b"data".to_vec()));

    assert_eq!(a.lock(f, 100, 10).await, 0);
    assert_eq!(a.rename(f, ":EMPTY", true).await, 0);
    assert_eq!(files.contents("f.txt"), Some(Vec::new()));
    assert_eq!(files.stream_names("f.txt"), ["full", "EMPTY"]);
    assert_eq!(a.read(f, 0, 64).await.unwrap(), b"data");
    assert_eq!(a.write(f, 0, b"ZZ").await, 0);
    assert_eq!(u64_at(&a.file_info(f, STANDARD).await, 8), 4, "EndOfFile");

    // The open, its share mode and its lock are the stream's now.
    let base = b.open(Create::new("f.txt").access(RW, SHARE_ALL)).await;
    assert_eq!(b.read(base, 0, 64).await, Err(ntstatus::STATUS_END_OF_FILE));
    assert_eq!(b.lock(base, 100, 10).await, 0);
    assert_eq!(
        b.create(Create::new("f.txt:empty").access(RW, SHARE_ALL))
            .await
            .err(),
        Some(ntstatus::STATUS_SHARING_VIOLATION)
    );
    let stream = b
        .open(Create::new("f.txt:empty").access(READ, SHARE_ALL))
        .await;
    assert_eq!(b.read(stream, 0, 64).await.unwrap(), b"ZZta");
    assert_eq!(
        b.lock(stream, 100, 1).await,
        ntstatus::STATUS_LOCK_NOT_GRANTED
    );
    for id in [base, stream] {
        b.close(id).await;
    }

    // Back again, moving the data into the empty default stream.
    assert_eq!(a.rename(f, "::$DATA", true).await, 0);
    a.close(f).await;
    assert_eq!(files.contents("f.txt"), Some(b"ZZta".to_vec()));
    assert_eq!(files.stream_names("f.txt"), ["full"]);
}

/// What a [`Picky`] backend refuses.
const ACCEPT: u8 = 0;
const REFUSE_WRITES: u8 = 1;
const REFUSE_OPENS: u8 = 2;
const REFUSE_OPENS_AND_MOVES_BACK: u8 = 3;
const FAIL_A_STREAM_OPEN_AFTER_A_MOVE: u8 = 4;
const FAILING_NEXT_STREAM_OPEN: u8 = 5;

/// A memory backend that, as `mode` says, refuses opens for writing, every
/// open, or every open and every rename into the default stream, with
/// STATUS_ACCESS_DENIED; or fails the first stream open after a rename
/// out of the default stream with STATUS_DISK_FULL.
struct Picky {
    inner: MemFsBackend,
    mode: Arc<std::sync::atomic::AtomicU8>,
}

impl Picky {
    fn check(&self, opts: &OpenOptions) -> SmbResult<()> {
        match self.mode.load(std::sync::atomic::Ordering::SeqCst) {
            REFUSE_WRITES if opts.write => Err(crate::SmbError::AccessDenied),
            REFUSE_OPENS | REFUSE_OPENS_AND_MOVES_BACK => Err(crate::SmbError::AccessDenied),
            _ => Ok(()),
        }
    }
}

#[async_trait]
impl ShareBackend for Picky {
    async fn open(
        &self,
        path: &SmbPath,
        opts: OpenOptions,
    ) -> SmbResult<(Box<dyn Handle>, OpenAction)> {
        self.open_with_mode(path, opts, false).await
    }

    #[doc(hidden)]
    async fn open_with_mode(
        &self,
        path: &SmbPath,
        opts: OpenOptions,
        metadata_only: bool,
    ) -> SmbResult<(Box<dyn Handle>, OpenAction)> {
        self.check(&opts)?;
        self.inner.open_with_mode(path, opts, metadata_only).await
    }

    async fn can_delete(&self, path: &SmbPath) -> SmbResult<()> {
        self.inner.can_delete(path).await
    }

    async fn unlink(&self, path: &SmbPath) -> SmbResult<()> {
        self.inner.unlink(path).await
    }

    async fn rename(&self, from: &SmbPath, to: &SmbPath, replace: bool) -> SmbResult<()> {
        self.inner.rename(from, to, replace).await
    }

    #[doc(hidden)]
    async fn rename_open_entry(
        &self,
        from: &SmbPath,
        to: &SmbPath,
        replace: bool,
        expected_source_index: u64,
    ) -> SmbResult<crate::RenameOutcome> {
        self.inner
            .rename_open_entry(from, to, replace, expected_source_index)
            .await
    }

    fn capabilities(&self) -> BackendCapabilities {
        self.inner.capabilities()
    }

    async fn open_stream(
        &self,
        file: Box<dyn Handle>,
        path: &SmbPath,
        stream: &StreamName,
        opts: OpenOptions,
    ) -> SmbResult<(Box<dyn Handle>, OpenAction)> {
        let failing = self.mode.compare_exchange(
            FAILING_NEXT_STREAM_OPEN,
            ACCEPT,
            std::sync::atomic::Ordering::SeqCst,
            std::sync::atomic::Ordering::SeqCst,
        );
        let checked = match failing {
            Ok(_) => Err(crate::SmbError::DiskFull),
            Err(_) => self.check(&opts),
        };
        if let Err(e) = checked {
            let _ = file.close().await;
            return Err(e);
        }
        self.inner.open_stream(file, path, stream, opts).await
    }

    async fn rename_stream(
        &self,
        path: &SmbPath,
        file_index: u64,
        from: Option<&StreamName>,
        to: Option<&StreamName>,
        replace: bool,
    ) -> SmbResult<()> {
        let mode = self.mode.load(std::sync::atomic::Ordering::SeqCst);
        if mode == REFUSE_OPENS_AND_MOVES_BACK && to.is_none() {
            return Err(crate::SmbError::AccessDenied);
        }
        self.inner
            .rename_stream(path, file_index, from, to, replace)
            .await?;
        if mode == FAIL_A_STREAM_OPEN_AFTER_A_MOVE && from.is_none() {
            self.mode.store(
                FAILING_NEXT_STREAM_OPEN,
                std::sync::atomic::Ordering::SeqCst,
            );
        }
        Ok(())
    }

    async fn rename_named_stream(
        &self,
        path: &SmbPath,
        file_index: u64,
        from: &StreamName,
        to: &StreamName,
        replace_if_exists: bool,
    ) -> SmbResult<crate::StreamRenameOutcome> {
        self.inner
            .rename_named_stream(path, file_index, from, to, replace_if_exists)
            .await
    }
}

#[tokio::test]
async fn a_moved_stream_gets_a_new_handle_or_moves_back() {
    let files = MemFsBackend::new().with_file("f.txt", b"data");
    let mode = Arc::new(std::sync::atomic::AtomicU8::new(ACCEPT));
    let picky = Picky {
        inner: files.clone(),
        mode: Arc::clone(&mode),
    };
    let state = server_on(Share::new("home", picky).public());
    let mut a = Client::new(&state).await;
    let set = |m| mode.store(m, std::sync::atomic::Ordering::SeqCst);
    make(&mut a, "f.txt:e", b"").await;

    // A file made read-only after the open: the new handle reads only.
    let f = a
        .open(Create::new("f.txt").access(RW | DELETE, SHARE_ALL))
        .await;
    let mut basic = vec![0; 40];
    basic[32] = 0x1;
    assert_eq!(a.set_info(f, BASIC, basic).await, 0);
    set(REFUSE_WRITES);
    assert_eq!(a.rename(f, ":x", false).await, 0);
    assert_eq!(files.contents("f.txt"), Some(Vec::new()));
    assert_eq!(files.stream_names("f.txt"), ["e", "x"]);
    assert_eq!(a.read(f, 0, 64).await.unwrap(), b"data");
    assert_eq!(a.rename(f, "::$DATA", true).await, 0);
    assert_eq!(files.contents("f.txt"), Some(b"data".to_vec()));
    assert_eq!(a.read(f, 0, 64).await.unwrap(), b"data");

    // No new handle: the data moves back, and the open keeps its handle.
    set(REFUSE_OPENS);
    assert_eq!(
        a.rename(f, ":y", false).await,
        ntstatus::STATUS_ACCESS_DENIED
    );
    assert_eq!(files.contents("f.txt"), Some(b"data".to_vec()));
    assert_eq!(files.stream_names("f.txt"), ["e"]);
    assert_eq!(a.read(f, 0, 64).await.unwrap(), b"data");

    // An empty stream to replace that cannot be opened stays.
    assert_eq!(
        a.rename(f, ":e", true).await,
        ntstatus::STATUS_ACCESS_DENIED
    );
    assert_eq!(files.stream_names("f.txt"), ["e"]);

    // One the move replaced comes back with the data, and an error other
    // than STATUS_ACCESS_DENIED gets no second try.
    set(FAIL_A_STREAM_OPEN_AFTER_A_MOVE);
    assert_eq!(a.rename(f, ":e", true).await, ntstatus::STATUS_DISK_FULL);
    assert_eq!(files.contents("f.txt"), Some(b"data".to_vec()));
    assert_eq!(files.stream_names("f.txt"), ["e"]);
    assert_eq!(a.read(f, 0, 64).await.unwrap(), b"data");
    set(ACCEPT);
    let e = a.open(Create::new("f.txt:e").access(READ, SHARE_ALL)).await;
    assert_eq!(a.read(e, 0, 64).await, Err(ntstatus::STATUS_END_OF_FILE));
    a.close(e).await;

    // Nor a way back: the rename stands, and the open has no handle.
    set(REFUSE_OPENS_AND_MOVES_BACK);
    assert_eq!(a.rename(f, ":z", false).await, 0);
    assert_eq!(files.stream_names("f.txt"), ["e", "z"]);
    assert_eq!(a.read(f, 0, 64).await, Err(ntstatus::STATUS_FILE_CLOSED));
    a.close(f).await;
    set(ACCEPT);
    let z = a.open(Create::new("f.txt:z").access(READ, 0)).await;
    assert_eq!(a.read(z, 0, 64).await.unwrap(), b"data");
    a.close(z).await;
    assert_eq!(files.open_handles(), 0);
}

#[tokio::test]
async fn a_stream_moved_onto_the_default_stream_moves_back_without_a_handle() {
    let files = MemFsBackend::new().with_file("f.txt", b"");
    let mode = Arc::new(std::sync::atomic::AtomicU8::new(ACCEPT));
    let picky = Picky {
        inner: files.clone(),
        mode: Arc::clone(&mode),
    };
    let state = server_on(Share::new("home", picky).public());
    let mut a = Client::new(&state).await;
    let set = |m| mode.store(m, std::sync::atomic::Ordering::SeqCst);
    make(&mut a, "f.txt:s", b"sdata").await;
    let s = a
        .open(Create::new("f.txt:s").access(RW | DELETE, SHARE_ALL))
        .await;

    // The default stream cannot be opened once the data is in it, so the
    // data goes back to the stream, which the open stays on.
    set(REFUSE_OPENS);
    assert_eq!(
        a.rename(s, "::$DATA", true).await,
        ntstatus::STATUS_ACCESS_DENIED
    );
    assert_eq!(files.contents("f.txt"), Some(Vec::new()));
    assert_eq!(files.stream_names("f.txt"), ["s"]);
    assert_eq!(a.read(s, 0, 64).await.unwrap(), b"sdata");

    set(ACCEPT);
    assert_eq!(a.rename(s, "::$DATA", true).await, 0);
    assert_eq!(files.contents("f.txt"), Some(b"sdata".to_vec()));
    assert!(files.stream_names("f.txt").is_empty());
    assert_eq!(a.read(s, 0, 64).await.unwrap(), b"sdata");
    a.close(s).await;
    assert_eq!(files.open_handles(), 0);
}

#[tokio::test]
async fn a_stream_moved_onto_the_default_stream_shares_as_the_file_requires() {
    let files = MemFsBackend::new();
    let state = server(&files).await;
    let mut a = Client::new(&state).await;
    let mut b = Client::new(&state).await;
    make(&mut a, "f.txt:s", b"sdata").await;
    make(&mut a, "f.txt:t", b"x").await;
    let base = a.open(Create::new("f.txt").access(RW, SHARE_ALL)).await;
    assert_eq!(a.set_info(base, END_OF_FILE, vec![0; 8]).await, 0);
    a.close(base).await;

    // On the default stream an open holding DELETE excludes opens of
    // other streams that do not share delete access.
    let s = a
        .open(Create::new("f.txt:s").access(RW | DELETE, SHARE_ALL))
        .await;
    let t = b
        .open(Create::new("f.txt:t").access(READ, SHARE_READ))
        .await;
    assert_eq!(
        a.rename(s, "::$DATA", true).await,
        ntstatus::STATUS_SHARING_VIOLATION
    );
    assert_eq!(files.stream_names("f.txt"), ["s", "t"]);
    assert_eq!(a.read(s, 0, 64).await.unwrap(), b"sdata");
    b.close(t).await;
    assert_eq!(a.rename(s, "::$DATA", true).await, 0);
    assert_eq!(files.contents("f.txt"), Some(b"sdata".to_vec()));
    a.close(s).await;
}

#[tokio::test]
async fn a_named_stream_moves_into_an_empty_default_stream() {
    let files = MemFsBackend::new();
    let state = server(&files).await;
    let mut a = Client::new(&state).await;
    let mut b = Client::new(&state).await;
    make(&mut a, "f.txt:s", b"sdata").await;

    let s = a
        .open(Create::new("f.txt:s").access(RW | DELETE, SHARE_READ | SHARE_DELETE))
        .await;
    assert_eq!(a.rename(s, "::$DATA", true).await, INVALID, "data");
    let base = b.open(Create::new("f.txt").access(RW, SHARE_ALL)).await;
    assert_eq!(b.set_info(base, END_OF_FILE, vec![0; 8]).await, 0);
    b.close(base).await;
    let other = b.open(Create::new("f.txt").access(0x80, SHARE_ALL)).await;
    assert_eq!(a.rename(s, "::$DATA", true).await, INVALID, "open");
    b.close(other).await;
    let other = b.open(Create::new("f.txt:s").access(READ, SHARE_ALL)).await;
    assert_eq!(a.rename(s, "::$DATA", true).await, INVALID, "stream open");
    b.close(other).await;
    assert_eq!(a.rename(s, "::$DATA", false).await, COLLISION);

    // A mark for deletion stays behind with the stream's name.
    assert_eq!(a.set_info(s, DISPOSITION, vec![1]).await, 0);
    assert_eq!(a.rename(s, "::$DATA", true).await, 0);
    assert_eq!(files.contents("f.txt"), Some(b"sdata".to_vec()));
    assert!(files.stream_names("f.txt").is_empty());
    assert_eq!(a.read(s, 0, 64).await.unwrap(), b"sdata");
    assert_eq!(a.file_info(s, STANDARD).await[20], 0, "DeletePending");
    assert_eq!(
        b.create(Create::new("f.txt").access(RW, SHARE_ALL))
            .await
            .err(),
        Some(ntstatus::STATUS_SHARING_VIOLATION)
    );
    assert_eq!(
        b.create(Create::new("f.txt:s").access(READ, SHARE_ALL))
            .await
            .err(),
        Some(ntstatus::STATUS_OBJECT_NAME_NOT_FOUND)
    );
    a.close(s).await;
    assert_eq!(files.contents("f.txt"), Some(b"sdata".to_vec()));
}

#[tokio::test]
async fn a_lease_on_the_default_stream_breaks_when_its_data_moves() {
    let files = MemFsBackend::new();
    let state = server(&files).await;
    let mut a = Client::from_client(&state, Uuid::from_u128(1)).await;
    let leased = a
        .create(Create {
            lease: 7,
            ..Create::new("f.txt").access(RW | DELETE, SHARE_ALL)
        })
        .await
        .unwrap();
    assert_eq!(leased.oplock_level, 0xFF);
    assert_eq!(a.rename(leased.file_id, ":x", false).await, 0);
    let notice = tokio::time::timeout(std::time::Duration::from_secs(5), a.peer.next())
        .await
        .expect("a lease break");
    assert_eq!(header(&notice).command, Command::OplockBreak);
    let n = LeaseBreakNotification::parse(&notice[SMB2_HEADER_LEN..]).expect("break");
    assert_eq!((n.current_lease_state, n.new_lease_state), (0x7, 0));
    assert_eq!(a.read(leased.file_id, 0, 64).await.unwrap(), b"data");
    a.close(leased.file_id).await;
    assert_eq!(files.stream_names("f.txt"), ["x"]);
}

#[tokio::test]
async fn a_stream_keeps_its_mark_for_deletion_through_a_rename() {
    let files = MemFsBackend::new();
    let state = server(&files).await;
    let mut a = Client::new(&state).await;
    let mut b = Client::new(&state).await;
    make(&mut a, "f.txt:s", b"sdata").await;
    make(&mut a, "f.txt:t", b"").await;

    let s = a
        .open(Create::new("f.txt:s").access(READ | DELETE, SHARE_ALL))
        .await;
    assert_eq!(a.set_info(s, DISPOSITION, vec![1]).await, 0);
    assert_eq!(a.rename(s, ":gone", false).await, 0);
    assert_eq!(
        b.create(Create::new("f.txt:gone")).await.err(),
        Some(ntstatus::STATUS_DELETE_PENDING)
    );
    let again = b
        .open(Create::new("f.txt:s").disposition(FILE_CREATE))
        .await;
    b.close(again).await;
    a.close(s).await;
    assert_eq!(files.stream_names("f.txt"), ["t", "s"]);

    // A target marked for deletion is still there while it is open.
    let t = b
        .open(Create::new("f.txt:t").access(READ | DELETE, SHARE_ALL))
        .await;
    assert_eq!(b.set_info(t, DISPOSITION, vec![1]).await, 0);
    let s = a
        .open(Create::new("f.txt:s").access(READ | DELETE, SHARE_ALL))
        .await;
    assert_eq!(a.rename(s, ":t", false).await, COLLISION);
    assert_eq!(a.rename(s, ":t", true).await, INVALID);
    b.close(t).await;
    assert_eq!(a.rename(s, ":t", false).await, 0);
    a.close(s).await;
    assert_eq!(files.stream_names("f.txt"), ["t"]);
}

#[tokio::test]
async fn queued_replacement_preserves_the_incoming_stream_and_path_key() {
    let files = MemFsBackend::new()
        .with_file("source", b"new")
        .with_file("target", b"old");
    queued_stream_removal(files, &["target:s"]).await;
}

#[cfg(all(target_os = "linux", feature = "localfs"))]
#[tokio::test]
async fn queued_replacement_removes_the_old_stream_from_the_surviving_link() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    std::fs::write(root.join("source"), b"new").unwrap();
    std::fs::write(root.join("target"), b"old").unwrap();
    std::fs::hard_link(root.join("target"), root.join("keep")).unwrap();
    let local = crate::LocalFsBackend::new(root).unwrap();
    if !local.capabilities().named_streams {
        return;
    }
    queued_stream_removal(local, &["target:s", "keep:s"]).await;
    assert_eq!(std::fs::read(root.join("keep")).unwrap(), b"old");
}

async fn queued_stream_removal(backend: impl ShareBackend, old_streams: &[&str]) {
    use crate::tests::gated::{Gated, Op};
    use crate::tests::util::path;

    let files = Gated::new(backend);
    let create = files.arm_at(Op::Open, "sibling");
    let state = server_on(Share::new("home", files).public());
    let share = state.find_share("home").await.unwrap();
    let mut a = Client::new(&state).await;
    let mut b = Client::new(&state).await;
    let mut maker = Client::new(&state).await;
    make(&mut a, "source:s", b"incoming").await;
    make(&mut b, "target:s", b"outgoing").await;
    let source = a
        .open(Create::new("source").access(RW | DELETE, SHARE_ALL))
        .await;
    let stream = b
        .open(Create::new("target:s").access(RW | DELETE, SHARE_ALL))
        .await;
    assert_eq!(b.set_info(stream, DISPOSITION, vec![1]).await, 0);

    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        tokio::join!(make(&mut maker, "sibling", b"x"), async {
            create.reached().await;
            let rename = a.rename(source, "target", true);
            tokio::pin!(rename);
            // A second reader waits only once the rename has queued behind CREATE.
            tokio::select! {
                biased;
                _ = &mut rename => panic!("rename passed CREATE"),
                _ = share.files.names_lock() => panic!("rename did not queue"),
                () = std::future::ready(()) => {}
            }
            tokio::join!(b.close(stream), async {
                let to = path("target");
                while share.files.path_is_open(&to, true) {
                    tokio::task::yield_now().await;
                }
                create.release();
                assert_eq!(rename.await, ntstatus::STATUS_ACCESS_DENIED);
            });
        });
    })
    .await
    .expect("queued rename and stream removal must finish");

    let old = b.open(Create::new("target")).await;
    assert_eq!(b.read(old, 0, 3).await.unwrap(), b"old");
    b.close(old).await;
    for name in old_streams {
        assert_eq!(
            b.create(Create::new(name)).await.err(),
            Some(ntstatus::STATUS_OBJECT_NAME_NOT_FOUND)
        );
    }
    assert_eq!(a.rename(source, "target", true).await, 0);
    // The source open still requires delete sharing at the new name.
    assert_eq!(
        b.create(Create::new("target").access(READ, SHARE_READ | SHARE_WRITE))
            .await
            .err(),
        Some(ntstatus::STATUS_SHARING_VIOLATION)
    );
    let incoming = b.open(Create::new("target:s")).await;
    assert_eq!(b.read(incoming, 0, 8).await.unwrap(), b"incoming");
    b.close(incoming).await;
    a.close(source).await;
}

#[cfg(feature = "localfs")]
#[tokio::test]
async fn failed_parent_resolution_leaves_create_retryable() {
    let td = tempfile::tempdir().unwrap();
    let files = crate::tests::faulty::Faulty::new(crate::LocalFsBackend::new(td.path()).unwrap());
    files.fail_resolution(crate::SmbError::AccessDenied);
    let state = server_on(Share::new("home", files).public());
    let mut c = Client::new(&state).await;
    let create = Create::new("new").disposition(FILE_CREATE);
    assert_eq!(
        c.create(create).await.err(),
        Some(ntstatus::STATUS_ACCESS_DENIED)
    );
    assert!(!td.path().join("new").exists());
    assert_eq!(
        c.peer
            .conn
            .open_count
            .load(std::sync::atomic::Ordering::Relaxed),
        0
    );
    let id = c.open(create).await;
    c.close(id).await;
}

#[tokio::test]
async fn rollback_reserves_the_name_until_unlink_finishes() {
    use crate::tests::gated::{Gated, Op};

    let gated = Gated::new(Picky {
        inner: MemFsBackend::new(),
        mode: Arc::new(std::sync::atomic::AtomicU8::new(FAILING_NEXT_STREAM_OPEN)),
    });
    let unlink = gated.arm_at(Op::Unlink, "new");
    let state = server_on(Share::new("home", gated).public());
    let mut a = Client::new(&state).await;
    let mut b = Client::new(&state).await;
    let create = Create::new("new:s").disposition(FILE_CREATE);
    let (failed, ()) = tokio::join!(a.create(create), async {
        unlink.reached().await;
        assert_eq!(
            b.create(Create::new("new")).await.err(),
            Some(ntstatus::STATUS_DELETE_PENDING)
        );
        unlink.release();
    });
    assert_eq!(failed.err(), Some(ntstatus::STATUS_DISK_FULL));
    let retry = b.open(create).await;
    b.close(retry).await;
}

#[tokio::test]
async fn failed_stat_on_a_new_stream_base_allows_retry() {
    let files = crate::tests::faulty::Faulty::new(MemFsBackend::new());
    files.deny_stat_on_next_handle();
    let state = server_on(Share::new("home", files).public());
    let mut c = Client::new(&state).await;
    let create = Create::new("new:s").disposition(FILE_CREATE);
    assert_eq!(
        c.create(create).await.err(),
        Some(ntstatus::STATUS_ACCESS_DENIED)
    );
    let base = c.open(Create::new("new")).await;
    c.close(base).await;
    let id = c.open(create).await;
    c.close(id).await;
}

#[cfg(feature = "encryption")]
#[tokio::test]
async fn exact_encrypted_open_needs_no_listing_without_entry_ids() {
    let inner = crate::tests::faulty::Faulty::new(MemFsBackend::new());
    let build = || crate::EncryptedBackend::builder(inner.clone(), [7; 32]).build();
    let layer = build().await.unwrap();
    let state = server_on(Share::new("home", layer).public());
    let mut c = Client::new(&state).await;
    let id = c.open(Create::new("Exact").disposition(FILE_CREATE)).await;
    c.close(id).await;

    let cold = build().await.unwrap();
    let state = server_on(Share::new("home", cold).public());
    let mut c = Client::new(&state).await;
    let before = inner.list_calls();
    inner.fail_listing(1, crate::SmbError::AccessDenied);
    let id = c.open(Create::new("Exact")).await;
    c.close(id).await;
    assert_eq!(inner.list_calls(), before);
}

#[cfg(all(unix, feature = "localfs"))]
#[tokio::test]
async fn disconnected_create_rolls_back_only_its_own_link() {
    use crate::tests::gated::{Gated, Op};
    use std::fs;

    for replace in [false, true] {
        let td = tempfile::tempdir().unwrap();
        let gated = Gated::new(crate::LocalFsBackend::new(td.path()).unwrap());
        let opened = gated.arm_after(Op::Open);
        let state = server_on(Share::new("home", gated).public());
        let mut client = Client::new(&state).await;
        let conn = Arc::clone(&client.peer.conn);
        let name = "caf\u{e9}";
        let path = td.path().join(name);
        let sibling = td.path().join("sibling");
        let create = Create::new(name).disposition(FILE_CREATE);
        let (result, ()) = tokio::join!(client.create(create), async {
            opened.reached().await;
            fs::hard_link(&path, &sibling).unwrap();
            if replace {
                let replacement = td.path().join("replacement");
                fs::write(&replacement, b"host data").unwrap();
                fs::rename(replacement, &path).unwrap();
            }
            assert!(conn.close_tree(1, 1).await);
            opened.release();
        });
        assert_eq!(result.err(), Some(ntstatus::STATUS_NETWORK_NAME_DELETED));
        assert!(fs::read(sibling).unwrap().is_empty());
        if replace {
            assert_eq!(fs::read(path).unwrap(), b"host data");
        } else {
            assert!(!path.try_exists().unwrap());
        }
    }
}

#[cfg(all(unix, feature = "localfs"))]
#[tokio::test]
async fn failed_creator_stat_preserves_a_host_replacement() {
    use crate::tests::gated::{Gated, Op};

    let td = tempfile::tempdir().unwrap();
    let files = crate::tests::faulty::Faulty::new(crate::LocalFsBackend::new(td.path()).unwrap());
    files.deny_stat_on_next_handle();
    let gated = Gated::new(files);
    let stat = gated.arm_at(Op::Stat, "new");
    let state = server_on(Share::new("home", gated).public());
    let mut c = Client::new(&state).await;
    let create = Create::new("new").disposition(FILE_CREATE);
    let path = td.path().join("new");
    let replacement = td.path().join("replacement");
    std::fs::write(&replacement, b"host data").unwrap();
    let (failed, ()) = tokio::join!(c.create(create), async {
        stat.reached().await;
        std::fs::rename(replacement, &path).unwrap();
        stat.release();
    });
    assert_eq!(failed.err(), Some(ntstatus::STATUS_ACCESS_DENIED));
    assert_eq!(std::fs::read(path).unwrap(), b"host data");
}

#[cfg(all(unix, feature = "localfs"))]
#[tokio::test]
async fn pending_alias_takes_precedence_over_a_create_collision() {
    let td = tempfile::tempdir().unwrap();
    std::fs::create_dir(td.path().join("dir")).unwrap();
    std::fs::write(td.path().join("dir/f"), b"old").unwrap();
    std::os::unix::fs::symlink("dir", td.path().join("link")).unwrap();
    let files = crate::LocalFsBackend::new(td.path()).unwrap();
    let state = server_on(Share::new("home", files).public());
    let mut c = Client::new(&state).await;
    let f = c
        .open(Create::new("link\\f").access(RW | DELETE, SHARE_ALL))
        .await;
    assert_eq!(c.set_info(f, DISPOSITION, vec![1]).await, 0);
    assert_eq!(
        c.create(Create::new("dir\\f").disposition(FILE_CREATE))
            .await
            .err(),
        Some(ntstatus::STATUS_DELETE_PENDING)
    );
    c.close(f).await;
}

#[cfg(all(target_os = "linux", feature = "localfs"))]
#[tokio::test]
async fn a_pending_link_refuses_stream_creation_through_a_parent_alias() {
    let td = tempfile::tempdir().unwrap();
    std::fs::create_dir(td.path().join("dir")).unwrap();
    std::fs::write(td.path().join("dir/f"), b"old").unwrap();
    std::os::unix::fs::symlink("dir", td.path().join("link")).unwrap();
    let files = crate::LocalFsBackend::new(td.path()).unwrap();
    if !files.capabilities().named_streams {
        return;
    }
    let state = server_on(Share::new("home", files).public());
    let mut c = Client::new(&state).await;
    let f = c
        .open(Create::new("dir\\f").access(RW | DELETE, SHARE_ALL))
        .await;
    assert_eq!(c.set_info(f, DISPOSITION, vec![1]).await, 0);
    assert_eq!(
        c.create(Create::new("link\\f:new").disposition(FILE_CREATE))
            .await
            .err(),
        Some(ntstatus::STATUS_DELETE_PENDING)
    );
    assert_eq!(c.set_info(f, DISPOSITION, vec![0]).await, 0);
    assert_eq!(
        c.create(Create::new("dir\\f:new")).await.err(),
        Some(ntstatus::STATUS_OBJECT_NAME_NOT_FOUND)
    );
    c.close(f).await;
}

#[cfg(all(unix, feature = "localfs", feature = "encryption"))]
#[tokio::test]
async fn a_closing_encrypted_alias_survives_the_target_lookup() {
    use crate::tests::faulty::Faulty;
    use crate::tests::gated::{Gated, Op};

    let td = tempfile::tempdir().unwrap();
    let inner = Gated::new(crate::LocalFsBackend::new(td.path()).unwrap());
    let unlink = inner.arm_at(Op::Unlink, "dir\\target");
    let encrypted = crate::EncryptedBackend::builder(inner, [7; 32])
        .encrypt_names(false)
        .build()
        .await
        .unwrap();
    std::fs::create_dir(td.path().join("dir")).unwrap();
    std::os::unix::fs::symlink("dir", td.path().join("link")).unwrap();
    let layer = Gated::new(encrypted);
    let files = Faulty::new(layer.clone());
    let state = server_on(Share::new("home", files.clone()).public());
    let mut a = Client::new(&state).await;
    let mut b = Client::new(&state).await;
    let create = |name| {
        Create::new(name)
            .access(RW | DELETE, SHARE_ALL)
            .disposition(FILE_CREATE)
    };
    let source = a.open(create("source")).await;
    let target = b.open(create("dir\\target")).await;
    assert_eq!(b.set_info(target, DISPOSITION, vec![1]).await, 0);
    let probe = layer.arm_at(Op::Resolve, "link\\target");
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        tokio::join!(
            async {
                b.close(target).await;
                probe.release();
            },
            async {
                unlink.reached().await;
                assert_eq!(
                    a.rename(source, "dir\\target", true).await,
                    ntstatus::STATUS_DELETE_PENDING
                );
                assert_eq!(
                    a.rename(source, "link\\target", true).await,
                    ntstatus::STATUS_DELETE_PENDING
                );
            },
            async {
                probe.reached().await;
                unlink.release();
            }
        );
    })
    .await
    .expect("rename must remember the completed unlink");
    assert_eq!(files.renames(), 0);
    assert_eq!(a.rename(source, "link\\target", true).await, 0);
    a.close(source).await;
}

#[tokio::test]
async fn replacement_is_denied_while_stream_removal_holds_the_rename_lock() {
    use crate::tests::gated::{Gated, Op};

    let files = Gated::new(MemFsBackend::new().with_file("source", b"new"));
    let removal = files.arm_at(Op::RemoveStream, "target");
    let state = server_on(Share::new("home", files).public());
    let mut a = Client::new(&state).await;
    let mut b = Client::new(&state).await;
    let source = a
        .open(Create::new("source").access(DELETE, SHARE_ALL))
        .await;
    let stream = b
        .open(
            Create::new("target:s")
                .access(RW | DELETE, SHARE_ALL)
                .disposition(FILE_CREATE)
                .options(FILE_DELETE_ON_CLOSE),
        )
        .await;
    tokio::join!(b.close(stream), async {
        removal.reached().await;
        let status = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            a.rename(source, "target", true),
        )
        .await
        .expect("rename must return while remove_stream is blocked");
        assert_eq!(status, ntstatus::STATUS_ACCESS_DENIED);
        removal.release();
    });
    assert_eq!(a.rename(source, "target", true).await, 0);
    a.close(source).await;
}

#[cfg(all(target_os = "linux", feature = "localfs"))]
#[tokio::test]
async fn closing_a_stream_removes_it_through_the_surviving_hard_link() {
    use crate::tests::gated::{Gated, Op};
    use crate::tests::util::path;

    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    std::fs::write(root.join("a"), b"data").unwrap();
    std::fs::hard_link(root.join("a"), root.join("b")).unwrap();
    let local = crate::LocalFsBackend::new(root).unwrap();
    if !local.capabilities().named_streams {
        return;
    }
    let files = Gated::new(local);
    let unlink = files.arm_at(Op::Unlink, "a");
    let state = server_on(Share::new("home", files).public());
    let share = state.find_share("home").await.unwrap();
    let mut a = Client::new(&state).await;
    let mut b = Client::new(&state).await;
    let link = a
        .open(Create::new("a").access(DELETE | READ, SHARE_ALL))
        .await;
    let stream = b
        .open(
            Create::new("b:s")
                .access(DELETE | RW, SHARE_ALL)
                .disposition(FILE_CREATE),
        )
        .await;
    assert_eq!(b.write(stream, 0, b"stream").await, 0);
    assert_eq!(a.set_info(link, DISPOSITION, vec![1]).await, 0);
    assert_eq!(b.set_info(stream, DISPOSITION, vec![1]).await, 0);

    tokio::join!(a.close(link), async {
        unlink.reached().await;
        let base = path("b");
        assert!(share.files.path_is_open(&base, true));
        tokio::join!(b.close(stream), async {
            while share.files.path_is_open(&base, true) {
                tokio::task::yield_now().await;
            }
            unlink.release();
        });
    });
    assert!(!root.join("a").exists());
    assert_eq!(std::fs::read(root.join("b")).unwrap(), b"data");
    assert_eq!(
        b.create(Create::new("b:s")).await.err(),
        Some(ntstatus::STATUS_OBJECT_NAME_NOT_FOUND)
    );
}

#[tokio::test]
async fn a_file_keeps_its_streams_pending_removal_through_a_rename() {
    let files = MemFsBackend::new();
    let state = server(&files).await;
    let mut a = Client::new(&state).await;
    let mut b = Client::new(&state).await;
    make(&mut a, "f.txt:s", b"sdata").await;
    make(&mut a, "f.txt:t", b"x").await;

    let s = a
        .open(Create::new("f.txt:s").access(READ | DELETE, SHARE_ALL))
        .await;
    assert_eq!(a.set_info(s, DISPOSITION, vec![1]).await, 0);
    let renamer = b
        .open(Create::new("f.txt").access(READ | DELETE, SHARE_ALL))
        .await;
    assert_eq!(b.rename(renamer, "g.txt", false).await, 0);
    b.close(renamer).await;
    a.close(s).await;
    assert_eq!(files.stream_names("g.txt"), ["t"]);

    // A file deleted while a stream of it is open goes with its streams
    // once that closes, under the name a rename gave it.
    let t = a.open(Create::new("g.txt:t").access(READ, SHARE_ALL)).await;
    let deleter = b
        .open(Create::new("g.txt").access(READ | DELETE, SHARE_ALL))
        .await;
    assert_eq!(b.set_info(deleter, DISPOSITION, vec![1]).await, 0);
    b.close(deleter).await;
    assert_eq!(
        a.create(Create::new("g.txt:t")).await.err(),
        Some(ntstatus::STATUS_DELETE_PENDING)
    );
    a.close(t).await;
    assert_eq!(files.contents("g.txt"), None);
    assert!(files.stream_names("g.txt").is_empty());
}

#[tokio::test]
async fn a_file_with_a_stream_open_is_not_replaced() {
    let files = MemFsBackend::new();
    let state = server(&files).await;
    let mut a = Client::new(&state).await;
    let mut b = Client::new(&state).await;
    make(&mut a, "f.txt:s", b"mine").await;
    make(&mut a, "h.txt:old", b"theirs").await;

    let held = b
        .open(Create::new("h.txt:old").access(READ, SHARE_ALL))
        .await;
    let renamer = a
        .open(Create::new("f.txt").access(READ | DELETE, SHARE_ALL))
        .await;
    assert_eq!(
        a.rename(renamer, "h.txt", true).await,
        ntstatus::STATUS_ACCESS_DENIED
    );
    b.close(held).await;
    assert_eq!(a.rename(renamer, "h.txt", true).await, 0);
    a.close(renamer).await;
    assert_eq!(files.stream_names("h.txt"), ["s"]);
    assert_eq!(files.contents("f.txt"), None);
}

const ADDED: u32 = 1;
const REMOVED: u32 = 2;
const MODIFIED: u32 = 3;
const ADDED_STREAM: u32 = 6;
const REMOVED_STREAM: u32 = 7;
const MODIFIED_STREAM: u32 = 8;

/// (action, name) for each of `events`.
fn heard(events: &[(u32, &str)]) -> Vec<(u32, String)> {
    events.iter().map(|&(a, n)| (a, n.to_string())).collect()
}

/// The directory `name` opened by `c` to watch.
async fn watched(c: &mut Client, name: &str) -> FileId {
    c.open(
        Create::new(name)
            .access(READ, SHARE_ALL)
            .options(FILE_DIRECTORY_FILE),
    )
    .await
}

#[tokio::test]
async fn stream_changes_name_the_stream_after_its_file() {
    let files = MemFsBackend::new();
    let state = server(&files).await;
    let mut watcher = Client::new(&state).await;
    let mut a = Client::new(&state).await;
    make(&mut a, "f.txt:s", b"abc").await;
    let root = watched(&mut watcher, "").await;

    // A new stream, then a write through an open of it, at close.
    let w = watcher.watch(root, 0xFFF).await;
    let t = a
        .open(Create::new("f.txt:t").disposition(FILE_CREATE))
        .await;
    a.close(t).await;
    assert_eq!(watcher.events(w).await, heard(&[(ADDED_STREAM, "f.txt:t")]));
    let w = watcher.watch(root, 0xFFF).await;
    let s = a.open(Create::new("f.txt:s")).await;
    assert_eq!(a.write(s, 0, b"abcdef").await, 0);
    a.close(s).await;
    let written = heard(&[(MODIFIED, "f.txt"), (MODIFIED_STREAM, "f.txt:s")]);
    assert_eq!(watcher.events(w).await, written);

    // An overwrite and a resize report as they happen and at close.
    for resize in [false, true] {
        let w = watcher.watch(root, 0xFFF).await;
        let s = if resize {
            let s = a.open(Create::new("f.txt:s")).await;
            assert_eq!(
                a.set_info(s, END_OF_FILE, vec![2, 0, 0, 0, 0, 0, 0, 0])
                    .await,
                0
            );
            s
        } else {
            a.open(Create::new("f.txt:s").disposition(FILE_OVERWRITE_IF))
                .await
        };
        assert_eq!(watcher.events(w).await, written, "resize {resize}");
        let w = watcher.watch(root, 0xFFF).await;
        a.close(s).await;
        let closed = heard(&[(MODIFIED_STREAM, "f.txt:s")]);
        assert_eq!(watcher.events(w).await, closed, "resize {resize}");
    }

    // A rename reports both names and the file.
    let w = watcher.watch(root, 0xFFF).await;
    let s = a
        .open(Create::new("f.txt:s").access(RW | DELETE, SHARE_ALL))
        .await;
    assert_eq!(a.rename(s, ":u", false).await, 0);
    let renamed = heard(&[
        (MODIFIED_STREAM, "f.txt:s"),
        (MODIFIED, "f.txt"),
        (MODIFIED_STREAM, "f.txt:u"),
    ]);
    assert_eq!(watcher.events(w).await, renamed);

    // A deletion is a change of the stream: as it is marked, or at the
    // close that deletes it.
    let w = watcher.watch(root, 0xFFF).await;
    assert_eq!(a.set_info(s, DISPOSITION, vec![1]).await, 0);
    assert_eq!(
        watcher.events(w).await,
        heard(&[(MODIFIED_STREAM, "f.txt:u")])
    );
    let w = watcher.watch(root, 0xFFF).await;
    assert_eq!(a.set_info(s, DISPOSITION, vec![1]).await, 0, "marked again");
    let marker = a.open(Create::new("m.txt").disposition(FILE_CREATE)).await;
    a.close(marker).await;
    assert_eq!(watcher.events(w).await, heard(&[(ADDED, "m.txt")]));
    let w = watcher.watch(root, 0xFFF).await;
    a.close(s).await;
    let t = a
        .open(
            Create::new("f.txt:t")
                .access(READ | DELETE, SHARE_ALL)
                .options(FILE_DELETE_ON_CLOSE),
        )
        .await;
    a.close(t).await;
    assert_eq!(
        watcher.events(w).await,
        heard(&[(MODIFIED_STREAM, "f.txt:t")])
    );
    assert!(files.stream_names("f.txt").is_empty());

    // A stream that comes with its file, and one of a directory.
    let w = watcher.watch(root, 0xFFF).await;
    let n = a
        .open(Create::new("n.txt:s").disposition(FILE_OPEN_IF))
        .await;
    let added = heard(&[(ADDED, "n.txt"), (ADDED_STREAM, "n.txt:s")]);
    assert_eq!(watcher.events(w).await, added);
    let w = watcher.watch(root, 0xFFF).await;
    assert_eq!(a.write(n, 0, b"x").await, 0);
    a.close(n).await;
    let written = heard(&[(MODIFIED, "n.txt"), (MODIFIED_STREAM, "n.txt:s")]);
    assert_eq!(watcher.events(w).await, written);
    let w = watcher.watch(root, 0xFFF).await;
    let ds = a.open(Create::new("d:ds").disposition(FILE_CREATE)).await;
    a.close(ds).await;
    let first = heard(&[(MODIFIED, "d"), (ADDED_STREAM, "d:ds")]);
    assert_eq!(watcher.events(w).await, first);
    let w = watcher.watch(root, 0xFFF).await;
    let ds = a.open(Create::new("d:ds2").disposition(FILE_CREATE)).await;
    a.close(ds).await;
    assert_eq!(watcher.events(w).await, heard(&[(ADDED_STREAM, "d:ds2")]));

    // An overwrite of the file removes its streams; a deletion of the file
    // reports the file alone. A new watch leaves out the changes made to
    // set them up.
    make(&mut a, "n.txt:t", b"y").await;
    let root = watched(&mut watcher, "").await;
    let w = watcher.watch(root, 0xFFF).await;
    let n = a
        .open(Create::new("n.txt").disposition(FILE_OVERWRITE_IF))
        .await;
    let overwritten = heard(&[
        (REMOVED_STREAM, "n.txt:s"),
        (REMOVED_STREAM, "n.txt:t"),
        (MODIFIED, "n.txt"),
    ]);
    assert_eq!(watcher.events(w).await, overwritten);
    a.close(n).await;
    make(&mut a, "n.txt:s", b"z").await;
    let root = watched(&mut watcher, "").await;
    let w = watcher.watch(root, 0xFFF).await;
    let n = a
        .open(
            Create::new("n.txt")
                .access(READ | DELETE, SHARE_ALL)
                .options(FILE_DELETE_ON_CLOSE),
        )
        .await;
    a.close(n).await;
    assert_eq!(watcher.events(w).await, heard(&[(REMOVED, "n.txt")]));
}

#[tokio::test]
async fn stream_resizes_drops_and_overwrites_report_once() {
    let files = MemFsBackend::new();
    let state = server(&files).await;
    let mut watcher = Client::new(&state).await;
    let mut a = Client::new(&state).await;
    let mut b = Client::new(&state).await;
    make(&mut a, "d\\g.txt", b"").await;
    make(&mut a, "f.txt:s", b"abcdef").await;

    // A resize with no watch on the share yet reports the stream at close.
    let s = a.open(Create::new("f.txt:s")).await;
    assert_eq!(
        a.set_info(s, END_OF_FILE, vec![4, 0, 0, 0, 0, 0, 0, 0])
            .await,
        0
    );
    let root = watched(&mut watcher, "").await;
    let w = watcher.watch(root, 0xFFF).await;
    a.close(s).await;
    assert_eq!(
        watcher.events(w).await,
        heard(&[(MODIFIED_STREAM, "f.txt:s")])
    );

    // An allocation below the size resizes the stream.
    let s = a.open(Create::new("f.txt:s")).await;
    let w = watcher.watch(root, 0xFFF).await;
    assert_eq!(
        a.set_info(s, ALLOCATION, vec![2, 0, 0, 0, 0, 0, 0, 0])
            .await,
        0
    );
    let resized = heard(&[(MODIFIED, "f.txt"), (MODIFIED_STREAM, "f.txt:s")]);
    assert_eq!(watcher.events(w).await, resized);
    let w = watcher.watch(root, 0xFFF).await;
    a.close(s).await;
    assert_eq!(
        watcher.events(w).await,
        heard(&[(MODIFIED_STREAM, "f.txt:s")])
    );

    // The close of an open whose connection ends reports its write.
    let mut c = Client::new(&state).await;
    let s = c.open(Create::new("f.txt:s")).await;
    assert_eq!(c.write(s, 0, b"x").await, 0);
    let w = watcher.watch(root, 0xFFF).await;
    c.peer.drop_connection(&state).await;
    assert_eq!(watcher.events(w).await, resized);

    // A watch of the tree names the stream under its directory.
    let tree = watched(&mut watcher, "").await;
    let w = watcher
        .watch_with(tree, 0xFFF, ChangeNotifyRequest::FLAG_WATCH_TREE)
        .await;
    let g = a
        .open(Create::new("d\\g.txt:s").disposition(FILE_CREATE))
        .await;
    a.close(g).await;
    assert_eq!(
        watcher.events(w).await,
        heard(&[(ADDED_STREAM, "d\\g.txt:s")])
    );

    // An overwrite of a file whose stream is open elsewhere removes it
    // too, and a later overwrite does not report it again.
    make(&mut a, "n.txt:s", b"1").await;
    make(&mut a, "n.txt:t", b"2").await;
    let held = b.open(Create::new("n.txt:s").access(READ, SHARE_ALL)).await;
    let root = watched(&mut watcher, "").await;
    let w = watcher.watch(root, 0xFFF).await;
    let n = a
        .open(Create::new("n.txt").disposition(FILE_OVERWRITE_IF))
        .await;
    let overwritten = heard(&[
        (REMOVED_STREAM, "n.txt:s"),
        (REMOVED_STREAM, "n.txt:t"),
        (MODIFIED, "n.txt"),
    ]);
    assert_eq!(watcher.events(w).await, overwritten);
    a.close(n).await;
    make(&mut a, "n.txt:u", b"3").await;
    let root = watched(&mut watcher, "").await;
    let w = watcher.watch(root, 0xFFF).await;
    let n = a
        .open(Create::new("n.txt").disposition(FILE_OVERWRITE_IF))
        .await;
    let again = heard(&[(REMOVED_STREAM, "n.txt:u"), (MODIFIED, "n.txt")]);
    assert_eq!(watcher.events(w).await, again);
    a.close(n).await;
    b.close(held).await;
    assert!(files.stream_names("n.txt").is_empty());
}

#[tokio::test]
async fn stream_changes_match_the_stream_filters() {
    let files = MemFsBackend::new();
    let state = server(&files).await;
    let mut a = Client::new(&state).await;
    make(&mut a, "d\\f.txt", b"").await;
    let cases = [
        (0x200, ADDED_STREAM, true),
        (0x400, MODIFIED_STREAM, true),
        (0x800, MODIFIED_STREAM, true),
        (0x10, MODIFIED, false),
    ];
    for (n, (filter, action, on_stream)) in cases.into_iter().enumerate() {
        let mut watcher = Client::new(&state).await;
        let d = watched(&mut watcher, "d").await;
        let w = watcher.watch(d, filter).await;
        let stream = format!("f.txt:s{n}");
        let s = a
            .open(Create::new(&format!("d\\{stream}")).disposition(FILE_CREATE))
            .await;
        assert_eq!(a.write(s, 0, b"x").await, 0);
        a.close(s).await;
        let name = if on_stream {
            stream
        } else {
            "f.txt".to_string()
        };
        assert_eq!(watcher.events(w).await, [(action, name)], "{filter:#x}");
    }
}

#[tokio::test]
async fn stream_changes_report_their_file_or_directory_under_both_times() {
    const LAST_WRITE: u32 = 0x10;
    const LAST_ACCESS: u32 = 0x20;
    let files = MemFsBackend::new();
    let state = server(&files).await;
    let mut a = Client::new(&state).await;
    make(&mut a, "d\\f.txt", b"").await;
    let sub = a
        .open(
            Create::new("d\\sub")
                .access(READ, SHARE_ALL)
                .disposition(FILE_CREATE)
                .options(FILE_DIRECTORY_FILE),
        )
        .await;
    a.close(sub).await;
    for base in ["f.txt", "sub"] {
        let stream = format!("d\\{base}:s");
        let modified = heard(&[(MODIFIED, base)]);
        for filter in [LAST_WRITE, LAST_ACCESS] {
            make(&mut a, &stream, b"x").await;
            let mut watcher = Client::new(&state).await;
            let d = watched(&mut watcher, "d").await;

            // stream_changes_match_the_stream_filters covers a write to a
            // file's stream under LAST_WRITE.
            if base != "f.txt" || filter != LAST_WRITE {
                let w = watcher.watch(d, filter).await;
                let s = a.open(Create::new(&stream)).await;
                assert_eq!(a.write(s, 0, b"data").await, 0);
                a.close(s).await;
                let heard = watcher.events(w).await;
                assert_eq!(heard, modified, "write {base} {filter:#x}");
            }

            if filter == LAST_ACCESS {
                let w = watcher.watch(d, filter).await;
                let s = a.open(Create::new(&stream)).await;
                let size = 2u64.to_le_bytes().to_vec();
                assert_eq!(a.set_info(s, END_OF_FILE, size).await, 0);
                let heard = watcher.events(w).await;
                assert_eq!(heard, modified, "resize {base} {filter:#x}");
                a.close(s).await;
            }

            let w = watcher.watch(d, filter).await;
            let s = a
                .open(Create::new(&stream).disposition(FILE_OVERWRITE_IF))
                .await;
            let heard = watcher.events(w).await;
            assert_eq!(heard, modified, "overwrite {base} {filter:#x}");
            a.close(s).await;

            let w = watcher.watch(d, filter).await;
            let s = a
                .open(Create::new(&stream).access(RW | DELETE, SHARE_ALL))
                .await;
            assert_eq!(a.rename(s, ":t", true).await, 0);
            let heard = watcher.events(w).await;
            assert_eq!(heard, modified, "rename {base} {filter:#x}");
            a.close(s).await;
            let t = a
                .open(
                    Create::new(&format!("d\\{base}:t"))
                        .access(DELETE, SHARE_ALL)
                        .options(FILE_DELETE_ON_CLOSE),
                )
                .await;
            a.close(t).await;
        }
    }
}

#[tokio::test]
async fn changes_to_streams_named_with_a_quote_go_unreported() {
    let files = MemFsBackend::new();
    let state = server(&files).await;
    let mut watcher = Client::new(&state).await;
    let mut a = Client::new(&state).await;
    let root = watched(&mut watcher, "").await;
    let w = watcher.watch(root, 0xFFF).await;
    let q = a
        .open(Create::new("f.txt:q\"x").disposition(FILE_CREATE))
        .await;
    assert_eq!(a.write(q, 0, b"x").await, 0);
    a.close(q).await;
    assert_eq!(watcher.events(w).await, heard(&[(MODIFIED, "f.txt")]));
}

#[tokio::test]
async fn data_moved_between_streams_reports_where_it_went() {
    let files = MemFsBackend::new();
    let state = server(&files).await;
    let mut watcher = Client::new(&state).await;
    let mut a = Client::new(&state).await;
    let root = watched(&mut watcher, "").await;

    // Written to the file, then moved into a stream: both at close.
    let f = a
        .open(Create::new("f.txt").access(RW | DELETE, SHARE_ALL))
        .await;
    assert_eq!(a.write(f, 0, b"BASE").await, 0);
    let w = watcher.watch(root, 0xFFF).await;
    assert_eq!(a.rename(f, ":m", false).await, 0);
    a.close(f).await;
    let moved = heard(&[(MODIFIED, "f.txt"), (MODIFIED_STREAM, "f.txt:m")]);
    assert_eq!(watcher.events(w).await, moved);

    // Moved back: the stream as it moves, the file at close.
    let m = a
        .open(Create::new("f.txt:m").access(RW | DELETE, SHARE_ALL))
        .await;
    let w = watcher.watch(root, 0xFFF).await;
    assert_eq!(a.rename(m, "::$DATA", true).await, 0);
    assert_eq!(
        watcher.events(w).await,
        heard(&[(MODIFIED_STREAM, "f.txt:m")])
    );
    let w = watcher.watch(root, 0xFFF).await;
    a.close(m).await;
    assert_eq!(watcher.events(w).await, heard(&[(MODIFIED, "f.txt")]));
    assert_eq!(files.contents("f.txt"), Some(b"BASE".to_vec()));
}

#[tokio::test]
async fn a_stream_that_fails_to_open_takes_its_new_file_back() {
    let files = MemFsBackend::new();
    let state = server_on(Share::new("home", Unfinished(files.clone())).public());
    let mut watcher = Client::new(&state).await;
    let mut a = Client::new(&state).await;
    let root = watcher
        .open(
            Create::new("")
                .access(READ, SHARE_ALL)
                .options(FILE_DIRECTORY_FILE),
        )
        .await;
    let watch = watcher.watch(root, 0x1).await;
    let create = Create::new("new.txt:s").disposition(FILE_OPEN_IF);
    assert_eq!(
        a.create(create).await.err(),
        Some(ntstatus::STATUS_ACCESS_DENIED)
    );
    assert_eq!(files.contents("new.txt"), None);
    make(&mut a, "marker.txt", b"").await;
    assert_eq!(watcher.changes(watch).await, ["marker.txt"]);
}

#[tokio::test]
async fn byte_range_locks_apply_per_stream() {
    let files = MemFsBackend::new();
    let state = server(&files).await;
    let mut a = Client::new(&state).await;
    let mut b = Client::new(&state).await;
    make(&mut a, "f.txt:s", b"0123456789").await;

    let base = a.open(Create::new("f.txt")).await;
    let stream = b.open(Create::new("f.txt:s")).await;
    assert_eq!(a.lock(base, 0, 10).await, 0);
    assert_eq!(b.lock(stream, 0, 10).await, 0);
    assert_eq!(b.write(stream, 0, b"ab").await, 0, "the stream's own lock");
    let other = a.open(Create::new("f.txt:s")).await;
    assert_eq!(
        a.lock(other, 0, 10).await,
        ntstatus::STATUS_LOCK_NOT_GRANTED
    );
    assert_eq!(
        a.read(other, 0, 4).await,
        Err(ntstatus::STATUS_FILE_LOCK_CONFLICT)
    );
    let base2 = b.open(Create::new("f.txt")).await;
    assert_eq!(
        b.read(base2, 0, 4).await,
        Err(ntstatus::STATUS_FILE_LOCK_CONFLICT)
    );
    a.close(base).await;
    assert_eq!(b.read(base2, 0, 4).await.unwrap(), b"data");
}

#[tokio::test]
async fn the_stream_list_names_every_stream_of_the_file() {
    let files = MemFsBackend::new();
    let state = server(&files).await;
    let mut a = Client::new(&state).await;
    make(&mut a, "f.txt:s", b"abc").await;
    make(&mut a, "f.txt:Zone.Identifier", b"").await;
    make(&mut a, "d:ds", b"12345").await;

    let expected = [
        entry("::$DATA", 4),
        entry(":s:$DATA", 3),
        entry(":Zone.Identifier:$DATA", 0),
    ];
    let base = a.open(Create::new("f.txt")).await;
    assert_eq!(a.streams(base).await, expected);
    let s = a.open(Create::new("f.txt:zone.identifier")).await;
    assert_eq!(a.streams(s).await, expected, "from a stream open");
    let d = a
        .open(
            Create::new("d")
                .options(FILE_DIRECTORY_FILE)
                .access(READ, SHARE_ALL),
        )
        .await;
    assert_eq!(a.streams(d).await, [entry(":ds:$DATA", 5)]);
    let dir_stream = a.open(Create::new("d:ds")).await;
    assert_eq!(a.streams(dir_stream).await, [entry(":ds:$DATA", 5)]);
    let root = a
        .open(
            Create::new("")
                .options(FILE_DIRECTORY_FILE)
                .access(READ, SHARE_ALL),
        )
        .await;
    assert!(a.streams(root).await.is_empty(), "no streams, no default");

    // Whole entries only: 38 and 40 bytes, the first padded to 40.
    for (len, count) in [(37, 0), (38, 1), (79, 1), (80, 2)] {
        let (status, buffer) = a.query(base, 1, STREAMS, len).await;
        assert_eq!(status, ntstatus::STATUS_BUFFER_OVERFLOW, "{len}");
        assert_eq!(stream_entries(&buffer), expected[..count], "{len}");
    }
    let (status, buffer) = a.query(base, 1, STREAMS, 24).await;
    assert_eq!(
        (status, buffer.len()),
        (ntstatus::STATUS_BUFFER_OVERFLOW, 0)
    );
}

async fn fs_attributes(c: &mut Client) -> u32 {
    let root = c
        .open(
            Create::new("")
                .options(FILE_DIRECTORY_FILE)
                .access(READ, SHARE_ALL),
        )
        .await;
    let (status, buffer) = c.query(root, 2, FS_ATTRIBUTE, 1024).await;
    assert_eq!(status, 0);
    c.close(root).await;
    u32_at(&buffer, 0)
}

#[tokio::test]
async fn the_volume_reports_named_streams_only_when_the_share_serves_them() {
    let files = MemFsBackend::new();
    let state = server(&files).await;
    let mut c = Client::new(&state).await;
    assert_eq!(
        fs_attributes(&mut c).await & FILE_NAMED_STREAMS,
        FILE_NAMED_STREAMS
    );

    for share in [
        Share::new(
            "home",
            MemFsBackend::new()
                .with_file("f.txt", b"data")
                .without_streams(),
        ),
        Share::new("home", MemFsBackend::new().with_file("f.txt", b"data")).named_streams(false),
    ] {
        let state = server_on(share.public());
        let mut c = Client::new(&state).await;
        // FILE_SUPPORTS_EXTENDED_ATTRIBUTES aside.
        assert_eq!(fs_attributes(&mut c).await & !0x0080_0000, 0x6);
        for name in [
            "f.txt:s",
            "f.txt:s:$DATA",
            "new.txt:s",
            "f.txt:s:$INDEX_ALLOCATION",
        ] {
            let create = Create::new(name).disposition(FILE_OPEN_IF);
            assert_eq!(
                c.create(create).await.err(),
                Some(ntstatus::STATUS_OBJECT_NAME_INVALID),
                "{name}"
            );
        }
        let f = c.open(Create::new("f.txt::$DATA")).await;
        assert_eq!(c.streams(f).await, [entry("::$DATA", 4)]);
        c.close(f).await;
    }
}

/// A backend that claims named streams and leaves every stream method at
/// its default.
struct Unfinished(MemFsBackend);

#[async_trait]
impl ShareBackend for Unfinished {
    async fn open(
        &self,
        path: &SmbPath,
        opts: OpenOptions,
    ) -> SmbResult<(Box<dyn Handle>, OpenAction)> {
        self.open_with_mode(path, opts, false).await
    }

    #[doc(hidden)]
    async fn open_with_mode(
        &self,
        path: &SmbPath,
        opts: OpenOptions,
        metadata_only: bool,
    ) -> SmbResult<(Box<dyn Handle>, OpenAction)> {
        self.0.open_with_mode(path, opts, metadata_only).await
    }

    async fn can_delete(&self, path: &SmbPath) -> SmbResult<()> {
        self.0.can_delete(path).await
    }

    async fn unlink(&self, path: &SmbPath) -> SmbResult<()> {
        self.0.unlink(path).await
    }

    async fn rename(&self, from: &SmbPath, to: &SmbPath, replace: bool) -> SmbResult<()> {
        self.0.rename(from, to, replace).await
    }

    #[doc(hidden)]
    async fn rename_open_entry(
        &self,
        from: &SmbPath,
        to: &SmbPath,
        replace: bool,
        expected_source_index: u64,
    ) -> SmbResult<crate::RenameOutcome> {
        self.0
            .rename_open_entry(from, to, replace, expected_source_index)
            .await
    }

    fn capabilities(&self) -> BackendCapabilities {
        self.0.capabilities()
    }
}

/// A backend that stores named streams and leaves their rename at its
/// default.
struct Unrenamed(MemFsBackend);

#[async_trait]
impl ShareBackend for Unrenamed {
    async fn open(
        &self,
        path: &SmbPath,
        opts: OpenOptions,
    ) -> SmbResult<(Box<dyn Handle>, OpenAction)> {
        self.open_with_mode(path, opts, false).await
    }

    #[doc(hidden)]
    async fn open_with_mode(
        &self,
        path: &SmbPath,
        opts: OpenOptions,
        metadata_only: bool,
    ) -> SmbResult<(Box<dyn Handle>, OpenAction)> {
        self.0.open_with_mode(path, opts, metadata_only).await
    }

    async fn can_delete(&self, path: &SmbPath) -> SmbResult<()> {
        self.0.can_delete(path).await
    }

    async fn unlink(&self, path: &SmbPath) -> SmbResult<()> {
        self.0.unlink(path).await
    }

    async fn rename(&self, from: &SmbPath, to: &SmbPath, replace: bool) -> SmbResult<()> {
        self.0.rename(from, to, replace).await
    }

    #[doc(hidden)]
    async fn rename_open_entry(
        &self,
        from: &SmbPath,
        to: &SmbPath,
        replace: bool,
        expected_source_index: u64,
    ) -> SmbResult<crate::RenameOutcome> {
        self.0
            .rename_open_entry(from, to, replace, expected_source_index)
            .await
    }

    fn capabilities(&self) -> BackendCapabilities {
        self.0.capabilities()
    }

    async fn open_stream(
        &self,
        file: Box<dyn Handle>,
        path: &SmbPath,
        stream: &StreamName,
        opts: OpenOptions,
    ) -> SmbResult<(Box<dyn Handle>, OpenAction)> {
        self.0.open_stream(file, path, stream, opts).await
    }
}

#[tokio::test]
async fn stream_requests_never_answer_not_supported() {
    let files = MemFsBackend::new();
    let state = server(&files).await;
    let mut a = Client::new(&state).await;
    make(&mut a, "f.txt:s", b"abc").await;
    let s = a
        .open(Create::new("f.txt:s").access(RW | 0x100, SHARE_ALL))
        .await;
    let mut hidden = vec![0; 40];
    hidden[32] = 0x2;
    assert_eq!(
        a.set_info(s, BASIC, hidden.clone()).await,
        ntstatus::STATUS_ACCESS_DENIED
    );
    let base = a
        .open(Create::new("f.txt").access(RW | 0x100, SHARE_ALL))
        .await;
    assert_eq!(
        a.set_info(base, BASIC, hidden).await,
        ntstatus::STATUS_NOT_SUPPORTED,
        "an open of the file answers STATUS_NOT_SUPPORTED"
    );
    const POSITION: u8 = 0x0E;
    const NAME: u8 = 0x09;
    assert_eq!(
        a.set_info(s, POSITION, vec![0; 8]).await,
        ntstatus::STATUS_INVALID_PARAMETER
    );
    assert_eq!(
        a.query(s, 1, NAME, 1024).await.0,
        ntstatus::STATUS_INVALID_PARAMETER
    );
    assert_eq!(
        a.query(base, 1, NAME, 1024).await.0,
        ntstatus::STATUS_NOT_SUPPORTED
    );
    const SECURITY: u8 = 3;
    const QUOTA: u8 = 4;
    const FSCTL_OFFLOAD_READ: u32 = 0x0009_4264;
    assert_eq!(
        a.query(s, QUOTA, 0, 1024).await.0,
        ntstatus::STATUS_INVALID_PARAMETER
    );
    assert_eq!(
        a.query(s, SECURITY, 0, 1024).await.0,
        ntstatus::STATUS_INVALID_DEVICE_REQUEST
    );
    let mut quota = SetInfoRequest {
        structure_size: 33,
        info_type: QUOTA,
        file_information_class: 0,
        buffer_length: 8,
        buffer_offset: 0x60,
        reserved: 0,
        additional_information: 0,
        file_id: s,
        buffer: vec![0; 8],
    };
    let mut body = Vec::new();
    quota.write_to(&mut body).unwrap();
    assert_eq!(
        a.send(Command::SetInfo, &body).await.0,
        ntstatus::STATUS_INVALID_PARAMETER
    );
    quota.file_id = base;
    let mut body = Vec::new();
    quota.write_to(&mut body).unwrap();
    assert_eq!(
        a.send(Command::SetInfo, &body).await.0,
        ntstatus::STATUS_NOT_SUPPORTED
    );
    assert_eq!(
        a.fsctl(s, FSCTL_OFFLOAD_READ).await,
        ntstatus::STATUS_INVALID_PARAMETER
    );
    assert_eq!(
        a.fsctl(base, FSCTL_OFFLOAD_READ).await,
        ntstatus::STATUS_NOT_SUPPORTED
    );
    let by_id = Create::new("f.txt:s").options(0x2000);
    assert_eq!(
        a.create(by_id).await.err(),
        Some(ntstatus::STATUS_INVALID_PARAMETER)
    );

    let files = MemFsBackend::new().with_file("f.txt", b"");
    let state = server_on(Share::new("home", Unrenamed(files.clone())).public());
    let mut a = Client::new(&state).await;
    let s = a
        .open(
            Create::new("f.txt:s")
                .access(RW | DELETE, SHARE_ALL)
                .disposition(FILE_OPEN_IF),
        )
        .await;
    assert_eq!(
        a.rename(s, ":t", false).await,
        ntstatus::STATUS_ACCESS_DENIED
    );
    assert_eq!(files.stream_names("f.txt"), ["s"]);
}

#[cfg(all(target_os = "linux", feature = "localfs"))]
#[tokio::test]
async fn stream_rename_sync_failure_tracks_the_surviving_name() {
    use crate::tests::faulty::{BLOCK_RENAME_BACK, FAIL_RENAME_SYNC};
    use std::sync::atomic::Ordering;

    if !crate::tests::util::alone_in_child(
        module_path!(),
        "stream_rename_sync_failure_tracks_the_surviving_name",
    ) {
        return;
    }
    for blocked in [false, true] {
        let td = tempfile::tempdir().unwrap();
        let backend = crate::LocalFsBackend::new(td.path()).unwrap();
        if !backend.capabilities().named_streams {
            return;
        }
        let state = server_on(Share::new("home", backend).public());
        let mut a = Client::new(&state).await;
        let mut b = Client::new(&state).await;
        make(&mut a, "f:s", b"payload").await;
        make(&mut a, "f:t", b"").await;
        let s = a
            .open(Create::new("f:s").access(RW | DELETE, SHARE_READ | SHARE_DELETE))
            .await;
        assert_eq!(a.write(s, 70_000, b"end").await, 0);
        assert_eq!(a.lock(s, 100, 10).await, 0);
        BLOCK_RENAME_BACK.store(blocked, Ordering::SeqCst);
        FAIL_RENAME_SYNC.store(true, Ordering::SeqCst);
        assert_eq!(
            a.rename(s, ":t", true).await,
            ntstatus::STATUS_UNEXPECTED_IO_ERROR
        );
        assert!(!FAIL_RENAME_SYNC.load(Ordering::SeqCst));
        let current = if blocked {
            let entry = std::fs::read_dir(td.path().join(".smb-streams"))
                .unwrap()
                .map(|e| e.unwrap().path())
                .find(|p| p.is_dir())
                .unwrap();
            std::fs::remove_dir(entry.join(format!("{:02x}", b's'))).unwrap();
            assert_eq!(
                b.create(Create::new("f:s")).await.err(),
                Some(ntstatus::STATUS_OBJECT_NAME_NOT_FOUND)
            );
            "f:t"
        } else {
            let empty = b.create(Create::new("f:t")).await.unwrap();
            assert_eq!(empty.end_of_file, 0);
            b.close(empty.file_id).await;
            "f:s"
        };
        assert_eq!(a.read(s, 0, 7).await.unwrap(), b"payload");
        assert_eq!(
            b.create(Create::new(current)).await.err(),
            Some(ntstatus::STATUS_SHARING_VIOLATION)
        );
        let reader = b.open(Create::new(current).access(READ, SHARE_ALL)).await;
        assert_eq!(b.read(reader, 70_000, 3).await.unwrap(), b"end");
        assert_eq!(
            b.lock(reader, 100, 1).await,
            ntstatus::STATUS_LOCK_NOT_GRANTED
        );
        b.close(reader).await;
        assert_eq!(a.set_info(s, DISPOSITION, vec![1]).await, 0);
        assert_eq!(
            b.create(Create::new(current)).await.err(),
            Some(ntstatus::STATUS_DELETE_PENDING)
        );
        a.close(s).await;
        assert_eq!(
            b.create(Create::new(current)).await.err(),
            Some(ntstatus::STATUS_OBJECT_NAME_NOT_FOUND)
        );
    }
}

#[cfg(all(target_os = "linux", feature = "localfs"))]
#[tokio::test]
async fn stream_rename_moves_only_the_renaming_shares_handles() {
    let td = tempfile::tempdir().unwrap();
    let share = |name| Share::new(name, crate::LocalFsBackend::new(td.path()).unwrap()).public();
    let state = SmbServer::builder()
        .listen("127.0.0.1:0".parse().unwrap())
        .share(share("home"))
        .share(share("other"))
        .build()
        .unwrap()
        .state();
    let mut a = Client::new(&state).await;
    let other = state.find_share("other").await.unwrap();
    if !other.backend.capabilities().named_streams {
        return;
    }
    let mut b = Client {
        peer: Peer::on_share(&state, false, Uuid::nil(), other, crate::Access::ReadWrite).await,
        state,
    };
    make(&mut a, "f:s", b"old").await;
    let first = a
        .open(Create::new("f:s").access(RW | DELETE, SHARE_ALL))
        .await;
    let second = b.open(Create::new("f:s").access(READ, SHARE_READ)).await;
    assert_eq!(a.rename(first, ":t", false).await, 0);
    make(&mut a, "f:s", b"new").await;

    assert_eq!(a.read(first, 0, 3).await.unwrap(), b"old");
    assert_eq!(
        b.create(Create::new("f:s")).await.err(),
        Some(ntstatus::STATUS_SHARING_VIOLATION)
    );
    assert_eq!(b.read(second, 0, 3).await.unwrap(), b"new");
    b.close(second).await;
    a.close(first).await;
}

#[cfg(all(target_os = "linux", feature = "localfs"))]
#[tokio::test]
async fn an_overwrite_probe_cannot_create_over_a_hidden_spill() {
    use std::os::unix::fs::PermissionsExt as _;

    let td = tempfile::tempdir().unwrap();
    let backend = crate::LocalFsBackend::new(td.path()).unwrap();
    if !backend.capabilities().named_streams {
        return;
    }
    let state = server_on(Share::new("home", backend).public());
    let mut client = Client::new(&state).await;
    let stream = client
        .open(Create::new("f:s").disposition(FILE_CREATE))
        .await;
    assert_eq!(client.write(stream, 70_000, b"end").await, 0);
    client.close(stream).await;
    let store = td.path().join(".smb-streams");
    std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o755)).unwrap();
    let result = client
        .create(Create::new("f:s").disposition(FILE_OVERWRITE_IF))
        .await;
    std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(result.err(), Some(ntstatus::STATUS_ACCESS_DENIED));
    let stream = client.open(Create::new("f:s")).await;
    assert_eq!(client.read(stream, 70_000, 3).await.unwrap(), b"end");
    client.close(stream).await;
}

#[cfg(all(target_os = "linux", feature = "localfs"))]
#[tokio::test]
async fn a_hidden_spill_blocks_a_non_replacing_rename_from_a_named_stream() {
    check_hidden_rename_target("f:source").await;
}

#[cfg(all(target_os = "linux", feature = "localfs"))]
#[tokio::test]
async fn a_hidden_spill_blocks_a_non_replacing_rename_from_the_default_stream() {
    check_hidden_rename_target("f").await;
}

#[cfg(all(target_os = "linux", feature = "localfs"))]
async fn check_hidden_rename_target(source: &str) {
    use std::os::unix::fs::PermissionsExt as _;

    let td = tempfile::tempdir().unwrap();
    let backend = crate::LocalFsBackend::new(td.path()).unwrap();
    if !backend.capabilities().named_streams {
        return;
    }
    let state = server_on(Share::new("home", backend).public());
    let mut client = Client::new(&state).await;
    make(&mut client, source, b"source").await;
    let target = client
        .open(Create::new("f:s").disposition(FILE_CREATE))
        .await;
    assert_eq!(client.write(target, 70_000, b"end").await, 0);
    client.close(target).await;

    let store = td.path().join(".smb-streams");
    let entry = std::fs::read_dir(&store)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.is_dir())
        .unwrap();
    for dir in [store, entry] {
        let handle = client
            .open(Create::new(source).access(RW | DELETE, SHARE_ALL))
            .await;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let status = client.rename(handle, ":s", false).await;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(status, ntstatus::STATUS_ACCESS_DENIED, "{dir:?}");
        client.close(handle).await;
        assert_eq!(
            rustix::fs::getxattr_query(td.path().join("f"), "user.DosStream.s:$DATA"),
            Err(rustix::io::Errno::NODATA)
        );
        let original = client.open(Create::new(source)).await;
        assert_eq!(client.read(original, 0, 64).await.unwrap(), b"source");
        client.close(original).await;
        let target = client.open(Create::new("f:s")).await;
        assert_eq!(client.read(target, 70_000, 3).await.unwrap(), b"end");
        client.close(target).await;
    }
}

#[cfg(feature = "localfs")]
mod failed_rename_stat {
    use super::*;
    use crate::tests::faulty::Faulty;
    use crate::tests::file_ids::FileIds;

    type Backend = Faulty<FileIds<crate::LocalFsBackend>>;

    async fn moved(
        access: u32,
        share: u32,
        options: u32,
    ) -> (tempfile::TempDir, Client, FileId, Backend) {
        let td = tempfile::tempdir().unwrap();
        std::fs::write(td.path().join("f"), b"original").unwrap();
        let files = crate::LocalFsBackend::new(td.path()).unwrap();
        let backend = Faulty::new(FileIds::changing_on_rename(files));
        let state = server_on(Share::new("home", backend.clone()).public());
        let mut owner = Client::new(&state).await;
        let file = owner
            .open(
                Create::new("f")
                    .access(access | DELETE, share)
                    .options(options),
            )
            .await;
        if access == RW {
            assert_eq!(owner.lock(file, 0, 4).await, 0);
        }
        backend.fail_stat(2, crate::SmbError::AccessDenied);
        assert_eq!(owner.rename(file, "new", false).await, 0);
        (td, owner, file, backend)
    }

    #[tokio::test]
    async fn a_replacement_after_rename_survives_delete_on_close() {
        let td = tempfile::tempdir().unwrap();
        let path = td.path().join("new");
        std::fs::write(td.path().join("f"), b"original").unwrap();
        let backend = Faulty::new(crate::LocalFsBackend::new(td.path()).unwrap());
        let state = server_on(Share::new("home", backend.clone()).public());
        let mut owner = Client::new(&state).await;
        let file = owner
            .open(
                Create::new("f")
                    .access(READ | DELETE, SHARE_ALL)
                    .options(FILE_DELETE_ON_CLOSE),
            )
            .await;
        backend.fail_stat(2, crate::SmbError::AccessDenied);
        assert_eq!(owner.rename(file, "new", false).await, 0);
        std::fs::rename(&path, td.path().join("original")).unwrap();
        std::fs::write(&path, b"replacement").unwrap();
        let replacement = owner.open(Create::new("new")).await;
        owner.close(replacement).await;
        owner.close(file).await;
        assert_eq!(std::fs::read(path).unwrap(), b"replacement");
    }

    #[tokio::test]
    async fn a_failed_confirmation_cannot_transfer_delete_on_close() {
        let (td, mut owner, file, backend) = moved(READ, SHARE_ALL, FILE_DELETE_ON_CLOSE).await;
        backend.fail_stat(1, crate::SmbError::AccessDenied);
        assert_eq!(
            owner.create(Create::new("new")).await.err(),
            Some(ntstatus::STATUS_SHARING_VIOLATION)
        );
        backend.fail_stat(1, crate::SmbError::AccessDenied);
        owner.close(file).await;
        assert_eq!(backend.unlinks(), 0);
        assert_eq!(std::fs::read(td.path().join("new")).unwrap(), b"original");
    }

    #[tokio::test]
    async fn sharing_survives_the_move() {
        let (_td, mut owner, file, _) = moved(READ, SHARE_READ | SHARE_DELETE, 0).await;
        let mut other = Client::new(&owner.state).await;
        assert_eq!(
            other.create(Create::new("new")).await.err(),
            Some(ntstatus::STATUS_SHARING_VIOLATION)
        );
        owner.close(file).await;
    }

    #[tokio::test]
    async fn locks_survive_the_move() {
        let (_td, mut owner, file, _) = moved(RW, SHARE_ALL, 0).await;
        let mut other = Client::new(&owner.state).await;
        let second = other.open(Create::new("new")).await;
        assert_eq!(
            other.lock(second, 0, 4).await,
            ntstatus::STATUS_LOCK_NOT_GRANTED
        );
        assert_eq!(
            other.read(second, 0, 4).await,
            Err(ntstatus::STATUS_FILE_LOCK_CONFLICT)
        );
        owner.close(file).await;
        assert_eq!(other.read(second, 0, 4).await.unwrap(), b"orig");
        other.close(second).await;
    }

    #[tokio::test]
    async fn close_deletes_the_moved_file() {
        let (td, mut owner, file, _) = moved(READ, SHARE_ALL, FILE_DELETE_ON_CLOSE).await;
        owner.close(file).await;
        assert!(!td.path().join("new").try_exists().unwrap());
    }

    #[tokio::test]
    async fn a_failed_refresh_on_close_skips_unlink() {
        let (td, mut owner, file, backend) = moved(READ, SHARE_ALL, FILE_DELETE_ON_CLOSE).await;
        backend.fail_stat(1, crate::SmbError::AccessDenied);
        owner.close(file).await;
        assert_eq!(backend.unlinks(), 0);
        assert_eq!(std::fs::read(td.path().join("new")).unwrap(), b"original");
        assert!(
            owner
                .state
                .find_share("home")
                .await
                .unwrap()
                .files
                .is_empty()
        );
    }

    #[tokio::test]
    async fn a_second_move_preserves_sharing() {
        let (_td, mut owner, file, backend) = moved(READ, SHARE_READ | SHARE_DELETE, 0).await;
        backend.fail_rename(1, crate::SmbError::Exists);
        assert_eq!(owner.rename(file, "taken", false).await, COLLISION);
        backend.fail_stat(1, crate::SmbError::AccessDenied);
        assert_eq!(owner.rename(file, "last", false).await, 0);
        assert_eq!(
            owner.create(Create::new("last")).await.err(),
            Some(ntstatus::STATUS_SHARING_VIOLATION)
        );
        owner.close(file).await;
    }

    #[tokio::test]
    async fn a_zero_index_keeps_the_delete_mark_on_the_moved_file() {
        let td = tempfile::tempdir().unwrap();
        std::fs::write(td.path().join("f"), b"original").unwrap();
        let files = crate::LocalFsBackend::new(td.path()).unwrap();
        let backend = Faulty::new(FileIds::changing_on_rename(files));
        let state = server_on(Share::new("home", backend.clone()).public());
        let mut owner = Client::new(&state).await;
        let file = owner
            .open(Create::new("f").access(READ | DELETE, SHARE_ALL))
            .await;
        backend.report_zero_index(true);
        assert_eq!(owner.rename(file, "new", false).await, 0);
        backend.report_zero_index(false);
        assert_eq!(owner.set_info(file, DISPOSITION, vec![1]).await, 0);
        assert_eq!(
            owner.create(Create::new("new")).await.err(),
            Some(ntstatus::STATUS_DELETE_PENDING)
        );
        owner.close(file).await;
        assert!(!td.path().join("new").try_exists().unwrap());
    }

    #[tokio::test]
    async fn both_watches_follow_the_directory() {
        let td = tempfile::tempdir().unwrap();
        std::fs::create_dir(td.path().join("d")).unwrap();
        let files = crate::LocalFsBackend::new(td.path()).unwrap();
        let backend = Faulty::new(FileIds::changing_on_rename(files));
        let state = server_on(Share::new("home", backend.clone()).public());
        let mut owner = Client::new(&state).await;
        let mut other = Client::new(&state).await;
        let dir = owner
            .open(
                Create::new("d")
                    .access(READ | DELETE, SHARE_ALL)
                    .options(FILE_DIRECTORY_FILE),
            )
            .await;
        let before = owner.watch(dir, 1).await;
        backend.fail_stat(2, crate::SmbError::AccessDenied);
        assert_eq!(owner.rename(dir, "new", false).await, 0);
        let second = watched(&mut other, "new").await;
        let after = other.watch(second, 1).await;
        make(&mut Client::new(&state).await, r"new\child", b"x").await;
        assert_eq!(other.changes(after).await, ["child"]);
        assert_eq!(owner.changes(before).await, ["child"]);
        std::fs::remove_file(td.path().join("new/child")).unwrap();
        let share = state.find_share("home").await.unwrap();
        assert_eq!(share.watches.len(), 2);
        assert_eq!(owner.set_info(dir, DISPOSITION, vec![1]).await, 0);
        assert!(share.watches.is_empty());
        owner.close(dir).await;
        other.close(second).await;
    }
}

#[cfg(all(feature = "localfs", target_os = "linux"))]
mod spill_changes {
    use super::*;
    use crate::tests::faulty::Faulty;
    use crate::tests::gated::{Gated, Op};
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;

    async fn populated(
        source: &str,
        spill: bool,
    ) -> Option<(tempfile::TempDir, crate::LocalFsBackend)> {
        let td = tempfile::tempdir().unwrap();
        let backend = crate::LocalFsBackend::new(td.path()).unwrap();
        if !backend.capabilities().named_streams {
            return None;
        }
        let state = server_on(Share::new("home", backend).public());
        let mut client = Client::new(&state).await;
        make(&mut client, source, b"source").await;
        let target = client
            .open(Create::new("f:s").disposition(FILE_CREATE))
            .await;
        if spill {
            assert_eq!(client.write(target, 70_000, b"end").await, 0);
        }
        client.close(target).await;
        let backend = crate::LocalFsBackend::new(td.path()).unwrap();
        Some((td, backend))
    }

    async fn rename_after_listing(source: &str, hidden: bool) {
        let Some((td, backend)) = populated(source, hidden).await else {
            return;
        };
        let files = Gated::new(backend);
        let listed = files.arm_after(Op::Streams);
        let state = server_on(Share::new("home", files).public());
        let mut client = Client::new(&state).await;
        let handle = client
            .open(Create::new(source).access(RW | DELETE, SHARE_ALL))
            .await;
        let store = td.path().join(".smb-streams");
        if hidden {
            fs::set_permissions(&store, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let (status, ()) = tokio::join!(client.rename(handle, ":s", true), async {
            listed.reached().await;
            if hidden {
                fs::set_permissions(&store, fs::Permissions::from_mode(0o700)).unwrap();
            } else {
                rustix::fs::setxattr(
                    td.path().join("f"),
                    "user.DosStream.s:$DATA",
                    b"end\0",
                    rustix::fs::XattrFlags::REPLACE,
                )
                .unwrap();
            }
            listed.release();
        });
        assert_eq!(status, if hidden { COLLISION } else { INVALID });
        client.close(handle).await;
        let original = client.open(Create::new(source)).await;
        assert_eq!(client.read(original, 0, 64).await.unwrap(), b"source");
        client.close(original).await;
        let target = client.open(Create::new("f:s")).await;
        assert_eq!(
            client
                .read(target, if hidden { 70_000 } else { 0 }, 3)
                .await
                .unwrap(),
            b"end"
        );
        client.close(target).await;
    }

    #[tokio::test]
    async fn a_returning_spill_blocks_a_named_stream_rename() {
        rename_after_listing("f:source", true).await;
    }

    #[tokio::test]
    async fn a_returning_spill_blocks_a_default_stream_rename() {
        rename_after_listing("f", true).await;
    }

    #[tokio::test]
    async fn a_target_that_grew_blocks_replacement() {
        for source in ["f:source", "f"] {
            rename_after_listing(source, false).await;
        }
    }

    fn spill_dir(td: &tempfile::TempDir) -> std::path::PathBuf {
        fs::read_dir(td.path().join(".smb-streams"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| p.is_dir())
            .unwrap()
    }

    #[tokio::test]
    async fn overwrite_leaves_a_swapped_file_intact() {
        let Some((td, backend)) = populated("f", true).await else {
            return;
        };
        let path = td.path().join("f");
        let other = td.path().join("other");
        fs::rename(&path, &other).unwrap();
        fs::write(&path, b"old").unwrap();
        rustix::fs::setxattr(
            &other,
            "user.keep",
            b"value",
            rustix::fs::XattrFlags::CREATE,
        )
        .unwrap();
        let dir = spill_dir(&td);
        let files = Gated::new(backend);
        let listed = files.arm_after(Op::Streams);
        let state = server_on(Share::new("home", files).public());
        let mut client = Client::new(&state).await;
        let (result, ()) = tokio::join!(
            client.create(Create::new("f").disposition(FILE_OVERWRITE)),
            async {
                listed.reached().await;
                fs::rename(&other, &path).unwrap();
                fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
                listed.release();
            }
        );
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(result.is_err());
        assert_eq!(fs::read(&path).unwrap(), b"source");
        let mut value = [0u8; 8];
        let len = rustix::fs::getxattr(&path, "user.keep", value.as_mut_slice()).unwrap();
        assert_eq!(&value[..len], b"value");
        let stream = client.open(Create::new("f:s")).await;
        assert_eq!(client.read(stream, 70_000, 3).await.unwrap(), b"end");
        client.close(stream).await;
    }

    #[tokio::test]
    async fn overwrite_refuses_an_incomplete_stream_inventory() {
        use std::os::unix::fs::OpenOptionsExt as _;
        let Some((td, backend)) = populated("f", true).await else {
            return;
        };
        let dir = spill_dir(&td);
        let add_spill = |n| {
            let name: String = format!("s{n}")
                .bytes()
                .map(|b| format!("{b:02x}"))
                .collect();
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(dir.join(name))
                .unwrap();
        };
        for n in 1..4096 {
            add_spill(n);
        }
        let (file, _) = backend
            .open(&"f".parse().unwrap(), OpenOptions::default())
            .await
            .unwrap();
        assert_eq!(file.streams_for_overwrite().await.unwrap().len(), 4096);
        let path = td.path().join("f");
        rustix::fs::setxattr(
            &path,
            "user.DosStream.extra:$DATA",
            b"extra\0",
            rustix::fs::XattrFlags::CREATE,
        )
        .unwrap();
        assert_eq!(file.streams().await.unwrap().len(), 4096);
        assert!(file.streams_for_overwrite().await.is_err());
        file.close().await.unwrap();
        let state = server_on(Share::new("home", backend).public());
        let mut client = Client::new(&state).await;
        assert!(
            client
                .create(Create::new("f").disposition(FILE_OVERWRITE))
                .await
                .is_err()
        );
        assert_eq!(fs::read(&path).unwrap(), b"source");
        rustix::fs::removexattr(&path, "user.DosStream.extra:$DATA").unwrap();
        add_spill(4096);
        assert!(
            client
                .create(Create::new("f").disposition(FILE_OVERWRITE))
                .await
                .is_err()
        );
        assert_eq!(fs::read(path).unwrap(), b"source");
    }

    #[derive(Clone, Copy)]
    enum Failure {
        Store,
        Entry,
        Listing,
        Removal,
    }

    async fn failed_overwrite(disposition: u32, failure: Failure) {
        let Some((td, backend)) = populated("f", true).await else {
            return;
        };
        let store = td.path().join(".smb-streams");
        let backend = Faulty::new(backend);
        let error = || crate::SmbError::Io(std::io::Error::from_raw_os_error(libc::EIO));
        let refused = match failure {
            Failure::Store => Some(store),
            Failure::Entry => Some(
                fs::read_dir(store)
                    .unwrap()
                    .map(|e| e.unwrap().path())
                    .find(|p| p.is_dir())
                    .unwrap(),
            ),
            Failure::Listing => {
                backend.fail_streams(error());
                None
            }
            Failure::Removal => {
                backend.fail_remove_stream(error());
                None
            }
        };
        let state = server_on(Share::new("home", backend).public());
        let mut client = Client::new(&state).await;
        let request = Create::new("f")
            .access(RW | DELETE, 0)
            .disposition(disposition);
        if let Some(dir) = &refused {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let result = client.create(request).await;
        if let Some(dir) = &refused {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let status = if refused.is_some() {
            ntstatus::STATUS_ACCESS_DENIED
        } else {
            ntstatus::STATUS_UNEXPECTED_IO_ERROR
        };
        assert_eq!(result.err(), Some(status));
        assert!(state.find_share("home").await.unwrap().files.is_empty());
        if !matches!(failure, Failure::Removal) {
            assert_eq!(fs::read(td.path().join("f")).unwrap(), b"source");
        }
        let target = client.open(Create::new("f:s")).await;
        assert_eq!(client.read(target, 70_000, 3).await.unwrap(), b"end");
        client.close(target).await;
        let file = client.open(request).await;
        assert_eq!(client.streams(file).await, [entry("::$DATA", 0)]);
        assert_eq!(client.write(file, 0, b"retry").await, 0);
        client.close(file).await;
        assert_eq!(fs::read(td.path().join("f")).unwrap(), b"retry");
    }

    #[tokio::test]
    async fn overwrite_requires_access_to_spilled_streams() {
        for failure in [Failure::Store, Failure::Entry] {
            failed_overwrite(FILE_OVERWRITE, failure).await;
        }
    }

    #[tokio::test]
    async fn supersede_requires_access_to_spilled_streams() {
        for failure in [Failure::Store, Failure::Entry] {
            failed_overwrite(FILE_SUPERSEDE, failure).await;
        }
    }

    #[tokio::test]
    async fn a_listing_error_preserves_base_data() {
        for disposition in [FILE_OVERWRITE, FILE_SUPERSEDE] {
            failed_overwrite(disposition, Failure::Listing).await;
        }
    }

    #[tokio::test]
    async fn a_failed_removal_allows_an_overwrite_retry() {
        for disposition in [FILE_OVERWRITE, FILE_SUPERSEDE] {
            failed_overwrite(disposition, Failure::Removal).await;
        }
    }
}

#[cfg(all(
    feature = "localfs",
    any(target_os = "linux", target_os = "macos", windows)
))]
mod stream_replacement {
    use super::*;
    use crate::tests::gated::{Gated, Op};

    async fn write_after_probe(from: &str, target: &str, name: &str) {
        let td = tempfile::tempdir().unwrap();
        let backend = crate::LocalFsBackend::new(td.path()).unwrap();
        if !backend.capabilities().named_streams {
            return;
        }
        let host =
            server_on(Share::new("home", crate::LocalFsBackend::new(td.path()).unwrap()).public());
        let mut writer = Client::new(&host).await;
        make(&mut writer, from, b"source").await;
        if name != "f" {
            let empty = writer
                .open(Create::new(name).disposition(FILE_CREATE))
                .await;
            writer.close(empty).await;
        }
        let gated = Gated::new(backend);
        let before_move = gated.arm(Op::Rename);
        let state = server_on(Share::new("home", gated).public());
        let mut client = Client::new(&state).await;
        let source = client
            .open(Create::new(from).access(RW | DELETE, SHARE_ALL))
            .await;
        let (status, ()) = tokio::join!(client.rename(source, target, true), async {
            before_move.reached().await;
            let dest = writer.open(Create::new(name)).await;
            assert_eq!(writer.write(dest, 0, b"host").await, 0);
            writer.close(dest).await;
            before_move.release();
        });
        assert_eq!(status, INVALID);
        client.close(source).await;
        for (path, data) in [(from, b"source".as_slice()), (name, b"host")] {
            let file = writer.open(Create::new(path)).await;
            assert_eq!(writer.read(file, 0, 64).await.unwrap(), data);
            writer.close(file).await;
        }
    }

    #[tokio::test]
    async fn a_write_to_the_default_stream_blocks_replacement() {
        write_after_probe("f:source", "::$DATA", "f").await;
    }

    #[tokio::test]
    async fn a_write_to_a_named_stream_blocks_replacement() {
        for source in ["f:source", "f"] {
            write_after_probe(source, ":dest", "f:dest").await;
        }
    }
}

#[tokio::test]
async fn overlapping_overwrites_report_only_committed_stream_removals() {
    use crate::tests::faulty::Faulty;
    use crate::tests::gated::{Gated, Op};

    let files = MemFsBackend::new()
        .with_file("f", b"data")
        .with_stream("f", "s", b"stream");
    let faults = Faulty::new(files.clone());
    faults.fail_remove_stream(crate::SmbError::AccessDenied);
    let backend = Gated::new(faults.clone());
    let removed = backend.arm_after(Op::RemoveStream);
    let listed = backend.arm_after(Op::Streams);
    let state = server_on(Share::new("home", backend).public());
    let mut watcher = Client::new(&state).await;
    let root = watched(&mut watcher, "").await;
    let watch = watcher.watch(root, 0x200).await;
    let mut a = Client::new(&state).await;
    let mut b = Client::new(&state).await;
    let request = Create::new("f").disposition(FILE_OVERWRITE);
    let (second, first, ()) = tokio::join!(
        b.create(request),
        async {
            listed.reached().await;
            let first = a.create(request);
            tokio::pin!(first);
            tokio::select! {
                biased;
                result = &mut first => panic!("overwrite returned early: {:?}", result.err()),
                () = tokio::task::yield_now() => {}
            }
            listed.release();
            first.await
        },
        async {
            removed.reached().await;
            faults.fail_remove_stream(crate::SmbError::AccessDenied);
            removed.release();
        }
    );
    assert_eq!(first.err(), Some(ntstatus::STATUS_ACCESS_DENIED));
    assert_eq!(second.err(), Some(ntstatus::STATUS_ACCESS_DENIED));
    assert_eq!(files.stream_names("f"), ["s"]);
    make(&mut a, "f:marker", b"marker").await;
    assert_eq!(
        watcher.events(watch).await,
        heard(&[(ADDED_STREAM, "f:marker")])
    );
    let retry = b.open(request).await;
    assert!(files.stream_names("f").is_empty());
    b.close(retry).await;
}
