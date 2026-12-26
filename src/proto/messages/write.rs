//! WRITE Request/Response (MS-SMB2 §2.2.21 / §2.2.22).
//!
//! ## Data buffer offsets
//!
//! `DataOffset` is from the start of the SMB2 header, not from the start
//! of this structure (MS-SMB2 §2.2.21). The canonical layout puts the data
//! immediately after the fixed 48-byte prefix, giving 64 + 48 = 112 = 0x70.

use binrw::{BinRead, BinWrite, binrw};
use bytes::Buf;
use std::io::Cursor;

use super::create::FileId;
use crate::proto::error::ProtoResult;

/// SMB2_WRITE_REQUEST (MS-SMB2 §2.2.21).
#[binrw]
#[brw(little)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteRequest {
    pub structure_size: u16,
    pub data_offset: u16,
    pub length: u32,
    pub offset: u64,
    pub file_id: FileId,
    pub channel: u32,
    pub remaining_bytes: u32,
    pub write_channel_info_offset: u16,
    pub write_channel_info_length: u16,
    pub flags: u32,
    /// `length` bytes at `data_offset`, counted from the start of the SMB2
    /// header and not before the end of the fixed fields. Empty when
    /// `length` is 0.
    #[br(parse_with = super::read_buf_at, args(
        data_offset.into(),
        length as usize,
        u64::from(WriteRequest::STANDARD_DATA_OFFSET),
    ))]
    pub data: Vec<u8>,
}

impl WriteRequest {
    /// Canonical `DataOffset` placing the data buffer immediately after the
    /// fixed 48-byte WRITE prefix: 64 (SMB2 header) + 48 = 112 = 0x70.
    pub const STANDARD_DATA_OFFSET: u16 = 0x70;
    /// Flag: SMB2_WRITEFLAG_WRITE_THROUGH.
    pub const FLAG_WRITE_THROUGH: u32 = 0x0000_0001;
    /// Flag: SMB2_WRITEFLAG_WRITE_UNBUFFERED (3.0.2+).
    pub const FLAG_WRITE_UNBUFFERED: u32 = 0x0000_0002;

    pub fn parse(buf: &[u8]) -> ProtoResult<Self> {
        Ok(Self::read(&mut Cursor::new(buf))?)
    }
    pub fn write_to(&self, out: &mut Vec<u8>) -> ProtoResult<()> {
        let mut c = Cursor::new(Vec::new());
        BinWrite::write(self, &mut c)?;
        out.extend_from_slice(&c.into_inner());
        Ok(())
    }
}

/// Inline WRITE fields used while the request frame is still available.
pub(crate) struct WriteRequestRef<'a> {
    pub(crate) data_offset: u16,
    pub(crate) length: u32,
    pub(crate) offset: u64,
    pub(crate) file_id: FileId,
    pub(crate) channel: u32,
    pub(crate) flags: u32,
    pub(crate) data: &'a [u8],
}

impl<'a> WriteRequestRef<'a> {
    pub(crate) fn parse(body: &'a [u8]) -> Option<Self> {
        let (mut fields, buffer) = body.split_at_checked(48)?;
        fields.advance(2);
        let data_offset = fields.get_u16_le();
        let length = fields.get_u32_le();
        let offset = fields.get_u64_le();
        let file_id = FileId::new(fields.get_u64_le(), fields.get_u64_le());
        let channel = fields.get_u32_le();
        fields.advance(8);
        let flags = fields.get_u32_le();
        let data = if length == 0 {
            &[][..]
        } else {
            let gap = data_offset.checked_sub(WriteRequest::STANDARD_DATA_OFFSET)?;
            buffer.get(usize::from(gap)..)?.get(..length as usize)?
        };
        Some(Self {
            data_offset,
            length,
            offset,
            file_id,
            channel,
            flags,
            data,
        })
    }
}

/// SMB2_WRITE_RESPONSE (MS-SMB2 §2.2.22).
#[binrw]
#[brw(little)]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WriteResponse {
    pub structure_size: u16,
    pub reserved: u16,
    pub count: u32,
    pub remaining: u32,
    pub write_channel_info_offset: u16,
    pub write_channel_info_length: u16,
}

impl WriteResponse {
    pub fn new(count: u32) -> Self {
        Self {
            structure_size: 17,
            reserved: 0,
            count,
            remaining: 0,
            write_channel_info_offset: 0,
            write_channel_info_length: 0,
        }
    }

    pub fn parse(buf: &[u8]) -> ProtoResult<Self> {
        Ok(Self::read(&mut Cursor::new(buf))?)
    }
    pub fn write_to(&self, out: &mut Vec<u8>) -> ProtoResult<()> {
        let mut c = Cursor::new(Vec::new());
        BinWrite::write(self, &mut c)?;
        out.extend_from_slice(&c.into_inner());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_round_trips() {
        let r = WriteRequest {
            structure_size: 49,
            data_offset: WriteRequest::STANDARD_DATA_OFFSET,
            length: 4,
            offset: 0x100,
            file_id: FileId::new(0xAA, 0xBB),
            channel: 0,
            remaining_bytes: 0,
            write_channel_info_offset: 0,
            write_channel_info_length: 0,
            flags: 0,
            data: vec![1, 2, 3, 4],
        };
        let mut buf = Vec::new();
        r.write_to(&mut buf).unwrap();
        assert_eq!(WriteRequest::parse(&buf).unwrap(), r);
        let view = WriteRequestRef::parse(&buf).unwrap();
        assert_eq!(view.file_id, r.file_id);
        assert_eq!(view.offset, r.offset);
        assert_eq!(view.data, r.data);
        assert_eq!(view.data.as_ptr(), buf[48..].as_ptr());
        for end in 0..buf.len() {
            assert!(WriteRequestRef::parse(&buf[..end]).is_none());
        }
    }

    fn request(data_offset: u16, length: u32, data: Vec<u8>) -> WriteRequest {
        WriteRequest {
            structure_size: 49,
            data_offset,
            length,
            offset: 0,
            file_id: FileId::new(1, 2),
            channel: 0,
            remaining_bytes: 0,
            write_channel_info_offset: 0,
            write_channel_info_length: 0,
            flags: 0,
            data,
        }
    }

    #[test]
    fn data_is_read_at_data_offset() {
        let mut body = Vec::new();
        request(0x78, 3, b"PADPADPA".to_vec())
            .write_to(&mut body)
            .unwrap();
        body.extend_from_slice(b"XYZ");
        assert_eq!(WriteRequest::parse(&body).unwrap().data, b"XYZ");
        assert_eq!(WriteRequestRef::parse(&body).unwrap().data, b"XYZ");

        let mut below = Vec::new();
        request(0x68, 3, b"XYZ".to_vec())
            .write_to(&mut below)
            .unwrap();
        assert!(WriteRequest::parse(&below).is_err());
        assert!(WriteRequestRef::parse(&below).is_none());
    }

    #[test]
    fn zero_length_write_has_no_data() {
        let mut body = Vec::new();
        request(0, 0, vec![0x41]).write_to(&mut body).unwrap();
        assert!(WriteRequest::parse(&body).unwrap().data.is_empty());
        assert!(WriteRequestRef::parse(&body).unwrap().data.is_empty());
    }

    #[test]
    fn response_round_trips() {
        let r = WriteResponse::new(0x1000);
        let mut buf = Vec::new();
        r.write_to(&mut buf).unwrap();
        assert_eq!(WriteResponse::parse(&buf).unwrap(), r);
    }
}
