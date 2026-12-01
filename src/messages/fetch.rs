//! Fetch message for retrieving rows from a cursor
//!
//! This module implements the fetch message used to retrieve additional
//! rows from an already-executed query cursor.

use bytes::{BufMut, Bytes, BytesMut};

use crate::buffer::WriteBuffer;
use crate::capabilities::Capabilities;
use crate::constants::{FetchOrientation, FunctionCode, MessageType, PacketType, PACKET_HEADER_SIZE};
use crate::error::Result;

/// Fetch message to retrieve rows from a cursor
#[derive(Debug)]
pub struct FetchMessage {
    /// Cursor ID to fetch from
    cursor_id: u16,
    /// Number of rows to fetch
    num_rows: u32,
    /// Fetch orientation for scrollable cursors
    orientation: Option<FetchOrientation>,
    /// Fetch offset/position for scrollable cursors
    offset: i64,
}

impl FetchMessage {
    /// Create a new fetch message
    pub fn new(cursor_id: u16, num_rows: u32) -> Self {
        Self {
            cursor_id,
            num_rows,
            orientation: None,
            offset: 0,
        }
    }

    /// Create a new scrollable fetch message
    pub fn new_scrollable(
        cursor_id: u16,
        num_rows: u32,
        orientation: FetchOrientation,
        offset: i64,
    ) -> Self {
        Self {
            cursor_id,
            num_rows,
            orientation: Some(orientation),
            offset,
        }
    }

    /// Build the fetch request packet. `large_sdu` (protocol 315+) sizes the
    /// header's length field as the server reads it; `seq_num` is the TTC
    /// sequence number, as for every other function call.
    pub fn build_request(
        &self,
        caps: &Capabilities,
        large_sdu: bool,
        seq_num: u8,
    ) -> Result<Bytes> {
        let mut buf = WriteBuffer::new();

        // Write message header
        buf.write_u8(MessageType::Function as u8)?;
        buf.write_u8(FunctionCode::Fetch as u8)?;
        buf.write_u8(seq_num)?;

        // Token number (required for TTC field version >= 18, i.e. Oracle 23ai)
        if caps.ttc_field_version >= 18 {
            buf.write_ub8(0)?;
        }

        // Write fetch body
        buf.write_ub4(self.cursor_id as u32)?;
        buf.write_ub4(self.num_rows)?;

        // Write scrollable cursor fields if present
        if let Some(orientation) = self.orientation {
            buf.write_ub4(orientation as u32)?; // Fetch orientation
            buf.write_ub4(self.offset as u32)?; // Fetch position (for absolute/relative)
        }

        // Build packet with header. The length covers the 2 data-flag bytes
        // too; leaving them out made the server read the last 2 bytes as the
        // start of the next packet and never answer.
        let payload = buf.freeze();
        let packet_len = PACKET_HEADER_SIZE + 2 + payload.len();

        let mut packet = BytesMut::with_capacity(packet_len);

        // Packet header: a 4-byte length with large SDU, else length + checksum
        if large_sdu {
            packet.put_u32(packet_len as u32);
        } else {
            packet.put_u16(packet_len as u16);
            packet.put_u16(0); // Checksum
        }
        packet.put_u8(PacketType::Data as u8);
        packet.put_u8(0); // Flags
        packet.put_u16(0); // Header checksum

        // Data flags (2 bytes)
        packet.put_u16(0);

        // Payload
        packet.extend_from_slice(&payload);

        Ok(packet.freeze())
    }

    /// Get the cursor ID
    pub fn cursor_id(&self) -> u16 {
        self.cursor_id
    }

    /// Get the number of rows to fetch
    pub fn num_rows(&self) -> u32 {
        self.num_rows
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fetch_message_creation() {
        let msg = FetchMessage::new(1, 100);
        assert_eq!(msg.cursor_id(), 1);
        assert_eq!(msg.num_rows(), 100);
    }

    #[test]
    fn test_fetch_message_builds_packet() {
        let msg = FetchMessage::new(1, 100);
        let caps = Capabilities::new();

        let packet = msg.build_request(&caps, false, 7).unwrap();

        // Check packet header
        assert!(packet.len() > PACKET_HEADER_SIZE);
        assert_eq!(packet[4], PacketType::Data as u8);

        // Check data flags are present
        assert_eq!(packet[8], 0);
        assert_eq!(packet[9], 0);

        // Check function type (byte 10) is Function (3)
        assert_eq!(packet[10], MessageType::Function as u8);

        // Check function code (byte 11) is Fetch (5)
        assert_eq!(packet[11], FunctionCode::Fetch as u8);
        assert_eq!(packet[12], 7, "sequence number");
    }

    #[test]
    fn fetch_packet_length_follows_the_sdu_mode() {
        let mut caps = Capabilities::new();
        let msg = FetchMessage::new(3, 1000);

        let cases: [(u8, &[u8]); 2] = [
            (17, &[1, 3, 2, 0x03, 0xe8]),
            (18, &[0, 1, 3, 2, 0x03, 0xe8]),
        ];
        for (field_version, body) in cases {
            caps.ttc_field_version = field_version;
            for large_sdu in [false, true] {
                let packet = msg.build_request(&caps, large_sdu, 1).unwrap();
                let length = if large_sdu {
                    u32::from_be_bytes(packet[..4].try_into().unwrap()) as usize
                } else {
                    assert_eq!(&packet[2..4], &[0, 0], "checksum");
                    u16::from_be_bytes(packet[..2].try_into().unwrap()) as usize
                };
                assert_eq!(length, packet.len(), "large_sdu={large_sdu}");
                assert_eq!(
                    &packet[PACKET_HEADER_SIZE + 5..],
                    body,
                    "TTC field version {field_version}, large_sdu={large_sdu}"
                );
            }
        }
    }
}
