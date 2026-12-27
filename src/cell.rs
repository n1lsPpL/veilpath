//! Link framing and classic relay messages. Guide chapters 18–24;
//! verified against core/proto/proto_cell.c and core/or/relay_msg.c.
use crate::{
    error::{Error, Result},
    types::Reader,
};
use bytes::{Buf, BufMut, BytesMut};
use rand::RngCore;
use tokio_util::codec::{Decoder, Encoder};

pub const PAYLOAD_LEN: usize = 509;
pub const RELAY_DATA_LEN: usize = 498;
pub const RELAY: u8 = 3;
pub const DESTROY: u8 = 4;
pub const VERSIONS: u8 = 7;
pub const NETINFO: u8 = 8;
pub const RELAY_EARLY: u8 = 9;
pub const CREATE2: u8 = 10;
pub const CREATED2: u8 = 11;
pub const CERTS: u8 = 129;
pub const AUTH_CHALLENGE: u8 = 130;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cell {
    pub circuit: u32,
    pub command: u8,
    pub payload: Vec<u8>,
}
impl Cell {
    pub fn fixed(circuit: u32, command: u8, body: &[u8]) -> Result<Self> {
        if body.len() > PAYLOAD_LEN || variable(command) {
            return Err(Error::Invalid("fixed cell"));
        }
        let mut payload = vec![0; PAYLOAD_LEN];
        payload[..body.len()].copy_from_slice(body);
        Ok(Self {
            circuit,
            command,
            payload,
        })
    }
}
fn variable(command: u8) -> bool {
    command == VERSIONS || command >= 128
}

/// Starts narrow; the handshake owner switches width only after VERSIONS.
#[derive(Default)]
pub struct CellCodec {
    wide: bool,
}
impl CellCodec {
    pub fn negotiate(&mut self, version: u16) -> Result<()> {
        if !(4..=5).contains(&version) {
            return Err(Error::Unsupported(format!("Link={version}")));
        }
        self.wide = true;
        Ok(())
    }
}
impl Decoder for CellCodec {
    type Item = Cell;
    type Error = Error;
    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Cell>> {
        let width = if self.wide { 4 } else { 2 };
        if src.len() < width + 1 {
            return Ok(None);
        }
        let command = src[width];
        let header = width + 1 + if variable(command) { 2 } else { 0 };
        if src.len() < header {
            return Ok(None);
        }
        let len = if variable(command) {
            u16::from_be_bytes([src[width + 1], src[width + 2]]) as usize
        } else {
            PAYLOAD_LEN
        };
        if src.len() < header + len {
            return Ok(None);
        }
        let circuit = if self.wide {
            u32::from_be_bytes([src[0], src[1], src[2], src[3]])
        } else {
            u16::from_be_bytes([src[0], src[1]]) as u32
        };
        src.advance(header);
        Ok(Some(Cell {
            circuit,
            command,
            payload: src.split_to(len).to_vec(),
        }))
    }
}
impl Encoder<Cell> for CellCodec {
    type Error = Error;
    fn encode(&mut self, cell: Cell, dst: &mut BytesMut) -> Result<()> {
        if (!self.wide && cell.circuit > u16::MAX as u32)
            || cell.payload.len() > u16::MAX as usize
            || (!variable(cell.command) && cell.payload.len() != PAYLOAD_LEN)
        {
            return Err(Error::Invalid("cell size or circuit ID"));
        }
        dst.reserve(7 + cell.payload.len());
        if self.wide {
            dst.put_u32(cell.circuit);
        } else {
            dst.put_u16(cell.circuit as u16);
        }
        dst.put_u8(cell.command);
        if variable(cell.command) {
            dst.put_u16(cell.payload.len() as u16);
        }
        dst.extend_from_slice(&cell.payload);
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum RelayCommand {
    Begin = 1,
    Data = 2,
    End = 3,
    Connected = 4,
    Sendme = 5,
    Truncated = 9,
    Drop = 10,
    Resolve = 11,
    Resolved = 12,
    BeginDir = 13,
    Extend2 = 14,
    Extended2 = 15,
}
impl TryFrom<u8> for RelayCommand {
    type Error = Error;
    fn try_from(n: u8) -> Result<Self> {
        Ok(match n {
            1 => Self::Begin,
            2 => Self::Data,
            3 => Self::End,
            4 => Self::Connected,
            5 => Self::Sendme,
            9 => Self::Truncated,
            10 => Self::Drop,
            11 => Self::Resolve,
            12 => Self::Resolved,
            13 => Self::BeginDir,
            14 => Self::Extend2,
            15 => Self::Extended2,
            _ => return Err(Error::Protocol("unsupported relay command")),
        })
    }
}
#[derive(Debug)]
pub struct RelayMessage<'a> {
    pub command: RelayCommand,
    pub stream: u16,
    pub body: &'a [u8],
}
impl<'a> RelayMessage<'a> {
    pub fn decode(payload: &'a [u8; PAYLOAD_LEN]) -> Result<Self> {
        let len = u16::from_be_bytes([payload[9], payload[10]]) as usize;
        let body = payload
            .get(11..11 + len)
            .ok_or(Error::Invalid("relay length"))?;
        Ok(Self {
            command: payload[0].try_into()?,
            stream: u16::from_be_bytes([payload[3], payload[4]]),
            body,
        })
    }
    pub fn encode(&self) -> Result<[u8; PAYLOAD_LEN]> {
        if self.body.len() > RELAY_DATA_LEN {
            return Err(Error::Invalid("relay length"));
        }
        let mut out = [0; PAYLOAD_LEN];
        out[0] = self.command as u8;
        out[3..5].copy_from_slice(&self.stream.to_be_bytes());
        out[9..11].copy_from_slice(&(self.body.len() as u16).to_be_bytes());
        out[11..11 + self.body.len()].copy_from_slice(self.body);
        // Tor relay_msg.c: four zero bytes before unpredictable padding.
        if 15 + self.body.len() < PAYLOAD_LEN {
            rand::rngs::OsRng.fill_bytes(&mut out[15 + self.body.len()..]);
        }
        Ok(out)
    }
}

pub fn created2(payload: &[u8], fixed: bool) -> Result<&[u8]> {
    let mut r = Reader::new(payload);
    let len = r.u16()? as usize;
    if len > 496 {
        return Err(Error::Invalid("CREATED2 handshake length"));
    }
    let out = r.take(len)?;
    if !fixed {
        r.end()?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn every_fragment_and_version_switch() {
        let mut codec = CellCodec::default();
        let mut wire = BytesMut::new();
        let cell = Cell {
            circuit: 0,
            command: VERSIONS,
            payload: vec![0, 4, 0, 5],
        };
        codec.encode(cell.clone(), &mut wire).unwrap();
        assert_eq!(&wire[..5], &[0, 0, 7, 0, 4]);
        for split in 0..wire.len() {
            let mut part = wire[..split].into();
            assert!(codec.decode(&mut part).unwrap().is_none());
            assert_eq!(&part[..], &wire[..split]);
        }
        assert_eq!(codec.decode(&mut wire).unwrap(), Some(cell));
        codec.negotiate(5).unwrap();
        let cell = Cell::fixed(0x80000001, CREATE2, &[0, 2, 0, 0]).unwrap();
        codec.encode(cell.clone(), &mut wire).unwrap();
        assert_eq!(wire.len(), 514);
        assert_eq!(codec.decode(&mut wire).unwrap(), Some(cell));
    }
    #[test]
    fn relay_bounds() {
        let mut p = RelayMessage {
            command: RelayCommand::Data,
            stream: 17,
            body: &[7; 498],
        }
        .encode()
        .unwrap();
        assert_eq!(RelayMessage::decode(&p).unwrap().body.len(), 498);
        p[9..11].copy_from_slice(&499u16.to_be_bytes());
        assert!(RelayMessage::decode(&p).is_err());
    }
    proptest::proptest! {
        #[test]
        fn hostile_cell_bytes_do_not_panic(data in proptest::collection::vec(proptest::prelude::any::<u8>(),0..2048)) {
            let mut codec=CellCodec::default(); let mut b=BytesMut::from(data.as_slice()); let _=codec.decode(&mut b);
            codec.negotiate(4).unwrap(); let _=codec.decode(&mut b);
        }
    }
}
