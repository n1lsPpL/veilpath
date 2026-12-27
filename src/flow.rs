//! Legacy credit control with authenticated circuit SENDME (guide chapter 33).
use crate::error::{Error, Result};
use std::collections::VecDeque;
use subtle::ConstantTimeEq;

pub const CIRCUIT_WINDOW: u16 = 1000;
pub const CIRCUIT_INCREMENT: u16 = 100;
pub const STREAM_WINDOW: u16 = 500;
pub const STREAM_INCREMENT: u16 = 50;

pub struct CircuitFlow {
    pub package: u16,
    pub deliver: u16,
    expected: VecDeque<[u8; 20]>,
}
impl Default for CircuitFlow {
    fn default() -> Self {
        Self {
            package: CIRCUIT_WINDOW,
            deliver: CIRCUIT_WINDOW,
            expected: VecDeque::with_capacity(10),
        }
    }
}
impl CircuitFlow {
    pub fn sent(&mut self, tag: [u8; 20]) -> Result<()> {
        self.package = self
            .package
            .checked_sub(1)
            .ok_or(Error::Protocol("circuit send window exhausted"))?;
        if self.package.is_multiple_of(CIRCUIT_INCREMENT) {
            self.expected.push_back(tag);
        }
        Ok(())
    }
    pub fn acknowledge(&mut self, body: &[u8]) -> Result<()> {
        if body.len() != 23 || body[..3] != [1, 0, 20] {
            return Err(Error::Protocol("SENDME requires v1 TOR1 tag"));
        }
        let expected = self
            .expected
            .front()
            .ok_or(Error::Protocol("unsolicited SENDME"))?;
        if !bool::from(expected.ct_eq(&body[3..]))
            || self.package > CIRCUIT_WINDOW - CIRCUIT_INCREMENT
        {
            return Err(Error::Protocol("SENDME tag or credit"));
        }
        self.expected.pop_front();
        self.package += CIRCUIT_INCREMENT;
        Ok(())
    }
    pub fn received(&mut self, tag: [u8; 20]) -> Result<Option<Vec<u8>>> {
        self.deliver = self
            .deliver
            .checked_sub(1)
            .ok_or(Error::Protocol("circuit receive window exhausted"))?;
        if self.deliver <= CIRCUIT_WINDOW - CIRCUIT_INCREMENT {
            self.deliver += CIRCUIT_INCREMENT;
            let mut body = vec![1, 0, 20];
            body.extend_from_slice(&tag);
            Ok(Some(body))
        } else {
            Ok(None)
        }
    }
}
pub struct StreamFlow {
    pub package: u16,
    pub deliver: u16,
    drained: u16,
}
impl Default for StreamFlow {
    fn default() -> Self {
        Self {
            package: STREAM_WINDOW,
            deliver: STREAM_WINDOW,
            drained: 0,
        }
    }
}
impl StreamFlow {
    pub fn sent(&mut self) -> Result<()> {
        self.package = self
            .package
            .checked_sub(1)
            .ok_or(Error::Protocol("stream send window exhausted"))?;
        Ok(())
    }
    pub fn received(&mut self) -> Result<()> {
        self.deliver = self
            .deliver
            .checked_sub(1)
            .ok_or(Error::Protocol("stream receive window exhausted"))?;
        Ok(())
    }
    pub fn acknowledge(&mut self, body: &[u8]) -> Result<()> {
        if !body.is_empty() || self.package > STREAM_WINDOW - STREAM_INCREMENT {
            return Err(Error::Protocol("stream SENDME"));
        }
        self.package += STREAM_INCREMENT;
        Ok(())
    }
    /// Called after a complete DATA body's bytes have drained to the consumer.
    pub fn drained(&mut self) -> bool {
        self.drained += 1;
        if self.drained >= STREAM_INCREMENT {
            self.drained -= STREAM_INCREMENT;
            self.deliver += STREAM_INCREMENT;
            true
        } else {
            false
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn credit_requires_matching_fifo_and_no_replay() {
        let mut f = CircuitFlow::default();
        let mut body = vec![1, 0, 20];
        body.extend_from_slice(&[9; 20]);
        assert!(f.acknowledge(&body).is_err());
        for _ in 0..100 {
            f.sent([9; 20]).unwrap();
        }
        let mut wrong = body.clone();
        wrong[3] ^= 1;
        assert!(f.acknowledge(&wrong).is_err());
        assert_eq!(f.package, 900);
        f.acknowledge(&body).unwrap();
        assert_eq!(f.package, 1000);
        assert!(f.acknowledge(&body).is_err());
    }
    #[test]
    fn slow_consumer_gets_no_credit_until_drain() {
        let mut f = StreamFlow::default();
        for _ in 0..500 {
            f.received().unwrap();
        }
        assert!(f.received().is_err());
        for _ in 0..49 {
            assert!(!f.drained());
        }
        assert!(f.drained());
        assert_eq!(f.deliver, 50);
    }
}
