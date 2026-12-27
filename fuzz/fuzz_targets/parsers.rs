#![no_main]
use libfuzzer_sys::fuzz_target;
use tokio_util::codec::Decoder;
fuzz_target!(|data: &[u8]| {
    if data.len() > 65536 { return; }
    let mut input = bytes::BytesMut::from(data);
    let mut codec = veilpath::cell::CellCodec::default();
    let _ = codec.negotiate(5);
    while let Ok(Some(_)) = codec.decode(&mut input) {}
    if let Ok(cell) = <&[u8;509]>::try_from(data) { let _ = veilpath::cell::RelayMessage::decode(cell); }
    let _ = veilpath::circuit::parse_resolved(data);
    let _ = veilpath::directory::parse_microdescriptors(data);
    let _ = veilpath::link::verify_certs(data, &[], veilpath::types::Fingerprint([0;20]), &[0;32], 0);
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = veilpath::relay::Protocols::parse(s);
        let _ = veilpath::relay::ExitPolicy::parse(s);
        let _ = veilpath::relay::Target::new(s, 443);
    }
});
