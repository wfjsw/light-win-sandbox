//! The ring has to carry the largest frame a client can build, and it has to
//! stay `SLOT`-sized on both ends of a real section. A frame one byte over
//! `MAX_PAYLOAD` must be refused rather than silently truncated.

#![cfg(windows)]

use std::ffi::c_void;
use protocol::transport::{Endpoint, SIZE};

type HANDLE = *mut c_void;

#[link(name = "ntdll")]
extern "system" {
    fn NtCreateSection(
        section: *mut HANDLE,
        access: u32,
        attributes: *mut c_void,
        max_size: *mut i64,
        page_protection: u32,
        allocation: u32,
        file: HANDLE,
    ) -> i32;
    fn NtMapViewOfSection(
        section: HANDLE,
        process: HANDLE,
        base: *mut *mut c_void,
        zero: usize,
        commit: usize,
        offset: *mut i64,
        view_size: *mut usize,
        inherit: u32,
        alloc_type: u32,
        protect: u32,
    ) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateEventW(attributes: *mut c_void, manual: i32, initial: i32, name: *const u16) -> HANDLE;
    fn GetCurrentProcess() -> HANDLE;
}

fn map_twice() -> (Endpoint, Endpoint) {
    unsafe {
        let mut section: HANDLE = std::ptr::null_mut();
        let mut size: i64 = SIZE as i64;
        assert!(NtCreateSection(&mut section, 0x000F_001F, std::ptr::null_mut(), &mut size, 4, 0x0800_0000, std::ptr::null_mut()) >= 0);
        let mut views: [*mut c_void; 2] = [std::ptr::null_mut(); 2];
        for view in views.iter_mut() {
            let mut view_size = SIZE;
            let status = NtMapViewOfSection(
                section, GetCurrentProcess(), view, 0, 0, std::ptr::null_mut(), &mut view_size,
                2, 0, 4,
            );
            assert!(status >= 0 && !view.is_null(), "map: {status:#x}");
        }
        let ev_a = CreateEventW(std::ptr::null_mut(), 0, 0, std::ptr::null());
        let ev_b = CreateEventW(std::ptr::null_mut(), 0, 0, std::ptr::null());
        // a writes w2b, b reads it; ev_b wakes b, ev_a wakes a.
        let a = Endpoint::new(views[0], ev_a, ev_b, true, std::ptr::null_mut());
        let b = Endpoint::new(views[1], ev_b, ev_a, false, std::ptr::null_mut());
        a.init_header();
        (a, b)
    }
}

#[test]
fn carries_a_max_payload_frame() {
    let (a, b) = map_twice();
    let payload = vec![0xA5u8; protocol::MAX_PAYLOAD];
    let frame = protocol::Frame { kind: protocol::Kind::ObjectOpen, session: 1, req_id: 2, payload };
    let bytes = protocol::encode_frame(&frame).expect("encode");
    a.send(&bytes).expect("send");

    let mut got = Vec::new();
    b.recv(&mut got).expect("recv");
    let back = protocol::decode_frame(&got).expect("decode");
    assert_eq!(back.payload.len(), protocol::MAX_PAYLOAD);
    assert!(back.payload.iter().all(|b| *b == 0xA5));
}

#[test]
fn refuses_a_frame_over_the_cap() {
    let (_a, _b) = map_twice();
    let frame = protocol::Frame {
        kind: protocol::Kind::ObjectOpen,
        session: 0,
        req_id: 0,
        payload: vec![0; protocol::MAX_PAYLOAD + 1],
    };
    assert!(protocol::encode_frame(&frame).is_err());
}

#[test]
fn fifo_order_survives_a_burst() {
    let (a, b) = map_twice();
    let sender = std::thread::spawn(move || {
        for i in 0..protocol::transport::SLOTS as u64 * 4 {
            let frame = protocol::Frame { kind: protocol::Kind::Hello, session: i, req_id: i, payload: vec![] };
            a.send(&protocol::encode_frame(&frame).unwrap()).unwrap();
        }
    });
    for i in 0..protocol::transport::SLOTS as u64 * 4 {
        let mut got = Vec::new();
        b.recv(&mut got).unwrap();
        let frame = protocol::decode_frame(&got).unwrap();
        assert_eq!(frame.session, i, "out of order at {i}");
    }
    sender.join().unwrap();
}
