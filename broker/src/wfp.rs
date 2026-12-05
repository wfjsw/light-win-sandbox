//! WFP gate for the `--net` kernel axis.
//!
//! Filters are keyed on the worker token's per-run **group** through the
//! `ALE_USER_ID` condition, whose value is a security descriptor the engine runs
//! an access check against (not SID equality). Everything lives in a dynamic
//! engine session owned by the broker: closing the handle removes every filter,
//! which is the crash-safe teardown. The gate is opened before the worker exists
//! and only committed when every filter was accepted.
//!
//! Only literal IPv4 address rules are enforced here; name rules stay a hook
//! concern (WFP has no names).

use std::ffi::c_void;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU64, Ordering};

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform as w;
use windows_sys::Win32::Security::PSECURITY_DESCRIPTOR;


const RPC_C_AUTHN_WINNT: u32 = 10;
const SUBLAYER: GUID = GUID::from_u128(0x5b8f_5a11_9b0e_4a58_a5c3_2b1f3a7d9e01);
const WEIGHT_BLOCK: u64 = 0x100;
const WEIGHT_LOOP: u64 = 0x200;
const WEIGHT_DNS: u64 = 0x280;
const WEIGHT_ALLOW: u64 = 0x300;
const WEIGHT_DENY: u64 = 0x800;
const WEIGHT_NAME: u64 = 0x10_0000;

/// Self-relative SD whose DACL grants `FWP_ACTRL_MATCH_FILTER` to `sid`. That is
/// what the ALE access-checks the token against.
fn discriminator(sid: &[u8]) -> Vec<u8> {
    let ace = 8 + sid.len();
    let dacl = 8 + ace;
    let mut sd = vec![0u8; 20 + dacl];
    sd[0] = 1; // revision
    sd[2..4].copy_from_slice(&0x8004u16.to_le_bytes()); // self-relative | dacl present
    sd[16..20].copy_from_slice(&20u32.to_le_bytes()); // dacl offset
    sd[20] = 2; // acl revision
    sd[22..24].copy_from_slice(&(dacl as u16).to_le_bytes());
    sd[24..26].copy_from_slice(&1u16.to_le_bytes()); // ace count
    let a = 28;
    sd[a + 2..a + 4].copy_from_slice(&(ace as u16).to_le_bytes());
    sd[a + 4..a + 8].copy_from_slice(&w::FWP_ACTRL_MATCH_FILTER.to_le_bytes());
    sd[a + 8..].copy_from_slice(sid);
    sd
}

fn v_u8(x: u8) -> w::FWP_CONDITION_VALUE0 {
    let mut v: w::FWP_CONDITION_VALUE0 = unsafe { std::mem::zeroed() };
    v.r#type = w::FWP_UINT8;
    unsafe { v.Anonymous.uint8 = x };
    v
}
fn v_u16(x: u16) -> w::FWP_CONDITION_VALUE0 {
    let mut v: w::FWP_CONDITION_VALUE0 = unsafe { std::mem::zeroed() };
    v.r#type = w::FWP_UINT16;
    unsafe { v.Anonymous.uint16 = x };
    v
}
fn v_u32(x: u32) -> w::FWP_CONDITION_VALUE0 {
    let mut v: w::FWP_CONDITION_VALUE0 = unsafe { std::mem::zeroed() };
    v.r#type = w::FWP_UINT32;
    unsafe { v.Anonymous.uint32 = x };
    v
}
fn v_v4(addr: u32) -> w::FWP_CONDITION_VALUE0 {
    let mut mask = w::FWP_V4_ADDR_AND_MASK { addr, mask: u32::MAX };
    let mut v: w::FWP_CONDITION_VALUE0 = unsafe { std::mem::zeroed() };
    v.r#type = w::FWP_V4_ADDR_MASK;
    unsafe { v.Anonymous.v4AddrMask = &mut mask };
    v
}
fn v_sd(blob: *mut w::FWP_BYTE_BLOB) -> w::FWP_CONDITION_VALUE0 {
    let mut v: w::FWP_CONDITION_VALUE0 = unsafe { std::mem::zeroed() };
    v.r#type = w::FWP_SECURITY_DESCRIPTOR_TYPE;
    unsafe { v.Anonymous.sd = blob };
    v
}

fn cond(field: GUID, m: w::FWP_MATCH_TYPE, value: w::FWP_CONDITION_VALUE0) -> w::FWPM_FILTER_CONDITION0 {
    w::FWPM_FILTER_CONDITION0 { fieldKey: field, matchType: m, conditionValue: value }
}

pub struct Gate {
    engine: HANDLE,
    sid: Vec<u8>,
    sid_text: String,
    next: AtomicU64,
}

impl Gate {
    /// Opens the engine, installs the base rule set from `rules` and commits.
    /// Every step fails closed: an error leaves no filter behind.
    pub fn open(sid: &[u8], sid_text: &str, deny_all: bool, rules: &[(String, Option<u16>, bool)]) -> Result<Gate, String> {
        let mut session: w::FWPM_SESSION0 = unsafe { std::mem::zeroed() };
        session.flags = w::FWPM_SESSION_FLAG_DYNAMIC;
        session.txnWaitTimeoutInMSec = 5_000;
        let mut engine: HANDLE = std::ptr::null_mut();
        let rc = unsafe { w::FwpmEngineOpen0(std::ptr::null(), RPC_C_AUTHN_WINNT, std::ptr::null(), &session, &mut engine) };
        if rc != 0 {
            return Err(if rc == 5 {
                "FwpmEngineOpen: access denied (WFP needs elevation, run elevated)".to_string()
            } else {
                format!("FwpmEngineOpen: {rc}")
            });
        }
        let gate = Gate { engine, sid: sid.to_vec(), sid_text: sid_text.to_string(), next: AtomicU64::new(0) };
        if let Err(e) = gate.install(deny_all, rules) {
            unsafe { w::FwpmEngineClose0(engine) };
            return Err(e);
        }
        Ok(gate)
    }

    pub fn sid_text(&self) -> &str {
        &self.sid_text
    }

    fn install(&self, deny_all: bool, rules: &[(String, Option<u16>, bool)]) -> Result<(), String> {
        let name: Vec<u16> = "sbx broker net\0".encode_utf16().collect();
        let rc = unsafe { w::FwpmTransactionBegin0(self.engine, 0) };
        if rc != 0 {
            return Err(format!("FwpmTransactionBegin: {rc}"));
        }
        let mut sub: w::FWPM_SUBLAYER0 = unsafe { std::mem::zeroed() };
        sub.subLayerKey = SUBLAYER;
        sub.displayData.name = name.as_ptr() as *mut u16;
        sub.weight = u16::MAX;
        let rc = unsafe { w::FwpmSubLayerAdd0(self.engine, &sub, std::ptr::null_mut()) };
        if rc != 0 {
            unsafe { w::FwpmTransactionAbort0(self.engine) };
            return Err(format!("FwpmSubLayerAdd: {rc}"));
        }

        let sd = discriminator(&self.sid);
        let mut blob = w::FWP_BYTE_BLOB { size: sd.len() as u32, data: sd.as_ptr() as *mut u8 };
        let mut who = || cond(w::FWPM_CONDITION_ALE_USER_ID, w::FWP_MATCH_EQUAL, v_sd(&mut blob));

        let layers = [
            ("connect4", w::FWPM_LAYER_ALE_AUTH_CONNECT_V4),
            ("connect6", w::FWPM_LAYER_ALE_AUTH_CONNECT_V6),
            ("recv4", w::FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4),
            ("recv6", w::FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6),
        ];
        if deny_all {
            for (label, layer) in layers {
                self.add(label, layer, w::FWP_ACTION_BLOCK, WEIGHT_BLOCK, &mut [who()])?;
            }
            // Loopback and DNS stay open so names can resolve and local IPC works.
            for (label, layer) in layers {
                let mut c = [cond(w::FWPM_CONDITION_FLAGS, w::FWP_MATCH_FLAGS_ALL_SET, v_u32(w::FWP_CONDITION_FLAG_IS_LOOPBACK))];
                self.add(label, layer, w::FWP_ACTION_PERMIT, WEIGHT_LOOP, &mut c)?;
            }
            for (label, layer) in layers[..2].iter() {
                for proto in [6u8 /* TCP */, 17u8 /* UDP */] {
                    let mut c = [who(), cond(w::FWPM_CONDITION_IP_PROTOCOL, w::FWP_MATCH_EQUAL, v_u8(proto)), cond(
                        w::FWPM_CONDITION_IP_REMOTE_PORT,
                        w::FWP_MATCH_EQUAL,
                        v_u16(53),
                    )];
                    self.add(label, *layer, w::FWP_ACTION_PERMIT, WEIGHT_DNS, &mut c)?;
                }
            }
        }

        for (i, (host, port, allow)) in rules.iter().enumerate() {
            let Ok(ip) = host.parse::<Ipv4Addr>() else {
                eprintln!("[wfp] no kernel form for {host:?}, hook only");
                continue;
            };
            let mut c = vec![who(), cond(w::FWPM_CONDITION_IP_REMOTE_ADDRESS, w::FWP_MATCH_EQUAL, v_v4(u32::from_be_bytes(ip.octets()).swap_bytes()))];
            if let Some(port) = port {
                c.push(cond(w::FWPM_CONDITION_IP_REMOTE_PORT, w::FWP_MATCH_EQUAL, v_u16(*port)));
            }
            let (action, weight) = if *allow {
                (w::FWP_ACTION_PERMIT, WEIGHT_ALLOW + i as u64)
            } else {
                (w::FWP_ACTION_BLOCK, WEIGHT_DENY + i as u64)
            };
            self.add("policy4", w::FWPM_LAYER_ALE_AUTH_CONNECT_V4, action, weight, &mut c)?;
        }

        let rc = unsafe { w::FwpmTransactionCommit0(self.engine) };
        if rc != 0 {
            unsafe { w::FwpmTransactionAbort0(self.engine) };
            return Err(format!("FwpmTransactionCommit: {rc}"));
        }
        Ok(())
    }

    fn add(&self, label: &'static str, layer: GUID, action: w::FWP_ACTION_TYPE, weight: u64, conds: &mut [w::FWPM_FILTER_CONDITION0]) -> Result<(), String> {
        let name: Vec<u16> = format!("sbx-{label}\0").encode_utf16().collect();
        let mut filter: w::FWPM_FILTER0 = unsafe { std::mem::zeroed() };
        let mut weight = weight;
        filter.displayData.name = name.as_ptr() as *mut u16;
        filter.layerKey = layer;
        filter.subLayerKey = SUBLAYER;
        filter.weight.r#type = w::FWP_UINT64;
        unsafe { filter.weight.Anonymous.uint64 = &mut weight };
        filter.numFilterConditions = conds.len() as u32;
        filter.filterCondition = conds.as_mut_ptr();
        filter.action.r#type = action;
        let mut id = 0u64;
        let rc = unsafe { w::FwpmFilterAdd0(self.engine, &filter, std::ptr::null_mut::<c_void>() as PSECURITY_DESCRIPTOR, &mut id) };
        if rc != 0 {
            return Err(format!("FwpmFilterAdd({label}): {rc}"));
        }
        Ok(())
    }

    /// Adds allow filters for addresses a *name* rule resolved to. Best effort:
    /// failures are logged, the base block stays in force.
    pub fn allow_addrs(&self, addrs: &[String], port: u16) {
        let sd = discriminator(&self.sid);
        let mut blob = w::FWP_BYTE_BLOB { size: sd.len() as u32, data: sd.as_ptr() as *mut u8 };
        for addr in addrs {
            let Ok(ip) = addr.parse::<Ipv4Addr>() else { continue };
            let mut c = vec![
                cond(w::FWPM_CONDITION_ALE_USER_ID, w::FWP_MATCH_EQUAL, v_sd(&mut blob)),
                cond(w::FWPM_CONDITION_IP_REMOTE_ADDRESS, w::FWP_MATCH_EQUAL, v_v4(u32::from_be_bytes(ip.octets()).swap_bytes())),
                cond(w::FWPM_CONDITION_IP_REMOTE_PORT, w::FWP_MATCH_EQUAL, v_u16(port)),
            ];
            let weight = WEIGHT_NAME + self.next.fetch_add(1, Ordering::Relaxed);
            if let Err(e) = self.add("name4", w::FWPM_LAYER_ALE_AUTH_CONNECT_V4, w::FWP_ACTION_PERMIT, weight, &mut c) {
                eprintln!("[wfp] allow {ip}:{port}: {e}");
            }
        }
    }
}

impl Drop for Gate {
    fn drop(&mut self) {
        unsafe { w::FwpmEngineClose0(self.engine) };
    }
}
