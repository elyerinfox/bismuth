//! Allocation-free layer-2 bridge and packet-hook adapter.
//!
//! The bridge is a small learning switch sized for a microcontroller:
//!
//! * fixed MAC table with aging and oldest-entry replacement;
//! * unicast forwarding, unknown-unicast flooding, broadcast/multicast flooding;
//! * ingress filtering (never forward back out the ingress port);
//! * broadcast/unknown-unicast storm control;
//! * `flush()` for root/parent changes;
//! * per-port health and counters.
//!
//! It operates on borrowed Ethernet frames and returns a `FrameAction`; the
//! caller owns the frame buffers and the actual transmit calls.
//!
//! With the `net-bridge` feature, [`BridgeHook`] adapts the bridge to the
//! network core's [`PacketHook`](crate::net::PacketHook), using `net::transmit`
//! and `TX_POOL`. This is suitable for Ethernet switches, Ethernet-to-radio
//! bridges and software switches.
//!
//! Classification: L3 services · net: bridge · safe · net-bridge

use crate::net::HwAddr;

/// Timestamp sentinel for an entry that was invalidated (port down/aged).
const INVALID_TS: u64 = u64::MAX;

fn is_zero(mac: &HwAddr) -> bool {
    mac.0 == [0u8; 6]
}

fn is_multicast(mac: &HwAddr) -> bool {
    mac.0[0] & 1 != 0
}

fn is_broadcast(mac: &HwAddr) -> bool {
    mac.0 == [0xff; 6]
}

/// A bridge port. Ports are local to one bridge, not global interface ids.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PortId(pub u8);

impl PortId {
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

/// Bitmask of up to 32 ports.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PortMask(pub u32);

impl PortMask {
    pub const fn empty() -> Self {
        Self(0)
    }

    pub const fn single(port: PortId) -> Self {
        Self(1u32 << (port.0 as u32 & 31))
    }

    pub fn insert(&mut self, port: PortId) {
        self.0 |= 1u32 << (port.0 as u32 & 31);
    }

    pub fn remove(&mut self, port: PortId) {
        self.0 &= !(1u32 << (port.0 as u32 & 31));
    }

    pub fn contains(self, port: PortId) -> bool {
        self.0 & (1u32 << (port.0 as u32 & 31)) != 0
    }

    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub fn count(self) -> u32 {
        self.0.count_ones()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropReason {
    ShortFrame,
    InvalidSource,
    SamePort,
    StormControl,
    NoEgressPort,
    TableFull,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameAction {
    /// Destination is the bridge's own MAC; deliver locally.
    Local,
    /// Send to one egress port.
    Forward { egress: PortId },
    /// Send to every port in the mask except the ingress port.
    Flood { egress: PortMask },
    /// Drop the frame.
    Drop { reason: DropReason },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MacEntry {
    pub mac: HwAddr,
    pub port: PortId,
    pub last_seen_ms: u64,
    pub static_entry: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BridgeStats {
    pub rx_frames: u32,
    pub forwarded_unicast: u32,
    pub flooded_unknown_unicast: u32,
    pub flooded_multicast: u32,
    pub local: u32,
    pub dropped_short: u32,
    pub dropped_same_port: u32,
    pub dropped_storm: u32,
    pub dropped_no_port: u32,
    pub learned: u32,
    pub aged: u32,
    pub flushed: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct L2Config {
    /// MAC learning age.
    pub mac_aging_ms: u64,
    /// Maximum broadcast/unknown-unicast frames per second. Zero disables the
    /// limiter.
    pub flood_rate_pps: u32,
    /// Token bucket burst size.
    pub flood_burst: u32,
    /// Drop a frame whose destination is on the ingress port. Enabled by
    /// default: a bridge must not hairpin.
    pub filter_same_port: bool,
}

impl L2Config {
    pub const DEFAULT: Self = Self {
        mac_aging_ms: 300_000,
        flood_rate_pps: 100,
        flood_burst: 200,
        filter_same_port: true,
    };
}

impl Default for L2Config {
    fn default() -> Self {
        Self::DEFAULT
    }
}

struct TokenBucket {
    tokens: u32,
    last_refill_ms: u64,
}

impl TokenBucket {
    const fn new(burst: u32) -> Self {
        Self {
            tokens: burst,
            last_refill_ms: 0,
        }
    }

    fn allow(&mut self, now_ms: u64, config: &L2Config) -> bool {
        if config.flood_rate_pps == 0 {
            return true;
        }
        let elapsed = now_ms.saturating_sub(self.last_refill_ms);
        let add = (elapsed.saturating_mul(u64::from(config.flood_rate_pps)) / 1000)
            .min(u64::from(u32::MAX)) as u32;
        self.tokens = self
            .tokens
            .saturating_add(add)
            .min(config.flood_burst.max(1));
        self.last_refill_ms = now_ms;
        if self.tokens == 0 {
            return false;
        }
        self.tokens -= 1;
        true
    }
}

/// A fixed-capacity learning bridge.
pub struct L2Bridge<const P: usize, const M: usize> {
    bridge_mac: HwAddr,
    config: L2Config,
    ports: [bool; P],
    mac_table: [Option<MacEntry>; M],
    flood_bucket: TokenBucket,
    pub stats: BridgeStats,
}

impl<const P: usize, const M: usize> L2Bridge<P, M> {
    pub const fn new(bridge_mac: HwAddr, config: L2Config) -> Self {
        // A 32-bit port mask is the hard limit of `PortMask`.
        assert!(P <= 32, "L2Bridge supports at most 32 ports");
        Self {
            bridge_mac,
            config,
            ports: [true; P],
            mac_table: [None; M],
            flood_bucket: TokenBucket::new(if config.flood_burst == 0 {
                1
            } else {
                config.flood_burst
            }),
            stats: BridgeStats {
                rx_frames: 0,
                forwarded_unicast: 0,
                flooded_unknown_unicast: 0,
                flooded_multicast: 0,
                local: 0,
                dropped_short: 0,
                dropped_same_port: 0,
                dropped_storm: 0,
                dropped_no_port: 0,
                learned: 0,
                aged: 0,
                flushed: 0,
            },
        }
    }

    pub fn bridge_mac(&self) -> HwAddr {
        self.bridge_mac
    }

    pub fn config(&self) -> L2Config {
        self.config
    }

    pub fn set_port_up(&mut self, port: PortId, up: bool) {
        if let Some(slot) = self.ports.get_mut(port.index()) {
            *slot = up;
            if !up {
                // Do not send to a down port; forget entries learned there.
                for entry in self.mac_table.iter_mut().flatten() {
                    if entry.port == port {
                        entry.last_seen_ms = INVALID_TS;
                    }
                }
            }
        }
    }

    pub fn port_up(&self, port: PortId) -> bool {
        self.ports.get(port.index()).copied().unwrap_or(false)
    }

    /// Drop the dynamic MAC table. Call this on a root or parent change so
    /// stale forwarding entries do not send traffic into the old tree.
    pub fn flush(&mut self) {
        for entry in self.mac_table.iter_mut() {
            *entry = None;
        }
        self.stats.flushed = self.stats.flushed.saturating_add(1);
        self.flood_bucket = TokenBucket::new(self.config.flood_burst.max(1));
    }

    /// Age out entries. Returns how many were removed.
    pub fn age(&mut self, now_ms: u64) -> usize {
        let mut removed = 0;
        for entry in self.mac_table.iter_mut().flatten() {
            if !entry.static_entry
                && now_ms.saturating_sub(entry.last_seen_ms) > self.config.mac_aging_ms
            {
                entry.last_seen_ms = INVALID_TS;
                removed += 1;
            }
        }
        self.stats.aged = self.stats.aged.saturating_add(removed as u32);
        removed
    }

    pub fn lookup(&self, mac: HwAddr) -> Option<MacEntry> {
        self.mac_table
            .iter()
            .flatten()
            .find(|entry| entry.mac == mac && entry.last_seen_ms != INVALID_TS)
            .copied()
    }

    /// Process one received Ethernet frame.
    ///
    /// The caller passes the full frame (destination MAC first). The returned
    /// action refers to the caller's frame buffer; for `Flood`, the caller
    /// must copy it to more than one port if it wants to preserve the original.
    pub fn receive(&mut self, now_ms: u64, ingress: PortId, frame: &[u8]) -> FrameAction {
        self.stats.rx_frames = self.stats.rx_frames.saturating_add(1);

        if frame.len() < 14 {
            self.stats.dropped_short = self.stats.dropped_short.saturating_add(1);
            return FrameAction::Drop {
                reason: DropReason::ShortFrame,
            };
        }
        let Ok(dst_bytes) = <[u8; 6]>::try_from(&frame[0..6]) else {
            self.stats.dropped_short = self.stats.dropped_short.saturating_add(1);
            return FrameAction::Drop {
                reason: DropReason::ShortFrame,
            };
        };
        let dst = HwAddr(dst_bytes);
        let Ok(src_bytes) = <[u8; 6]>::try_from(&frame[6..12]) else {
            self.stats.dropped_short = self.stats.dropped_short.saturating_add(1);
            return FrameAction::Drop {
                reason: DropReason::ShortFrame,
            };
        };

        let src = HwAddr(src_bytes);
        if is_zero(&src) || is_multicast(&src) {
            self.stats.dropped_short = self.stats.dropped_short.saturating_add(1);
            return FrameAction::Drop {
                reason: DropReason::InvalidSource,
            };
        }

        if !self.port_up(ingress) {
            self.stats.dropped_no_port = self.stats.dropped_no_port.saturating_add(1);
            return FrameAction::Drop {
                reason: DropReason::NoEgressPort,
            };
        }

        self.learn(now_ms, src, ingress);

        if dst == self.bridge_mac {
            self.stats.local = self.stats.local.saturating_add(1);
            return FrameAction::Local;
        }

        if is_multicast(&dst) || is_broadcast(&dst) {
            return self.flood(now_ms, ingress, true);
        }

        match self.lookup(dst) {
            Some(entry) if entry.port == ingress => {
                if self.config.filter_same_port {
                    self.stats.dropped_same_port = self.stats.dropped_same_port.saturating_add(1);
                    FrameAction::Drop {
                        reason: DropReason::SamePort,
                    }
                } else {
                    FrameAction::Forward { egress: entry.port }
                }
            }
            Some(entry) if self.port_up(entry.port) => {
                self.stats.forwarded_unicast = self.stats.forwarded_unicast.saturating_add(1);
                FrameAction::Forward { egress: entry.port }
            }
            _ => self.flood(now_ms, ingress, false),
        }
    }

    fn learn(&mut self, now_ms: u64, mac: HwAddr, port: PortId) {
        for entry in self.mac_table.iter_mut().flatten() {
            if entry.mac == mac {
                entry.port = port;
                entry.last_seen_ms = now_ms;
                return;
            }
        }

        for entry in self.mac_table.iter_mut() {
            if entry.is_none() {
                *entry = Some(MacEntry {
                    mac,
                    port,
                    last_seen_ms: now_ms,
                    static_entry: false,
                });
                self.stats.learned = self.stats.learned.saturating_add(1);
                return;
            }
        }

        // Full table: replace the oldest dynamic entry.
        let mut oldest: Option<(usize, u64)> = None;
        for (index, entry) in self.mac_table.iter().enumerate() {
            let Some(entry) = entry else { continue };
            if entry.static_entry {
                continue;
            }
            if oldest
                .map(|(_, age)| entry.last_seen_ms < age)
                .unwrap_or(true)
            {
                oldest = Some((index, entry.last_seen_ms));
            }
        }
        if let Some((index, _)) = oldest {
            self.mac_table[index] = Some(MacEntry {
                mac,
                port,
                last_seen_ms: now_ms,
                static_entry: false,
            });
            self.stats.learned = self.stats.learned.saturating_add(1);
        }
    }

    fn flood(&mut self, now_ms: u64, ingress: PortId, multicast: bool) -> FrameAction {
        let mut egress = PortMask::empty();
        for (index, up) in self.ports.iter().enumerate() {
            if *up {
                let port = PortId(index as u8);
                if port != ingress {
                    egress.insert(port);
                }
            }
        }
        if egress.is_empty() {
            self.stats.dropped_no_port = self.stats.dropped_no_port.saturating_add(1);
            return FrameAction::Drop {
                reason: DropReason::NoEgressPort,
            };
        }
        if !self.flood_bucket.allow(now_ms, &self.config) {
            self.stats.dropped_storm = self.stats.dropped_storm.saturating_add(1);
            return FrameAction::Drop {
                reason: DropReason::StormControl,
            };
        }
        if multicast {
            self.stats.flooded_multicast = self.stats.flooded_multicast.saturating_add(1);
        } else {
            self.stats.flooded_unknown_unicast =
                self.stats.flooded_unknown_unicast.saturating_add(1);
        }
        FrameAction::Flood { egress }
    }
}

// ---------------------------------------------------------------------------
// Bismuth network-core adapter
// ---------------------------------------------------------------------------

use crate::Timeout;
use crate::net::{self, Dir, IfIndex, PacketBuf, PacketHook, TX_POOL, Verdict};
use crate::sync::Mutex;

/// A `PacketHook` that bridges a fixed set of Bismuth interfaces.
///
/// `ports[i]` corresponds to `PortId(i)` in the bridge. Attach it to every
/// bridge port with `net::attach_hook(port, Dir::In, &HOOK)`.
pub struct BridgeHook<const P: usize, const M: usize> {
    ports: [IfIndex; P],
    bridge: Mutex<L2Bridge<P, M>>,
}

impl<const P: usize, const M: usize> BridgeHook<P, M> {
    pub const fn new(ports: [IfIndex; P], bridge_mac: HwAddr, config: L2Config) -> Self {
        Self {
            ports,
            bridge: Mutex::new(L2Bridge::new(bridge_mac, config)),
        }
    }

    /// Pure routing decision used by both the hook and tests.
    pub fn route(&self, now_ms: u64, ingress: IfIndex, frame: &[u8]) -> FrameAction {
        let Some(index) = self.ports.iter().position(|port| *port == ingress) else {
            return FrameAction::Drop {
                reason: DropReason::NoEgressPort,
            };
        };
        let Ok(mut bridge) = self.bridge.lock() else {
            return FrameAction::Drop {
                reason: DropReason::NoEgressPort,
            };
        };
        bridge.receive(now_ms, PortId(index as u8), frame)
    }

    fn egress_ifindex(&self, port: PortId) -> Option<IfIndex> {
        self.ports.get(port.index()).copied()
    }
}

impl<const P: usize, const M: usize> PacketHook for BridgeHook<P, M> {
    fn name(&self) -> &'static str {
        "l2-bridge"
    }

    fn on_packet(&self, dir: Dir, ifindex: IfIndex, pkt: PacketBuf) -> Verdict {
        if dir != Dir::In {
            return Verdict::Pass(pkt);
        }
        let now = crate::kernel::time::ms_since_boot();
        let action = self.route(now, ifindex, pkt.data());
        match action {
            FrameAction::Local => Verdict::Pass(pkt),
            FrameAction::Drop { .. } => Verdict::Drop,
            FrameAction::Forward { egress } => {
                let Some(out) = self.egress_ifindex(egress) else {
                    return Verdict::Drop;
                };
                match net::transmit(out, pkt) {
                    Ok(()) => Verdict::Consumed,
                    Err(_) => Verdict::Drop,
                }
            }
            FrameAction::Flood { egress } => {
                // Copy for every egress; the original is dropped. This keeps
                // ownership simple and lets the packet pool apply backpressure.
                let data = pkt.data();
                for port in port_iter(egress) {
                    let Some(out) = self.egress_ifindex(port) else {
                        continue;
                    };
                    let Ok(copy) = TX_POOL.alloc_from(data, Timeout::NoWait) else {
                        continue;
                    };
                    let _ = net::transmit(out, copy);
                }
                Verdict::Consumed
            }
        }
    }
}

fn port_iter(mask: PortMask) -> impl Iterator<Item = PortId> {
    (0..32u8)
        .map(PortId)
        .filter(move |port| mask.contains(*port))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mac(last: u8) -> HwAddr {
        HwAddr([0x02, 0, 0, 0, 0, last])
    }

    fn frame(dst: HwAddr, src: HwAddr) -> [u8; 18] {
        let mut frame = [0u8; 18];
        frame[0..6].copy_from_slice(&dst.0);
        frame[6..12].copy_from_slice(&src.0);
        frame[12..14].copy_from_slice(&[0x08, 0x00]);
        frame[14..18].copy_from_slice(b"data");
        frame
    }

    fn broadcast(src: HwAddr) -> [u8; 18] {
        frame(HwAddr([0xff; 6]), src)
    }

    fn bridge() -> L2Bridge<4, 8> {
        L2Bridge::new(mac(0xaa), L2Config::default())
    }

    #[test]
    fn learns_and_forwards_unicast() {
        let mut bridge = bridge();
        // First frame is unknown: flood to every other port.
        let first = frame(mac(2), mac(1));
        assert_eq!(
            bridge.receive(0, PortId(0), &first),
            FrameAction::Flood {
                egress: PortMask(0b1110)
            }
        );
        assert_eq!(bridge.lookup(mac(1)).unwrap().port, PortId(0));

        // A frame from port 1 to a learned host on port 0 goes only there.
        let second = frame(mac(1), mac(2));
        assert_eq!(
            bridge.receive(1, PortId(1), &second),
            FrameAction::Forward { egress: PortId(0) }
        );
        assert_eq!(bridge.lookup(mac(2)).unwrap().port, PortId(1));
    }

    #[test]
    fn broadcast_floods_all_other_ports() {
        let mut bridge = bridge();
        let bcast = broadcast(mac(1));
        assert_eq!(
            bridge.receive(0, PortId(1), &bcast),
            FrameAction::Flood {
                egress: PortMask(0b1101)
            }
        );
    }

    #[test]
    fn same_port_is_filtered() {
        let mut bridge = bridge();
        let first = frame(mac(2), mac(1));
        bridge.receive(0, PortId(0), &first);
        let same = frame(mac(1), mac(2));
        bridge.receive(0, PortId(0), &same);
        // The destination is on the ingress port; do not hairpin.
        let same = frame(mac(1), mac(2));
        assert_eq!(
            bridge.receive(0, PortId(0), &same),
            FrameAction::Drop {
                reason: DropReason::SamePort
            }
        );
    }

    #[test]
    fn aging_removes_dynamic_entries() {
        let mut bridge = bridge();
        let first = frame(mac(2), mac(1));
        bridge.receive(0, PortId(0), &first);
        assert!(bridge.lookup(mac(1)).is_some());
        assert_eq!(bridge.age(400_000), 1);
        assert!(bridge.lookup(mac(1)).is_none());
    }

    #[test]
    fn flush_drops_stale_forwarding() {
        let mut bridge = bridge();
        let first = frame(mac(2), mac(1));
        bridge.receive(0, PortId(0), &first);
        bridge.flush();
        assert!(bridge.lookup(mac(1)).is_none());
        // The next frame for that MAC is unknown and floods.
        let again = frame(mac(1), mac(2));
        assert!(matches!(
            bridge.receive(1, PortId(1), &again),
            FrameAction::Flood { .. }
        ));
    }

    #[test]
    fn local_mac_is_delivered_locally() {
        let mut bridge = bridge();
        let local = frame(bridge.bridge_mac(), mac(1));
        assert_eq!(bridge.receive(0, PortId(0), &local), FrameAction::Local);
    }

    #[test]
    fn storm_control_drops_excess_broadcast() {
        let mut bridge = L2Bridge::<4, 8>::new(
            mac(0xaa),
            L2Config {
                flood_rate_pps: 1,
                flood_burst: 1,
                ..L2Config::default()
            },
        );
        let bcast = broadcast(mac(1));
        assert!(matches!(
            bridge.receive(0, PortId(0), &bcast),
            FrameAction::Flood { .. }
        ));
        assert_eq!(
            bridge.receive(0, PortId(0), &bcast),
            FrameAction::Drop {
                reason: DropReason::StormControl
            }
        );
    }

    #[test]
    fn down_port_is_not_used() {
        let mut bridge = bridge();
        bridge.set_port_up(PortId(1), false);
        let first = frame(mac(2), mac(1));
        bridge.receive(0, PortId(0), &first);
        let to_down = frame(mac(1), mac(2));
        assert_eq!(
            bridge.receive(0, PortId(1), &to_down),
            FrameAction::Drop {
                reason: DropReason::NoEgressPort
            }
        );
    }

    #[test]
    fn short_and_invalid_frames_are_dropped() {
        let mut bridge = bridge();
        assert_eq!(
            bridge.receive(0, PortId(0), &[0u8; 10]),
            FrameAction::Drop {
                reason: DropReason::ShortFrame
            }
        );
        let mut bad = frame(mac(2), mac(1));
        bad[6] = 0x01; // multicast source
        assert_eq!(
            bridge.receive(0, PortId(0), &bad),
            FrameAction::Drop {
                reason: DropReason::InvalidSource
            }
        );
    }
}

#[cfg(test)]
mod hook_tests {
    use super::*;
    use crate::net::SoftRing;
    use crate::net::device::{FrameDevice, HwAddr, NetCaps, NetDevInfo};
    use crate::{Stack, sim, task};
    use std::sync::Mutex as StdMutex;

    static INJECT_STACK: Stack<2048> = Stack::new();

    struct TestPort {
        name: &'static str,
        mac: HwAddr,
        rx: StdMutex<Vec<Vec<u8>>>,
        tx: StdMutex<Vec<Vec<u8>>>,
    }

    impl TestPort {
        const fn new(name: &'static str, mac: [u8; 6]) -> Self {
            Self {
                name,
                mac: HwAddr(mac),
                rx: StdMutex::new(Vec::new()),
                tx: StdMutex::new(Vec::new()),
            }
        }
    }

    impl FrameDevice for TestPort {
        fn info(&self) -> NetDevInfo {
            NetDevInfo {
                name: self.name,
                mtu: 1500,
                caps: NetCaps::NONE,
                rx_ring: 4,
            }
        }

        fn hw_addr(&self) -> HwAddr {
            self.mac
        }

        fn recv(&self, buf: &mut [u8]) -> Option<usize> {
            let mut rx = self.rx.lock().unwrap();
            if rx.is_empty() {
                return None;
            }
            let frame = rx.remove(0);
            if frame.len() > buf.len() {
                return None;
            }
            buf[..frame.len()].copy_from_slice(&frame);
            Some(frame.len())
        }

        fn send(&self, frame: &[u8]) -> Result<(), crate::Error> {
            self.tx.lock().unwrap().push(frame.to_vec());
            Ok(())
        }

        fn stop(&self) {
            self.rx.lock().unwrap().clear();
            self.tx.lock().unwrap().clear();
        }
    }

    static PORT_A: SoftRing<TestPort, 4> =
        SoftRing::new(TestPort::new("bridge-a", [0x02, 0, 0, 0, 0, 0x0A]));
    static PORT_B: SoftRing<TestPort, 4> =
        SoftRing::new(TestPort::new("bridge-b", [0x02, 0, 0, 0, 0, 0x0B]));
    static BRIDGE: BridgeHook<2, 8> = BridgeHook::new(
        [IfIndex(0), IfIndex(1)],
        HwAddr([0u8; 6]),
        L2Config::DEFAULT,
    );

    fn frame(dst: [u8; 6], src: [u8; 6]) -> Vec<u8> {
        let mut f = Vec::new();
        f.extend_from_slice(&dst);
        f.extend_from_slice(&src);
        f.extend_from_slice(&[0x08, 0x00]);
        f.extend_from_slice(b"payload");
        f
    }

    fn inject(_: usize) {
        let a = [0x02, 0, 0, 0, 0, 0x01];
        let b = [0x02, 0, 0, 0, 0, 0x02];
        PORT_A.inner().rx.lock().unwrap().push(frame(b, a));
        net::schedule();
        task::sleep_ticks(20);
        let tx = PORT_B.inner().tx.lock().unwrap();
        assert_eq!(tx.len(), 1, "bridge did not transmit on port B");
        assert_eq!(tx[0][0..6], b);
        assert_eq!(tx[0][6..12], a);
    }

    #[test]
    fn packet_hook_forwards_between_registered_interfaces() {
        sim::run_to_completion(|| {
            let a = net::register("bridge-a", &PORT_A).unwrap();
            let b = net::register("bridge-b", &PORT_B).unwrap();
            assert_eq!(a, IfIndex(0));
            assert_eq!(b, IfIndex(1));
            net::attach_hook(a, Dir::In, &BRIDGE).unwrap();
            net::attach_hook(b, Dir::In, &BRIDGE).unwrap();
            net::start().unwrap();
            task::Builder::new("inject")
                .priority(6)
                .stack(&INJECT_STACK)
                .spawn(inject, 0)
                .unwrap();
        });
    }
}
