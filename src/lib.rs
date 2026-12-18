#[macro_use]
extern crate arrayref;
extern crate libc;
#[macro_use]
extern crate log;
extern crate aes_gcm;
extern crate errno;
extern crate hex;
extern crate pnet;
extern crate protobuf;
extern crate rand;
extern crate redis;
extern crate serde;
extern crate time;
extern crate toml;
extern crate tuntap; // https://github.com/ewust/tuntap.rs
extern crate zmq;

use util::precise_time_ns;

use serde::Deserialize;
use std::fs::OpenOptions;
use std::io;
use std::panic;

use std::ffi::CStr;
use std::os::raw::c_char;

use tuntap::{TunTap, IFF_TUN};

// Must go before all other modules so that the report! macro will be visible.
#[macro_use]
pub mod logging;

pub mod c_api;
pub mod elligator;
pub mod embed;
pub mod flow_tracker;
pub mod process_packet;
pub mod sessions;
pub mod signalling;
pub mod util;

use embed::{DetectorConfig, EmbedError};
use flow_tracker::{Flow, FlowTracker};
use logging::Reporter;

// Global program state for one instance of a TapDance station process.
pub struct PerCoreGlobal {
    priv_keys: Vec<[u8; 32]>,

    lcore: i32,
    pub flow_tracker: FlowTracker,

    // Rc<RefCell<>> ??
    // pub sessions: HashMap<Flow, SessionState>,
    // Just some scratch space for mio.
    //events_buf: Events,
    pub tun: TunTap,

    pub stats: PerCoreStats,

    // ZMQ socket for sending information to the dark decoy application
    zmq_sock: zmq::Socket,

    // Filter list of addresses to ignore traffic from. This primarily functions to prevent liveness
    // testing from other stations in a conjure cluster from clogging up the logs with connection
    // notifications.
    filter_list: Vec<String>,

    // If we're reading from a GRE tap, we can provide an optional offset that we read
    // into the packet (skipping the GRE header).
    gre_offset: usize,

    // Where report lines ("stats ...") go.
    reporter: Reporter,
}

// Tracking of some pretty straightforward quantities
pub struct PerCoreStats {
    pub elligator_this_period: u64,
    pub packets_this_period: u64,
    pub ipv4_packets_this_period: u64,
    pub ipv6_packets_this_period: u64,
    pub tcp_packets_this_period: u64,
    pub tls_packets_this_period: u64,
    pub bytes_this_period: u64,
    //pub reconns_this_period: u64,
    pub tls_bytes_this_period: u64,
    pub port_443_syns_this_period: u64,
    //pub cli2cov_raw_etherbytes_this_period: u64,

    // CPU time counters (cumulative)
    tot_usr_us: i64,
    tot_sys_us: i64,
    // For computing measurement duration (because period won't be exactly 1
    // sec). Value is nanoseconds since an unspecified epoch. (It's a time,
    // not a duration).
    last_measure_time: u128,

    pub not_in_tree_this_period: u64,
    pub in_tree_this_period: u64,
}

// Currently used to parse the Toml config. If this needs to play a larger role
// in the future this can be added to the PerCoreGlobal.
#[derive(Deserialize)]
struct StationConfig {
    detector_filter_list: Vec<String>,
}

pub(crate) const STATION_CONF_PATH: &str = "CJ_STATION_CONFIG";

// How the session tracker's redis ingest thread is started.
pub(crate) enum SessionStart {
    // As the C detector always has: fire and forget; a redis failure panics
    // the ingest thread only.
    Legacy,
    // Wait for the thread to connect and subscribe; a failure is an error.
    Checked,
}

// Creates and brings up tun{lcore}.
fn open_tun(lcore: i32) -> Result<TunTap, EmbedError> {
    let name = format!("tun{lcore}");
    // TunTap::new panics on names that don't fit IFNAMSIZ (16, with the NUL).
    if name.len() > 15 {
        return Err(EmbedError::InvalidArgument(format!(
            "tun interface name {name} is too long"
        )));
    }
    // TunTap::new unwraps its open of /dev/net/tun. Open it here first so a
    // missing device or permission is an error rather than a panic.
    if let Err(e) = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/net/tun")
    {
        return Err(EmbedError::Tun { name, source: e });
    }
    let tun = match panic::catch_unwind(|| TunTap::new(IFF_TUN, &name)) {
        Ok(Ok(tun)) => tun,
        Ok(Err(e)) => return Err(EmbedError::Tun { name, source: e }),
        Err(_) => {
            return Err(EmbedError::Tun {
                name,
                source: io::Error::new(io::ErrorKind::Other, "TunTap::new panicked"),
            })
        }
    };
    if let Err(e) = tun.set_up() {
        return Err(EmbedError::Tun { name, source: e });
    }
    Ok(tun)
}

impl PerCoreGlobal {
    // Sets the process-wide Flow::set_log_client from cfg.log_client_ip.
    fn new(
        the_lcore: i32,
        cfg: &DetectorConfig,
        reporter: Reporter,
        sessions: SessionStart,
    ) -> Result<PerCoreGlobal, EmbedError> {
        embed::check_zmq_endpoint(&cfg.zmq_worker_addr)?;
        let tun = open_tun(the_lcore)?;

        // Setup ZMQ
        let zmq_ctx = zmq::Context::new();
        let zmq_sock = zmq_ctx.socket(zmq::PUB).map_err(|e| EmbedError::Zmq {
            op: "create PUB socket",
            addr: cfg.zmq_worker_addr.clone(),
            source: e,
        })?;
        zmq_sock
            .connect(&cfg.zmq_worker_addr)
            .map_err(|e| EmbedError::Zmq {
                op: "connect PUB socket",
                addr: cfg.zmq_worker_addr.clone(),
                source: e,
            })?;

        // All detectors read the same configuration, so they all set this the
        // same way. It is process-wide (an atomic).
        Flow::set_log_client(cfg.log_client_ip);

        debug!("gre_offset: {}", cfg.gre_offset);

        let flow_tracker = match sessions {
            SessionStart::Legacy => FlowTracker::new(),
            SessionStart::Checked => FlowTracker::try_new(the_lcore).map_err(EmbedError::Redis)?,
        };

        Ok(PerCoreGlobal {
            priv_keys: cfg.keys.clone(),
            lcore: the_lcore,
            // sessions: HashMap::new(),
            flow_tracker,
            tun,
            stats: PerCoreStats::new(),
            zmq_sock,
            filter_list: cfg.filter_list.clone(),
            gre_offset: cfg.gre_offset,
            reporter,
        })
    }

    pub(crate) fn periodic_report(&mut self) {
        let tracked = self.flow_tracker.count_tracked_flows();
        let phantoms = self.flow_tracker.count_phantom_flows();
        self.stats
            .periodic_status_report(&mut self.reporter, tracked, phantoms);
    }

    /// Drops tracked flows and phantom sessions that have timed out.
    pub(crate) fn periodic_cleanup(&mut self) {
        self.flow_tracker.drop_all_stale_flows();
    }
}

impl PerCoreStats {
    fn new() -> PerCoreStats {
        PerCoreStats {
            elligator_this_period: 0,
            packets_this_period: 0,
            ipv4_packets_this_period: 0,
            ipv6_packets_this_period: 0,
            tcp_packets_this_period: 0,
            tls_packets_this_period: 0,
            bytes_this_period: 0,
            //reconns_this_period: 0,
            tls_bytes_this_period: 0,
            port_443_syns_this_period: 0,
            //cli2cov_raw_etherbytes_this_period: 0,
            tot_usr_us: 0,
            tot_sys_us: 0,
            last_measure_time: precise_time_ns(),

            not_in_tree_this_period: 0,
            in_tree_this_period: 0,
        }
    }
    fn periodic_status_report(
        &mut self,
        reporter: &mut Reporter,
        tracked: usize,
        dark_decoys: usize,
    ) {
        let cur_measure_time = precise_time_ns();
        let (user_secs, user_usecs, sys_secs, sys_usecs) = c_api::c_get_cpu_time();
        let user_microsecs: i64 = user_usecs + 1000000 * user_secs;
        let sys_microsecs: i64 = sys_usecs + 1000000 * sys_secs;

        /*
        let measured_dur_ns = cur_measure_time - self.last_measure_time;
        let total_cpu_usec = (user_microsecs + sys_microsecs)
                     - (self.tot_usr_us + self.tot_sys_us);
        */
        /*
        report!("status {} {} {} {} {} {} {} {} {} {} {} {} {} {} {}",
                0,
                self.packets_this_period,
                self.tls_packets_this_period,
                self.bytes_this_period,
                total_cpu_usec,
                get_rounded_time(),
                measured_dur_ns,
                util::mem_used_kb(),
                0,
                tracked,
                sessions,
                self.tls_bytes_this_period,
                self.port_443_syns_this_period,
                0,
                0);
        */
        reporter.report(&format!(
            "stats {} pkts ({} v4, {} v6) dark decoy flows {} tracked flows {} tags checked {}",
            self.packets_this_period,
            self.ipv4_packets_this_period,
            self.ipv6_packets_this_period,
            dark_decoys,
            tracked,
            self.elligator_this_period
        ));

        self.elligator_this_period = 0;
        self.packets_this_period = 0;
        self.ipv4_packets_this_period = 0;
        self.ipv6_packets_this_period = 0;
        self.tcp_packets_this_period = 0;
        self.tls_packets_this_period = 0;
        self.bytes_this_period = 0;
        //self.reconns_this_period = 0;
        self.tls_bytes_this_period = 0;
        self.port_443_syns_this_period = 0;

        self.tot_usr_us = user_microsecs;
        self.tot_sys_us = sys_microsecs;
        self.last_measure_time = cur_measure_time;

        self.not_in_tree_this_period = 0;
        self.in_tree_this_period = 0;
    }
}

///
/// # Safety
///
#[no_mangle]
pub unsafe extern "C" fn rust_periodic_report(ptr: *mut PerCoreGlobal) {
    #[allow(unused_mut)]
    let mut global = &mut *ptr;
    global.periodic_report();
}

#[repr(C)]
pub struct RustGlobalsStruct {
    global: *mut PerCoreGlobal,
}

///
/// # Safety
///
#[no_mangle]
pub unsafe extern "C" fn rust_detect_init(
    lcore_id: i32,
    station_keys: *const u8,
    numkeys: u8,
    workers_socket_addr: *const c_char,
) -> RustGlobalsStruct {
    logging::init(log::Level::Debug, lcore_id);

    // Create a slice of station keys from the pointer.
    let keys_slice = std::slice::from_raw_parts(station_keys, (numkeys as usize) * 32);

    // Collect all keys into a Vec of 32-byte arrays
    let mut keys: Vec<[u8; 32]> = Vec::with_capacity(numkeys as usize);
    for i in 0..(numkeys as usize) {
        let key = *array_ref![keys_slice, i * 32, 32];
        keys.push(key);
    }

    let s = format!("/tmp/dark-decoy-reporter-{lcore_id}.fifo");
    c_api::c_open_reporter(s);
    report!("reset");

    let addr: &CStr = CStr::from_ptr(workers_socket_addr);

    let cfg = DetectorConfig::from_env_legacy(keys, addr.to_str().unwrap().to_string())
        .expect("failed to read detector configuration");
    let global = PerCoreGlobal::new(lcore_id, &cfg, Reporter::CGlobal, SessionStart::Legacy)
        .expect("failed to initialize detector");

    debug!("Initialized rust core {}", global.lcore);

    RustGlobalsStruct {
        global: Box::into_raw(Box::new(global)),
    }
    //fail_map: unsafe { transmute(Box::new(fail_map)) },
    //cli_conf: unsafe { transmute(Box::new(cli_conf)) } }
}

// Called so we can tick the event loop forward. Must not block.
#[no_mangle]
pub extern "C" fn rust_event_loop_tick(_ptr: *mut PerCoreGlobal) {}

/// Drops TLS flows that took too long to send their first app data packet,
/// RSTs decoy flows a couple of seconds after the client's FIN, and
/// errors-out cli-stream-less sessions that took too long to get a new stream.
///
/// # Safety
///
#[no_mangle]
pub unsafe extern "C" fn rust_periodic_cleanup(ptr: *mut PerCoreGlobal) {
    #[allow(unused_mut)]
    let mut global = &mut *ptr;
    global.periodic_cleanup();

    /*
    // Any session that hangs around for 30 seconds with a None cli stream
    // should be errored out. These check events are scheduled every time a
    // stream ends (token removed from driver map).
    global.cli_ssl_driver.check_sessions_progress(&global.id2sess);
    global.cli_psv_driver.check_sessions_progress(&global.id2sess);

    // Any stream that hangs around [longer than the system's largest timeout]
    // should be treated as broken.
    global.cli_ssl_driver.check_streams_progress(&global.id2sess);
    global.cli_psv_driver.check_streams_progress(&global.id2sess);
    */
}
