//! Embedding API: run the detector from a Rust program instead of detect.c.
//!
//! detect.c runs one detector per process. A Rust host may instead run
//! several `Detector`s as threads of one process, one per worker core:
//!
//! 1. Build a `DetectorConfig` (for example with `DetectorConfig::from_env`).
//! 2. Bind the ZMQ proxy on the main thread with `ZmqProxy::bind`, then move
//!    it to a thread of its own and call `run` (or use `run_zmq_proxy`).
//! 3. For each core, create a `Detector` with `Detector::new`, move it to that
//!    core's worker thread, and from there call `process_frame` for every
//!    received frame, `periodic_cleanup` about every 100 ms and
//!    `periodic_report` every log interval.
//!
//! Nothing here panics on bad configuration or an unavailable resource; such
//! failures are returned as `EmbedError`. A `Detector` is `Send` but not shared:
//! each one must be used by one thread at a time.
//!
//! Process-wide state: whether flows are logged with their client address is
//! one process-wide setting, set by every `Detector::new` from
//! `DetectorConfig::log_client_ip` (give every detector the same value). With
//! `install_logger`, one logger is installed for the whole process by the
//! first `Detector::new`; it labels each line with the core of the detector
//! that runs on the logging thread. The C reporter in libtapdance is never used
//! here: with `reporter_fifo`, each detector opens its own fifo.

use std::env;
use std::error::Error;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use log::Level;

use logging::{self, FifoReporter, Reporter};
use PerCoreGlobal;
use SessionStart;
use StationConfig;
use STATION_CONF_PATH;

/// Default address the detectors' PUB sockets connect to, and the proxy's
/// SUB socket binds (detect.c's default for -w).
pub const DEFAULT_ZMQ_WORKER_ADDR: &str = "ipc://@detector-workers";

/// Most keys loaded from a directory (as detect.c passes to
/// td_load_station_keys).
pub const MAX_STATION_KEYS: usize = 100;

const LOG_CLIENT_IP: &str = "LOG_CLIENT_IP";
const PARSE_GRE_OFFSET: &str = "PARSE_GRE_OFFSET";

/// Errors from setting up a detector or the ZMQ proxy.
#[derive(Debug)]
pub enum EmbedError {
    /// An environment variable is missing or has an invalid value.
    Env { var: &'static str, reason: String },
    /// The station config file (CJ_STATION_CONFIG) can't be read or parsed.
    Config { path: PathBuf, reason: String },
    /// Station keys can't be loaded.
    Keys { path: PathBuf, reason: String },
    /// The tun interface can't be created or brought up.
    Tun { name: String, source: io::Error },
    /// A ZMQ operation failed.
    Zmq {
        op: &'static str,
        addr: String,
        source: zmq::Error,
    },
    /// The redis session ingest can't be started (connect or subscribe failed).
    Redis(String),
    /// An argument or configuration value is unusable.
    InvalidArgument(String),
}

impl fmt::Display for EmbedError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match *self {
            EmbedError::Env { var, ref reason } => {
                write!(f, "environment variable {var}: {reason}")
            }
            EmbedError::Config {
                ref path,
                ref reason,
            } => write!(f, "station config {}: {}", path.display(), reason),
            EmbedError::Keys {
                ref path,
                ref reason,
            } => write!(f, "station keys {}: {}", path.display(), reason),
            EmbedError::Tun {
                ref name,
                ref source,
            } => write!(f, "tun interface {name}: {source}"),
            EmbedError::Zmq {
                op,
                ref addr,
                ref source,
            } => write!(f, "zmq: {op} {addr}: {source}"),
            EmbedError::Redis(ref reason) => write!(f, "redis: {reason}"),
            EmbedError::InvalidArgument(ref reason) => write!(f, "invalid argument: {reason}"),
        }
    }
}

impl Error for EmbedError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match *self {
            EmbedError::Tun { ref source, .. } => Some(source),
            EmbedError::Zmq { ref source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Configuration of one detector. Every detector in a process normally gets
/// the same configuration.
#[derive(Clone)]
pub struct DetectorConfig {
    /// Station private keys.
    pub keys: Vec<[u8; 32]>,
    /// Detectors connect a PUB socket here. Default "ipc://@detector-workers".
    pub zmq_worker_addr: String,
    /// detector_filter_list from the station TOML config: source addresses
    /// whose traffic to a registered phantom is not forwarded.
    pub filter_list: Vec<String>,
    /// Log client addresses. Process-wide, see the module documentation.
    pub log_client_ip: bool,
    /// Bytes before the Ethernet header of each frame (a GRE header).
    pub gre_offset: usize,
    /// Install the detector's logger as the `log` global logger (and set the
    /// max level to Debug). False when the host already owns the logger; then
    /// neither the logger nor the max level is touched.
    pub install_logger: bool,
    /// Open /tmp/dark-decoy-reporter-{core}.fifo and write report lines to it,
    /// as detect.c does. When false, report lines are only logged (debug!).
    pub reporter_fifo: bool,
}

// Hand-written so that private keys never end up in logs.
impl fmt::Debug for DetectorConfig {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("DetectorConfig")
            .field("keys", &format_args!("[{} keys]", self.keys.len()))
            .field("zmq_worker_addr", &self.zmq_worker_addr)
            .field("filter_list", &self.filter_list)
            .field("log_client_ip", &self.log_client_ip)
            .field("gre_offset", &self.gre_offset)
            .field("install_logger", &self.install_logger)
            .field("reporter_fifo", &self.reporter_fifo)
            .finish()
    }
}

impl DetectorConfig {
    /// Loads the station keys from `privkey` (see `load_station_keys`) and
    /// reads what the C detector reads from the environment:
    ///
    /// - `CJ_STATION_CONFIG`: path to the station TOML config, whose
    ///   `detector_filter_list` becomes `filter_list`. Required.
    /// - `LOG_CLIENT_IP`: `true` or `false`. Missing means false (the C
    ///   detector requires it); any other value is an error.
    /// - `PARSE_GRE_OFFSET`: a non-negative integer. Missing means 0.
    ///
    /// The other fields get detect.c's defaults: `zmq_worker_addr` is
    /// "ipc://@detector-workers", `install_logger` and `reporter_fifo` are
    /// true. Never panics; nothing process-wide is changed.
    pub fn from_env(privkey: &Path) -> Result<Self, EmbedError> {
        let keys = load_station_keys(privkey)?;
        Self::from_env_with(keys, DEFAULT_ZMQ_WORKER_ADDR.to_string(), false)
    }

    /// What PerCoreGlobal::new read from the environment before this module
    /// existed, for rust_detect_init: a missing LOG_CLIENT_IP is an error, an
    /// unknown value is false, and a non-unicode PARSE_GRE_OFFSET is 0.
    pub(crate) fn from_env_legacy(
        keys: Vec<[u8; 32]>,
        zmq_worker_addr: String,
    ) -> Result<Self, EmbedError> {
        Self::from_env_with(keys, zmq_worker_addr, true)
    }

    fn from_env_with(
        keys: Vec<[u8; 32]>,
        zmq_worker_addr: String,
        legacy: bool,
    ) -> Result<Self, EmbedError> {
        // Parse toml station config to get filter list
        let conf_path = match env::var(STATION_CONF_PATH) {
            Ok(p) => PathBuf::from(p),
            Err(e) => return Err(env_error(STATION_CONF_PATH, e)),
        };
        let contents = fs::read_to_string(&conf_path).map_err(|e| EmbedError::Config {
            path: conf_path.clone(),
            reason: e.to_string(),
        })?;
        let station_config: StationConfig =
            toml::from_str(&contents).map_err(|e| EmbedError::Config {
                path: conf_path.clone(),
                reason: e.to_string(),
            })?;

        // LOG_CLIENT_IP set in conjure.conf
        let log_client_ip = match env::var(LOG_CLIENT_IP) {
            Ok(ref v) if v == "true" => true,
            Ok(ref v) if v == "false" => false,
            Ok(_) if legacy => false, // default disable
            Ok(v) => {
                return Err(EmbedError::Env {
                    var: LOG_CLIENT_IP,
                    reason: format!("{v:?} is neither \"true\" nor \"false\""),
                })
            }
            Err(env::VarError::NotPresent) if !legacy => false,
            Err(e) => return Err(env_error(LOG_CLIENT_IP, e)),
        };

        let gre_offset = match env::var(PARSE_GRE_OFFSET) {
            Ok(val) => val.parse::<usize>().map_err(|e| EmbedError::Env {
                var: PARSE_GRE_OFFSET,
                reason: format!("{val:?} is not a non-negative integer: {e}"),
            })?,
            Err(env::VarError::NotPresent) => 0,
            Err(env::VarError::NotUnicode(_)) if legacy => {
                println!("Error, can't parse PARSE_GRE_OFFSET");
                0
            }
            Err(e) => return Err(env_error(PARSE_GRE_OFFSET, e)),
        };

        Ok(DetectorConfig {
            keys,
            zmq_worker_addr,
            filter_list: station_config.detector_filter_list,
            log_client_ip,
            gre_offset,
            install_logger: true,
            reporter_fifo: true,
        })
    }
}

fn env_error(var: &'static str, e: env::VarError) -> EmbedError {
    let reason = match e {
        env::VarError::NotPresent => String::from("not set"),
        env::VarError::NotUnicode(_) => String::from("not valid unicode"),
    };
    EmbedError::Env { var, reason }
}

// Reads one key file: a 32-byte private key followed by a 32-byte public key;
// anything after that is ignored (as td_load_single_station_key does).
fn load_single_station_key(path: &Path) -> io::Result<[u8; 32]> {
    let mut f = File::open(path)?;
    let mut buf = [0u8; 64];
    f.read_exact(&mut buf)?;
    let mut key = [0u8; 32];
    key.copy_from_slice(&buf[..32]);
    Ok(key)
}

/// Loads station private keys like td_load_station_keys in loadkey.c. Each
/// key file holds a 32-byte private key followed by a 32-byte public key
/// (extra bytes are ignored). If `path` is a file, it must be a key file. If it
/// is a directory, every entry in it that reads as a key file is loaded (others,
/// such as short files or subdirectories, are skipped), at most
/// MAX_STATION_KEYS of them, and at least one must load. Unlike loadkey.c,
/// directory entries are taken in file-name order rather than readdir order.
pub fn load_station_keys(path: &Path) -> Result<Vec<[u8; 32]>, EmbedError> {
    let keys_error = |reason: String| EmbedError::Keys {
        path: path.to_path_buf(),
        reason,
    };
    let meta = fs::metadata(path).map_err(|e| keys_error(e.to_string()))?;

    if !meta.is_dir() {
        let key = load_single_station_key(path).map_err(|e| {
            keys_error(format!(
                "not a key file (32-byte private key + 32-byte public key): {e}"
            ))
        })?;
        return Ok(vec![key]);
    }

    let mut entries: Vec<PathBuf> = fs::read_dir(path)
        .map_err(|e| keys_error(e.to_string()))?
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .collect();
    entries.sort();

    let mut keys = Vec::new();
    for entry in entries {
        if keys.len() >= MAX_STATION_KEYS {
            break;
        }
        if let Ok(key) = load_single_station_key(&entry) {
            keys.push(key);
        }
    }
    if keys.is_empty() {
        return Err(keys_error(String::from("no key files in directory")));
    }
    Ok(keys)
}

// The zmq crate unwraps a CString conversion of endpoints in bind/connect, so
// reject addresses it would panic on.
pub(crate) fn check_zmq_endpoint(addr: &str) -> Result<(), EmbedError> {
    if addr.contains('\0') {
        return Err(EmbedError::InvalidArgument(format!(
            "zmq endpoint {addr:?} contains a NUL byte"
        )));
    }
    Ok(())
}

/// The ZMQ proxy that forwards registrations from the detectors to the
/// application: a SUB socket (subscribed to everything) bound on the worker
/// address and a PUB socket bound on the public address, as handle_zmq_proxy
/// in detect.c sets up.
pub struct ZmqProxy {
    // zmq::Socket keeps its context alive.
    sub: zmq::Socket,
    publ: zmq::Socket,
}

impl ZmqProxy {
    /// Binds both sockets. Returns an error rather than blocking if either
    /// can't be bound, so the caller can fail its startup on the spot.
    pub fn bind(pub_addr: &str, worker_addr: &str) -> Result<ZmqProxy, EmbedError> {
        let zerr = |op: &'static str, addr: &str| {
            let addr = addr.to_string();
            move |e: zmq::Error| EmbedError::Zmq {
                op,
                addr,
                source: e,
            }
        };
        check_zmq_endpoint(pub_addr)?;
        check_zmq_endpoint(worker_addr)?;
        let ctx = zmq::Context::new();

        let publ = ctx
            .socket(zmq::PUB)
            .map_err(zerr("create PUB socket", pub_addr))?;
        debug!("binding zmq socket to {}", pub_addr);
        publ.bind(pub_addr)
            .map_err(zerr("bind PUB socket", pub_addr))?;

        let sub = ctx
            .socket(zmq::SUB)
            .map_err(zerr("create SUB socket", worker_addr))?;
        sub.set_subscribe(b"")
            .map_err(zerr("subscribe SUB socket", worker_addr))?;
        debug!("binding zmq worker socket to {}", worker_addr);
        sub.bind(worker_addr)
            .map_err(zerr("bind SUB socket", worker_addr))?;

        Ok(ZmqProxy { sub, publ })
    }

    /// Runs the proxy on the calling thread. Blocks; returns only on error
    /// (for instance when the ZMQ context is terminated).
    pub fn run(self) -> Result<(), EmbedError> {
        zmq::proxy(&self.sub, &self.publ).map_err(|e| EmbedError::Zmq {
            op: "proxy",
            addr: String::new(),
            source: e,
        })
    }
}

/// What handle_zmq_proxy in detect.c does: `ZmqProxy::bind` then `run`.
/// Blocks; returns only on error. Bind errors are returned before blocking.
pub fn run_zmq_proxy(pub_addr: &str, worker_addr: &str) -> Result<(), EmbedError> {
    ZmqProxy::bind(pub_addr, worker_addr)?.run()
}

/// One detector: what one detect.c worker process runs (its PerCoreGlobal).
///
/// Created on one thread and then moved to its worker thread; never shared.
/// Dropping it closes its tun file descriptor and ZMQ socket. Its redis ingest
/// thread is not stopped and keeps running (idle apart from redis messages)
/// for the life of the process, as in the C detector.
pub struct Detector(PerCoreGlobal);

impl Detector {
    /// Creates the detector for `core`: opens the reporter fifo (if
    /// `cfg.reporter_fifo`) and reports "reset", creates and brings up
    /// tun{core}, connects a ZMQ PUB socket to `cfg.zmq_worker_addr`, and
    /// starts the redis session ingest thread, waiting (up to a few seconds)
    /// until it has connected to redis at 127.0.0.1 and subscribed.
    ///
    /// Needs CAP_NET_ADMIN for the tun interface. Installs the logger if
    /// `cfg.install_logger`, and sets the process-wide client-address logging
    /// from `cfg.log_client_ip`.
    pub fn new(core: i32, cfg: &DetectorConfig) -> Result<Self, EmbedError> {
        if cfg.keys.is_empty() {
            return Err(EmbedError::InvalidArgument(String::from("no station keys")));
        }
        if cfg.install_logger {
            logging::init_shared(Level::Debug);
        }
        logging::set_thread_core(core);

        let mut reporter = if cfg.reporter_fifo {
            Reporter::Fifo(FifoReporter::open(PathBuf::from(format!(
                "/tmp/dark-decoy-reporter-{core}.fifo"
            ))))
        } else {
            Reporter::Disabled
        };
        reporter.report("reset");

        let global = PerCoreGlobal::new(core, cfg, reporter, SessionStart::Checked)?;
        debug!("Initialized rust core {}", core);
        Ok(Detector(global))
    }

    /// The core this detector was created for.
    pub fn core(&self) -> i32 {
        self.0.lcore
    }

    /// Inspects one Ethernet frame, as received (`gre_offset` bytes of GRE
    /// header first, if configured), like rust_process_packet.
    pub fn process_frame(&mut self, frame: &[u8]) {
        logging::set_thread_core(self.0.lcore);
        self.0.process_frame(frame);
    }

    /// Drops stale tracked flows and phantom sessions. Call about every 100 ms.
    pub fn periodic_cleanup(&mut self) {
        logging::set_thread_core(self.0.lcore);
        self.0.periodic_cleanup();
    }

    /// Reports and resets this period's counters ("stats ..." line). Call
    /// every log interval.
    pub fn periodic_report(&mut self) {
        logging::set_thread_core(self.0.lcore);
        self.0.periodic_report();
    }

    /// Writes `msg` verbatim (include the trailing newline) to this detector's
    /// reporter fifo, without logging it; does nothing if `reporter_fifo` is
    /// false. detect.c uses this channel for its per-interval
    /// "drop <dropped this period> <dropped total>\n" line.
    pub fn write_report(&mut self, msg: &str) {
        self.0.reporter.write_raw(msg);
    }
}

// Compile-time checks: Detector is created on one thread and used on another;
// ZmqProxy is bound on one thread and run on another; errors cross threads.
#[allow(dead_code)]
fn _assert_thread_bounds() {
    fn is_send<T: Send>() {}
    fn is_error<T: Error + Send + Sync + 'static>() {}
    is_send::<Detector>();
    is_send::<ZmqProxy>();
    is_send::<DetectorConfig>();
    is_error::<EmbedError>();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    // Serialises the tests that change environment variables.
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    // A fresh, empty directory for one test.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> TempDir {
            static COUNTER: AtomicUsize = AtomicUsize::new(0);
            let n = COUNTER.fetch_add(1, Ordering::SeqCst);
            let dir = env::temp_dir().join(format!(
                "cj-embed-test-{}-{}-{}",
                std::process::id(),
                tag,
                n
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            TempDir(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }

        fn write(&self, name: &str, contents: &[u8]) -> PathBuf {
            let p = self.0.join(name);
            let mut f = File::create(&p).unwrap();
            f.write_all(contents).unwrap();
            p
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    // A key file: private key of `fill`, public key of `!fill`, plus `extra`.
    fn key_file(fill: u8, extra: usize) -> Vec<u8> {
        let mut v = vec![fill; 32];
        v.extend(vec![!fill; 32]);
        v.extend(vec![0xee; extra]);
        v
    }

    #[test]
    fn load_single_key_file() {
        let dir = TempDir::new("single");
        let p = dir.write("key", &key_file(7, 0));
        assert_eq!(load_station_keys(&p).unwrap(), vec![[7u8; 32]]);

        // Bytes after the public key are ignored.
        let p = dir.write("key-extra", &key_file(9, 5));
        assert_eq!(load_station_keys(&p).unwrap(), vec![[9u8; 32]]);
    }

    #[test]
    fn load_short_single_key_file_fails() {
        let dir = TempDir::new("short");
        let p = dir.write("key", &[1u8; 63]);
        match load_station_keys(&p) {
            Err(EmbedError::Keys { .. }) => {}
            other => panic!("expected a Keys error, got {:?}", other),
        }
    }

    #[test]
    fn load_key_directory() {
        let dir = TempDir::new("dir");
        dir.write("b", &key_file(2, 0));
        dir.write("a", &key_file(1, 3));
        dir.write("c", &key_file(3, 0));
        dir.write("short", &[5u8; 40]); // too short: skipped
        dir.write("empty", &[]); // skipped
        fs::create_dir(dir.path().join("subdir")).unwrap(); // skipped
        let keys = load_station_keys(dir.path()).unwrap();
        assert_eq!(keys, vec![[1u8; 32], [2u8; 32], [3u8; 32]]);
    }

    #[test]
    fn load_missing_path_fails() {
        let dir = TempDir::new("missing");
        match load_station_keys(&dir.path().join("nope")) {
            Err(EmbedError::Keys { .. }) => {}
            other => panic!("expected a Keys error, got {:?}", other),
        }
    }

    #[test]
    fn load_empty_directory_fails() {
        let dir = TempDir::new("empty");
        match load_station_keys(dir.path()) {
            Err(EmbedError::Keys { .. }) => {}
            other => panic!("expected a Keys error, got {:?}", other),
        }
        // A directory of only unusable files is no better.
        dir.write("short", &[5u8; 10]);
        assert!(load_station_keys(dir.path()).is_err());
    }

    fn expect_env_error(res: Result<DetectorConfig, EmbedError>, var: &str) {
        match res {
            Err(EmbedError::Env { var: v, .. }) if v == var => {}
            other => panic!("expected an Env error for {}, got {:?}", var, other),
        }
    }

    // All environment cases in one test, under ENV_LOCK, so that nothing else
    // changes the variables meanwhile.
    #[test]
    fn from_env_cases() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let saved: Vec<(&str, Option<std::ffi::OsString>)> =
            [STATION_CONF_PATH, LOG_CLIENT_IP, PARSE_GRE_OFFSET]
                .iter()
                .map(|v| (*v, env::var_os(v)))
                .collect();

        let dir = TempDir::new("env");
        let key = dir.write("key", &key_file(4, 0));
        let good_conf = dir.write(
            "good.toml",
            b"detector_filter_list = [\"192.0.2.1\", \"2001:db8::1\"]\nother = 1\n",
        );
        let bad_conf = dir.write("bad.toml", b"detector_filter_list = 7\n");

        // Missing CJ_STATION_CONFIG.
        env::remove_var(STATION_CONF_PATH);
        env::remove_var(LOG_CLIENT_IP);
        env::remove_var(PARSE_GRE_OFFSET);
        expect_env_error(DetectorConfig::from_env(&key), STATION_CONF_PATH);

        // Config file missing, then unparsable.
        env::set_var(STATION_CONF_PATH, dir.path().join("nope.toml"));
        match DetectorConfig::from_env(&key) {
            Err(EmbedError::Config { .. }) => {}
            other => panic!("expected a Config error, got {:?}", other),
        }
        env::set_var(STATION_CONF_PATH, &bad_conf);
        match DetectorConfig::from_env(&key) {
            Err(EmbedError::Config { .. }) => {}
            other => panic!("expected a Config error, got {:?}", other),
        }

        // Bad key path.
        env::set_var(STATION_CONF_PATH, &good_conf);
        match DetectorConfig::from_env(&dir.path().join("nokey")) {
            Err(EmbedError::Keys { .. }) => {}
            other => panic!("expected a Keys error, got {:?}", other),
        }

        // Defaults: LOG_CLIENT_IP and PARSE_GRE_OFFSET unset.
        let cfg = DetectorConfig::from_env(&key).unwrap();
        assert_eq!(cfg.keys, vec![[4u8; 32]]);
        assert_eq!(cfg.filter_list, vec!["192.0.2.1", "2001:db8::1"]);
        assert!(!cfg.log_client_ip);
        assert_eq!(cfg.gre_offset, 0);
        assert_eq!(cfg.zmq_worker_addr, DEFAULT_ZMQ_WORKER_ADDR);
        assert!(cfg.install_logger);
        assert!(cfg.reporter_fifo);
        // Keys are not printed.
        assert!(!format!("{cfg:?}").contains("4, 4"));

        // Invalid LOG_CLIENT_IP.
        env::set_var(LOG_CLIENT_IP, "yes");
        expect_env_error(DetectorConfig::from_env(&key), LOG_CLIENT_IP);
        env::set_var(LOG_CLIENT_IP, "True");
        expect_env_error(DetectorConfig::from_env(&key), LOG_CLIENT_IP);

        // Invalid PARSE_GRE_OFFSET.
        env::set_var(LOG_CLIENT_IP, "true");
        for bad in &["abc", "-1", "", "4 "] {
            env::set_var(PARSE_GRE_OFFSET, bad);
            expect_env_error(DetectorConfig::from_env(&key), PARSE_GRE_OFFSET);
        }

        // Valid values.
        env::set_var(PARSE_GRE_OFFSET, "24");
        let cfg = DetectorConfig::from_env(&key).unwrap();
        assert!(cfg.log_client_ip);
        assert_eq!(cfg.gre_offset, 24);
        env::set_var(LOG_CLIENT_IP, "false");
        assert!(!DetectorConfig::from_env(&key).unwrap().log_client_ip);

        // The C detector's reading: LOG_CLIENT_IP required, other values false.
        env::remove_var(LOG_CLIENT_IP);
        expect_env_error(
            DetectorConfig::from_env_legacy(vec![[4u8; 32]], String::from("x")),
            LOG_CLIENT_IP,
        );
        env::set_var(LOG_CLIENT_IP, "yes");
        let cfg = DetectorConfig::from_env_legacy(vec![[4u8; 32]], String::from("x")).unwrap();
        assert!(!cfg.log_client_ip);
        assert_eq!(cfg.zmq_worker_addr, "x");

        for (var, val) in saved {
            match val {
                Some(v) => env::set_var(var, v),
                None => env::remove_var(var),
            }
        }
    }

    #[test]
    fn detector_is_send() {
        fn is_send<T: Send>() {}
        is_send::<Detector>();
        is_send::<ZmqProxy>();
    }

    #[test]
    fn detector_without_keys_fails_before_setup() {
        let cfg = DetectorConfig {
            keys: vec![],
            zmq_worker_addr: DEFAULT_ZMQ_WORKER_ADDR.to_string(),
            filter_list: vec![],
            log_client_ip: false,
            gre_offset: 0,
            install_logger: false,
            reporter_fifo: false,
        };
        match Detector::new(0, &cfg) {
            Err(EmbedError::InvalidArgument(_)) => {}
            Err(e) => panic!("expected InvalidArgument, got {:?}", e),
            Ok(_) => panic!("expected InvalidArgument, got a detector"),
        }
    }

    #[test]
    fn zmq_proxy_bind_error_is_returned() {
        match ZmqProxy::bind("bogus://nowhere", "bogus://nowhere-workers") {
            Err(EmbedError::Zmq { .. }) => {}
            Err(e) => panic!("expected a Zmq error, got {:?}", e),
            Ok(_) => panic!("bind to an invalid endpoint succeeded"),
        }
    }

    #[test]
    fn nul_in_zmq_endpoint_is_rejected() {
        match ZmqProxy::bind("ipc://@a\0b", DEFAULT_ZMQ_WORKER_ADDR) {
            Err(EmbedError::InvalidArgument(_)) => {}
            Err(e) => panic!("expected InvalidArgument, got {:?}", e),
            Ok(_) => panic!("bind to an endpoint with a NUL succeeded"),
        }
    }

    #[test]
    fn fifo_reporter_writes_lines() {
        let dir = TempDir::new("reporter");
        let path = dir.write("fifo", b"");
        let mut r = Reporter::Fifo(FifoReporter::open(path.clone()));
        r.report("reset");
        r.write_raw("drop 1 2\n");
        assert_eq!(fs::read_to_string(&path).unwrap(), "reset\ndrop 1 2\n");

        // A reporter whose file does not exist (yet) drops the lines.
        let mut r = Reporter::Fifo(FifoReporter::open(dir.path().join("none")));
        r.report("stats");
        assert!(!dir.path().join("none").exists());

        // Disabled writes nothing anywhere.
        let mut r = Reporter::Disabled;
        r.report("stats");
        r.write_raw("drop 0 0\n");
    }
}
