use std::cell::Cell;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::Once;

use c_api;
use log::{Level, Metadata, Record};
use time::format_description::FormatItem;
use time::macros::format_description;
use time::OffsetDateTime;

pub struct SimpleLogger {
    log_level: Level,
    // Some(core) when the logger belongs to a single-core process (the C
    // detector). None when one logger is shared by several detectors running
    // as threads of one process; the core is then taken from the calling
    // thread (see set_thread_core).
    lcore_id: Option<i32>,
}

const FORMATTER: &[FormatItem<'_>]  = format_description!("[year]-[month]-[day] [hour]:[minute]:[second].[subsecond digits:9] [offset_hour sign:mandatory][offset_minute]");

thread_local! {
    // Core id of the detector that runs on this thread, if any. Only used by a
    // logger installed with init_shared.
    static THREAD_CORE: Cell<Option<i32>> = Cell::new(None);
}

/// Records which detector core runs on the calling thread, so that a shared
/// logger (init_shared) can label its lines. Never fails or panics.
pub fn set_thread_core(core: i32) {
    let _ = THREAD_CORE.try_with(|c| c.set(Some(core)));
}

fn thread_core() -> Option<i32> {
    THREAD_CORE.try_with(|c| c.get()).unwrap_or(None)
}

impl log::Log for SimpleLogger {
    fn enabled(&self, metadata: &Metadata) -> bool {
        metadata.level() <= self.log_level
    }

    fn log(&self, record: &Record) {
        if self.enabled(record.metadata()) {
            let s = format!("{}", record.args());
            // Filter out mio events
            if record.level() != Level::Trace
                || (!s.starts_with("event loop")
                    && !s.starts_with("tick_to")
                    && !s.starts_with("ticking"))
            {
                // let t = Local::now();
                // let t_s = t.format("%Y-%m-%d %H:%M:%S.%f %z").to_string();
                let t = OffsetDateTime::now_local().unwrap_or(OffsetDateTime::now_utc());
                let t_s = t
                    .format(&FORMATTER)
                    .unwrap_or_else(|_| String::from("<time>"));
                let core = match self.lcore_id.or_else(thread_core) {
                    Some(c) => c.to_string(),
                    None => String::from("?"),
                };
                // Not println!: that panics when stdout cannot be written,
                // and a logging call must never panic on the packet path.
                let stdout = std::io::stdout();
                let mut out = stdout.lock();
                let _ = writeln!(out, "{} (Core {}) {}: {}", t_s, core, record.level(), s);
            }
        }
    }

    fn flush(&self) {}
}

/// Installs the global logger for a single-core detector process (the C
/// detector, detect.c). Logs an error if a logger is already installed.
pub fn init(log_level: Level, core_id: i32) {
    // Leaked once per process: the log crate needs a &'static logger.
    let logger: &'static SimpleLogger = Box::leak(Box::new(SimpleLogger {
        log_level,
        lcore_id: Some(core_id),
    }));
    log::set_logger(logger).unwrap_or_else(|e| {
        error!("failed to init logging: {}", e);
    });
    log::set_max_level(log_level.to_level_filter());
}

/// Installs one global logger shared by every detector in this process. Only
/// the first call has any effect, so several detectors may call it from
/// different threads. If another logger is already installed, it is left in
/// place (and the max level is left alone) and a warning is logged through it.
pub fn init_shared(log_level: Level) {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        let logger: &'static SimpleLogger = Box::leak(Box::new(SimpleLogger {
            log_level,
            lcore_id: None,
        }));
        match log::set_logger(logger) {
            Ok(()) => log::set_max_level(log_level.to_level_filter()),
            Err(e) => warn!("detector logger not installed: {}", e),
        }
    });
}

/// Writes to the reporter fifo the same way open_reporter/write_reporter in
/// libtapdance do (O_RDWR | O_NONBLOCK, reopened on each write until it
/// opens, short or failed writes ignored), but owned by one detector instead
/// of a process-global file descriptor.
pub(crate) struct FifoReporter {
    path: PathBuf,
    file: Option<File>,
}

impl FifoReporter {
    pub(crate) fn open(path: PathBuf) -> FifoReporter {
        let mut r = FifoReporter { path, file: None };
        r.try_open();
        r
    }

    fn try_open(&mut self) -> bool {
        match OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(::libc::O_NONBLOCK)
            .open(&self.path)
        {
            Ok(f) => {
                self.file = Some(f);
                true
            }
            Err(_) => false,
        }
    }

    fn write(&mut self, buf: &[u8]) {
        if self.file.is_none() && !self.try_open() {
            return;
        }
        if let Some(ref mut f) = self.file {
            let _ = f.write(buf);
        }
    }
}

/// Where a detector sends its report lines ("reset", "stats ...").
pub(crate) enum Reporter {
    /// The process-global C reporter in libtapdance (open_reporter /
    /// write_reporter). Only for the C detector: one detector per process.
    CGlobal,
    /// A reporter fifo owned by this detector.
    Fifo(FifoReporter),
    /// No reporter; lines are only logged with debug!.
    Disabled,
}

impl Reporter {
    /// Logs the line with debug! and writes it, newline-terminated, to the
    /// reporter. Same effect as the report! macro for Reporter::CGlobal.
    pub(crate) fn report(&mut self, s: &str) {
        debug!("{}", s);
        let line = format!("{}\n", s);
        self.write_raw(&line);
    }

    /// Writes msg verbatim to the reporter, without logging it.
    pub(crate) fn write_raw(&mut self, msg: &str) {
        match *self {
            Reporter::CGlobal => c_api::c_write_reporter(msg.to_string()),
            Reporter::Fifo(ref mut f) => f.write(msg.as_bytes()),
            Reporter::Disabled => {}
        }
    }
}

//HACKY_CFG_NO_TEST_BEGIN
#[macro_export]
macro_rules! report {
    ($($arg:tt)*) => {{
        let s = format!("{}", format_args!($($arg)*));
        debug!("{}", s);
        let s2 = format!("{}\n", s);
        $crate::c_api::c_write_reporter(s2);
    }};
}
//HACKY_CFG_NO_TEST_END*/
/*//HACKY_CFG_YES_TEST_BEGIN
#[macro_export]
macro_rules! report {
    ($($arg:tt)*) => {{
        let s = format!("{}\n", format_args!($($arg)*));
        debug!("{}", s);
    }};
}
//HACKY_CFG_YES_TEST_END*/
