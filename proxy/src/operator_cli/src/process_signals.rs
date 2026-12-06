//! Operator process events used by acquisition, shutdown and reload.
//! Unix retains SIGINT/SIGTERM/SIGHUP. Windows uses Ctrl-C for interruption,
//! console close/logoff/shutdown for termination, and Ctrl-Break for reload.
//! Register before readiness, including all receivers needed by a select loop.

use std::io;

pub struct Signal {
    #[cfg(unix)]
    inner: tokio::signal::unix::Signal,
    #[cfg(windows)]
    inner: ConsoleEvent,
}

#[cfg(windows)]
enum ConsoleEvent {
    Interrupt(tokio::signal::windows::CtrlC),
    Reload(tokio::signal::windows::CtrlBreak),
    Terminate {
        close: tokio::signal::windows::CtrlClose,
        logoff: tokio::signal::windows::CtrlLogoff,
        shutdown: tokio::signal::windows::CtrlShutdown,
    },
}

impl Signal {
    pub async fn recv(&mut self) -> Option<()> {
        #[cfg(unix)]
        {
            self.inner.recv().await
        }
        #[cfg(windows)]
        {
            match &mut self.inner {
                ConsoleEvent::Interrupt(event) => event.recv().await,
                ConsoleEvent::Reload(event) => event.recv().await,
                ConsoleEvent::Terminate {
                    close,
                    logoff,
                    shutdown,
                } => tokio::select! {
                    result = close.recv() => result,
                    result = logoff.recv() => result,
                    result = shutdown.recv() => result,
                },
            }
        }
    }
}

pub fn interrupt() -> io::Result<Signal> {
    Ok(Signal {
        #[cfg(unix)]
        inner: tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?,
        #[cfg(windows)]
        inner: ConsoleEvent::Interrupt(tokio::signal::windows::ctrl_c()?),
    })
}

pub fn terminate() -> io::Result<Signal> {
    Ok(Signal {
        #[cfg(unix)]
        inner: tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?,
        #[cfg(windows)]
        inner: ConsoleEvent::Terminate {
            close: tokio::signal::windows::ctrl_close()?,
            logoff: tokio::signal::windows::ctrl_logoff()?,
            shutdown: tokio::signal::windows::ctrl_shutdown()?,
        },
    })
}

pub fn reload() -> io::Result<Signal> {
    Ok(Signal {
        #[cfg(unix)]
        inner: tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?,
        #[cfg(windows)]
        inner: ConsoleEvent::Reload(tokio::signal::windows::ctrl_break()?),
    })
}
