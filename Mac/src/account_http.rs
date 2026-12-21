//! The account client uses the same ephemeral URLSession transports as YGAuthClient.
//! No credentials or session data pass through a subprocess or a command line.
use block2::DynBlock;
use objc2::{
    AnyThread, DefinedClass, define_class, msg_send, rc::autoreleasepool, runtime::ProtocolObject,
};
use objc2_foundation::{
    NSData, NSDictionary, NSError, NSHTTPURLResponse, NSMutableURLRequest, NSObject,
    NSObjectProtocol, NSString, NSURL, NSURLRequest, NSURLSession, NSURLSessionConfiguration,
    NSURLSessionDataDelegate, NSURLSessionDataTask, NSURLSessionDelegate, NSURLSessionTask,
    NSURLSessionTaskDelegate, ns_string,
};
use std::{
    sync::{Mutex, mpsc},
    time::{Duration, Instant},
};

pub(crate) const LIMIT: usize = 16 * 1024 * 1024;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Route {
    Direct,
    System,
}

#[derive(Debug)]
pub(crate) struct Failure {
    pub code: isize,
    pub uploaded: bool,
}
impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "macOS {}", self.code)
    }
}
impl std::error::Error for Failure {}

pub(crate) type Reply = Result<(u16, Vec<u8>), Failure>;

struct Download {
    data: Mutex<Option<Vec<u8>>>,
    completed: mpsc::Sender<Reply>,
}

define_class!(
    // SAFETY: This stateless NSObject subclass stores only Send + Sync Rust
    // state. Foundation serializes callbacks on its own delegate queue.
    #[unsafe(super=NSObject)]
    #[ivars=Download]
    struct YGAccountTransfer;

    unsafe impl NSObjectProtocol for YGAccountTransfer {}
    unsafe impl NSURLSessionDelegate for YGAccountTransfer {}
    unsafe impl NSURLSessionTaskDelegate for YGAccountTransfer {
        #[unsafe(method(URLSession:task:willPerformHTTPRedirection:newRequest:completionHandler:))]
        unsafe fn redirect(
            &self,
            _: &NSURLSession,
            _: &NSURLSessionTask,
            _: &NSHTTPURLResponse,
            _: &NSURLRequest,
            completion: &DynBlock<dyn Fn(*mut NSURLRequest)>,
        ) {
            // Keep the authorization header and request body on the selected origin.
            completion.call((std::ptr::null_mut(),))
        }
        #[unsafe(method(URLSession:task:didCompleteWithError:))]
        fn finish(&self, _: &NSURLSession, task: &NSURLSessionTask, error: Option<&NSError>) {
            let uploaded = task.countOfBytesSent() != 0;
            let body = self
                .ivars()
                .data
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .take();
            let result = match (body, error) {
                (None, _) => Err(Failure {
                    code: -1103,
                    uploaded,
                }),
                (_, Some(error)) => Err(Failure {
                    code: error.code(),
                    uploaded,
                }),
                (Some(bytes), None) => task
                    .response()
                    .and_then(|r| r.downcast::<NSHTTPURLResponse>().ok())
                    .map(|r| (r.statusCode() as u16, bytes))
                    .ok_or(Failure {
                        code: -1011,
                        uploaded,
                    }),
            };
            let _ = self.ivars().completed.send(result);
        }
    }
    unsafe impl NSURLSessionDataDelegate for YGAccountTransfer {
        #[unsafe(method(URLSession:dataTask:didReceiveData:))]
        fn receive(&self, _: &NSURLSession, task: &NSURLSessionDataTask, data: &NSData) {
            let mut buf = self.ivars().data.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(body) = buf.as_mut() {
                if data.length() > LIMIT - body.len() {
                    *buf = None;
                    drop(buf);
                    task.cancel();
                } else {
                    body.extend_from_slice(&data.to_vec());
                }
            }
        }
    }
);

pub(crate) fn send(
    url: &str,
    route: Route,
    token: Option<&str>,
    body: Option<&[u8]>,
    deadline: Option<Instant>,
) -> Reply {
    autoreleasepool(|_| {
        let url = NSURL::URLWithString(&NSString::from_str(url)).ok_or(Failure {
            code: -1000,
            uploaded: false,
        })?;
        let req = NSMutableURLRequest::requestWithURL(&url);
        let config = session_config(route);
        if let Some(until) = deadline {
            let left = until
                .saturating_duration_since(Instant::now())
                .as_secs_f64();
            if left < 0.05 {
                return Err(Failure {
                    code: -1001,
                    uploaded: false,
                });
            }
            config.setTimeoutIntervalForResource(left);
            config.setTimeoutIntervalForRequest(left);
        }
        let resource = config.timeoutIntervalForResource();
        let timeout = config.timeoutIntervalForRequest();
        req.setTimeoutInterval(timeout);
        req.setValue_forHTTPHeaderField(Some(ns_string!("application/json")), ns_string!("Accept"));
        if let Some(token) = token {
            let auth = NSString::from_str(&format!("Bearer {token}"));
            req.setValue_forHTTPHeaderField(Some(&auth), ns_string!("Authorization"));
        }
        if let Some(body) = body {
            req.setHTTPMethod(ns_string!("POST"));
            req.setValue_forHTTPHeaderField(
                Some(ns_string!("application/json; charset=utf-8")),
                ns_string!("Content-Type"),
            );
            req.setHTTPBody(Some(&NSData::with_bytes(body)));
        }
        let (tx, rx) = mpsc::channel();
        let target = YGAccountTransfer::alloc().set_ivars(Download {
            data: Mutex::new(Some(Vec::new())),
            completed: tx,
        });
        // SAFETY: NSObject's designated initializer and the default serial
        // delegate queue are valid on the client's background thread.
        let session = unsafe {
            let delegate: objc2::rc::Retained<YGAccountTransfer> = msg_send![super(target), init];
            NSURLSession::sessionWithConfiguration_delegate_delegateQueue(
                &config,
                Some(ProtocolObject::from_ref(&*delegate)),
                None,
            )
        };
        let task = session.dataTaskWithRequest(&req);
        task.resume();
        let wait = deadline.map_or_else(
            || Duration::from_secs(resource as u64 + 2),
            |until| until.saturating_duration_since(Instant::now()) + Duration::from_millis(100),
        );
        let result = rx.recv_timeout(wait);
        session.invalidateAndCancel();
        result.unwrap_or(Err(Failure {
            code: -1001,
            uploaded: true,
        }))
    })
}

impl Failure {
    pub(crate) fn retryable(&self) -> bool {
        matches!(
            self.code,
            -1001 | -1003 | -1004 | -1005 | -1006 | -1009 | -1011 | -1200 | -2000
        )
    }
}

fn session_config(route: Route) -> objc2::rc::Retained<NSURLSessionConfiguration> {
    let config = NSURLSessionConfiguration::ephemeralSessionConfiguration();
    let (timeout, resource) = match route {
        Route::Direct => {
            // SAFETY: an empty dictionary contains no keys or values of an incorrect type.
            unsafe { config.setConnectionProxyDictionary(Some(&NSDictionary::new())) };
            (8., 12.)
        }
        Route::System => (5., 10.),
    };
    config.setWaitsForConnectivity(false);
    config.setTimeoutIntervalForRequest(timeout);
    config.setTimeoutIntervalForResource(resource);
    config.setHTTPShouldSetCookies(false);
    config.setHTTPCookieStorage(None);
    config.setURLCredentialStorage(None);
    config.setURLCache(None);
    config
}

#[cfg(test)]
#[path = "../tests/support/url_session.rs"]
mod tests;
