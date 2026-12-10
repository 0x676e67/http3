//! Extensions for the HTTP/3 protocol.

use std::borrow::Cow;

use http::HeaderValue;

/// The `:protocol` token of an Extended CONNECT request.
///
/// The name is preserved verbatim. Callers are responsible for [token syntax](https://www.rfc-editor.org/rfc/rfc9110#section-5.6.2).
/// A server that enables Extended CONNECT should return 501 for unsupported
/// protocols ([RFC 9220 §3](https://www.rfc-editor.org/rfc/rfc9220#section-3)).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Protocol {
    value: Cow<'static, str>,
}

impl Protocol {
    /// WebTransport protocol
    pub const WEB_TRANSPORT: Self = Self::from_static("webtransport");
    /// RFC 9298 protocol
    pub const CONNECT_UDP: Self = Self::from_static("connect-udp");
    /// RFC 9484 protocol
    pub const CONNECT_IP: Self = Self::from_static("connect-ip");
    /// RFC 9220 (WebSocket) protocol
    pub const WEBSOCKET: Self = Self::from_static("websocket");

    /// Returns the protocol name as supplied.
    #[inline]
    pub fn as_str(&self) -> &str {
        &self.value
    }

    /// Borrows a static name without allocating.
    pub const fn from_static(value: &'static str) -> Self {
        Self {
            value: Cow::Borrowed(value),
        }
    }

    /// Reuses the QPACK field storage and returns the original bytes on error.
    pub(crate) fn try_from(bytes: Cow<'static, [u8]>) -> Result<Self, Cow<'static, [u8]>> {
        let value = match bytes {
            Cow::Borrowed(bytes) => {
                Cow::Borrowed(std::str::from_utf8(bytes).map_err(|_| Cow::Borrowed(bytes))?)
            }
            Cow::Owned(bytes) => {
                Cow::Owned(String::from_utf8(bytes).map_err(|err| Cow::Owned(err.into_bytes()))?)
            }
        };
        Ok(Self { value })
    }
}

impl From<&str> for Protocol {
    fn from(value: &str) -> Self {
        Self {
            value: Cow::Owned(value.to_owned()),
        }
    }
}

impl AsRef<[u8]> for Protocol {
    fn as_ref(&self) -> &[u8] {
        self.as_str().as_bytes()
    }
}

/// Priority Field Value of a request's PRIORITY_UPDATE frame, set as a request extension.
///
/// Enable [`Builder::send_priority_update`](crate::client::Builder::send_priority_update)
/// to send this value. It takes precedence over the request's `Priority` header.
/// The original header is preserved.
///
/// When the control stream is writable, the value is submitted verbatim to QUIC before the
/// request's HEADERS. QUIC delivers the two streams independently. If the control stream is
/// busy or still opening, the driver sends the update from a bounded queue and drops it
/// when the queue is full.
///
/// A server may close the connection if the value is not a Structured Fields
/// Dictionary. A server built on this crate also closes it with `H3_EXCESSIVE_LOAD`
/// when the frame payload exceeds 64 KiB.
/// See [RFC 9218, Section 7](https://www.rfc-editor.org/rfc/rfc9218.html#section-7).
///
/// ```
/// use http::{HeaderValue, Request};
/// use http3::ext::PriorityUpdate;
///
/// // Explicitly send the same value in the header and the frame.
/// let priority = HeaderValue::from_static("u=0, i");
/// let request = Request::get("https://www.example.com/")
///     .header("priority", priority.clone())
///     .extension(PriorityUpdate::new(priority))
///     .body(())?;
/// # Ok::<_, http::Error>(())
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PriorityUpdate(HeaderValue);

// ===== impl PriorityUpdate =====

impl PriorityUpdate {
    /// Wraps a Priority Field Value such as `u=0, i`.
    pub const fn new(value: HeaderValue) -> Self {
        Self(value)
    }

    /// Returns the value as written to the frame.
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    pub(crate) fn from_headers(headers: &http::HeaderMap) -> Option<Self> {
        let mut values = headers.get_all("priority").into_iter().peekable();
        let first = values.next()?;
        if values.peek().is_none() {
            return Some(Self(first.clone()));
        }

        // Combine field lines in order for the single Priority Field Value
        // carried by the frame. https://www.rfc-editor.org/rfc/rfc9110.html#section-5.2
        let mut combined = bytes::BytesMut::from(first.as_bytes());
        for value in values {
            combined.extend_from_slice(b", ");
            combined.extend_from_slice(value.as_bytes());
        }
        HeaderValue::from_maybe_shared(combined.freeze())
            .ok()
            .map(Self)
    }
}
