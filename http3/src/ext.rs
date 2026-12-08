//! Extensions for the HTTP/3 protocol.

use std::borrow::Cow;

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
