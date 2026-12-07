//! Extensions for the HTTP/3 protocol.

use std::{borrow::Cow, str::FromStr};

/// The `:protocol` token of an Extended CONNECT request.
///
/// The HTTP layer preserves the spelling of unknown tokens. A server that
/// enables Extended CONNECT but does not support the requested protocol
/// should return 501 ([RFC 9220 §3](https://www.rfc-editor.org/rfc/rfc9220#section-3)).
/// Use `parse` to validate a name before constructing a request.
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

    /// Borrows a static name without allocating. Sending checks the token syntax.
    pub const fn from_static(value: &'static str) -> Self {
        Self {
            value: Cow::Borrowed(value),
        }
    }

    /// Checks the [HTTP token syntax](https://www.rfc-editor.org/rfc/rfc9110#section-5.6.2)
    /// without allocating or checking which protocols the peer supports.
    pub fn is_valid(value: impl AsRef<[u8]>) -> bool {
        let value = value.as_ref();
        !value.is_empty()
            && value
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(byte))
    }

    /// Reuses the QPACK field storage and returns the original bytes on error.
    pub(crate) fn from_bytes(bytes: Cow<'static, [u8]>) -> Result<Self, Cow<'static, [u8]>> {
        if !Self::is_valid(&bytes) {
            return Err(bytes);
        }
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

/// The protocol name is not an HTTP token.
#[derive(Debug)]
pub struct InvalidProtocol;

impl FromStr for Protocol {
    type Err = InvalidProtocol;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if Self::is_valid(s) {
            Ok(Self::from(s))
        } else {
            Err(InvalidProtocol)
        }
    }
}

impl From<&str> for Protocol {
    fn from(value: &str) -> Self {
        match value {
            "webtransport" => Self::WEB_TRANSPORT,
            "connect-udp" => Self::CONNECT_UDP,
            "connect-ip" => Self::CONNECT_IP,
            "websocket" => Self::WEBSOCKET,
            _ => Self {
                value: Cow::Owned(value.to_owned()),
            },
        }
    }
}

impl AsRef<[u8]> for Protocol {
    fn as_ref(&self) -> &[u8] {
        self.as_str().as_bytes()
    }
}
