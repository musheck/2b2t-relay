//! JSON messages exchanged over the WebSocket (PROTOCOL.md sections 2, 3 and 5).
//! Unknown fields are ignored so newer peers stay compatible.

use serde::{Deserialize, Serialize};

use crate::bundle::Bundle;

/// Client → server.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum ClientMsg {
    Auth {
        username: String,
        bundle: Bundle,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        revoke: Vec<String>,
    },
    Keys {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rid: Option<String>,
        user: String,
    },
    Send {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rid: Option<String>,
        to: String,
        id: String,
        env: String,
    },
    Ack {
        ids: Vec<String>,
    },
    Watch {
        users: Vec<String>,
    },
}

/// One device in a `keys` reply: the bundle plus the server's verification hint.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeviceInfo {
    #[serde(flatten)]
    pub bundle: Bundle,
    pub verified: bool,
}

/// Server → client.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum ServerMsg {
    Hello {
        proto: String,
        host: String,
        nonce: String,
        expires_in: u64,
    },
    Ready {
        uuid: String,
        username: String,
        device: String,
        verified: bool,
    },
    Keys {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rid: Option<String>,
        uuid: String,
        username: String,
        devices: Vec<DeviceInfo>,
    },
    Sent {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rid: Option<String>,
        id: String,
        online: u32,
    },
    Msg {
        id: String,
        from: String,
        from_name: String,
        from_device: String,
        to: String,
        ts: i64,
        env: String,
    },
    Presence {
        uuid: String,
        online: bool,
    },
    Error {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rid: Option<String>,
        code: ErrorCode,
        msg: String,
    },
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    BadRequest,
    AuthFailed,
    NotAuthenticated,
    NotFound,
    RateLimited,
    TooLarge,
    TooManyDevices,
    QueueFull,
    Internal,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_names() {
        let m = ServerMsg::Error {
            rid: Some("1".into()),
            code: ErrorCode::TooManyDevices,
            msg: "x".into(),
        };
        assert_eq!(
            serde_json::to_string(&m).unwrap(),
            r#"{"t":"error","rid":"1","code":"too_many_devices","msg":"x"}"#
        );
        let c: ClientMsg =
            serde_json::from_str(r#"{"t":"watch","users":["a"],"extra":1}"#).unwrap();
        assert!(matches!(c, ClientMsg::Watch { .. }));
    }
}
