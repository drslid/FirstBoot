//! The one-line request and the one-line answer. Both are a single JSON object ended by a newline.

use serde::{Deserialize, Serialize};

/// A request is at most this many bytes on the wire (256 KiB of standard input is about 350 KiB in base64).
pub const MAX_REQUEST: usize = 400 * 1024;

#[derive(Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Request {
    pub argv: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdin_b64: Option<String>,
}

/// The answer. `refused` and `busy` carry a reason; otherwise `exit` is the exit code of `firstboot`.
#[derive(Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Response {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refused: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub busy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit: Option<i32>,
    /// The JSON lines `firstboot` printed.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub stdout: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub stderr: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub timed_out: bool,
}

impl Response {
    pub fn refused(reason: impl Into<String>) -> Self {
        Self {
            refused: Some(reason.into()),
            ..Self::default()
        }
    }

    pub fn busy(reason: impl Into<String>) -> Self {
        Self {
            busy: Some(reason.into()),
            ..Self::default()
        }
    }
}

/// Exit code of the client when the helper refused the request (the code `firstboot` uses for a safety rule).
pub const EXIT_REFUSED: i32 = 4;
/// Exit code when the helper is busy: try again.
pub const EXIT_BUSY: i32 = 75;
/// Exit code when the command ran out of time.
pub const EXIT_TIMEOUT: i32 = 124;
/// Exit code when there is no helper to talk to (the shell's "command not found").
pub const EXIT_UNAVAILABLE: i32 = 127;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refusal_is_one_small_object() {
        assert_eq!(
            serde_json::to_string(&Response::refused("no")).unwrap(),
            r#"{"refused":"no"}"#
        );
    }

    #[test]
    fn unknown_fields_in_a_request_are_ignored_but_argv_is_required() {
        assert!(serde_json::from_str::<Request>(r#"{"argv":["status"],"x":1}"#).is_ok());
        assert!(serde_json::from_str::<Request>(r#"{"stdin_b64":""}"#).is_err());
        assert!(serde_json::from_str::<Request>(r#"{"argv":[1]}"#).is_err());
    }
}
