//! Additive Dreaming status/control contract. No model-facing tools or credentials.
use super::{receive_bounded, Error, Session};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DreamingState {
    Disabled,
    Queued,
    Idle,
    Processing,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DreamingErrorCode {
    Interrupted,
    EvidenceUnavailable,
    InferenceFailed,
    InvalidModelOutput,
    MemorySaveFailed,
    RunFailed,
}

fn required_nullable<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DreamingStatus {
    pub version: u32,
    pub persona_id: Uuid,
    pub enabled: bool,
    pub configured: bool,
    pub config_revision: Uuid,
    pub status: DreamingState,
    #[serde(deserialize_with = "required_nullable")]
    pub run_id: Option<Uuid>,
    pub last_started_ms: u64,
    pub observed_ms: u64,
    pub scanned: u32,
    pub saved: u32,
    #[serde(deserialize_with = "required_nullable")]
    pub error_code: Option<DreamingErrorCode>,
    #[serde(deserialize_with = "required_nullable")]
    pub last_control_id: Option<Uuid>,
}

impl DreamingStatus {
    fn validate(&self, persona: Uuid) -> Result<(), Error> {
        if self.version != 1
            || self.persona_id != persona
            || (self.status == DreamingState::Disabled) == self.enabled
            || (self.enabled && !self.configured)
            || self.observed_ms == 0
            || self.scanned > 96
            || self.saved > 5
            || (self.status == DreamingState::Processing && self.run_id.is_none())
        {
            return Err(Error::Protocol);
        }
        Ok(())
    }
}

impl Session {
    fn dreaming_call(
        &mut self,
        path: &'static str,
        persona: Uuid,
        body: Value,
        control: bool,
    ) -> Result<DreamingStatus, Error> {
        self.ready()?;
        let scopes: Vec<_> = self.identity.scope.split_whitespace().collect();
        if !scopes.contains(&"persona")
            || !scopes.contains(&"dreaming.read")
            || (control && (!scopes.contains(&"memory") || !scopes.contains(&"dreaming.control")))
        {
            return Err(Error::Denied);
        }
        // Both paths are fixed by these two methods, never caller-supplied URLs.
        let request = self.client.client
            .post(format!("{}/v1/auth/dreaming/{path}", self.client.issuer()))
            .json(&body)
            .bearer_auth(&*self.access);
        let result: Result<DreamingStatus, Error> = receive_bounded(request, 200, 4096);
        if matches!(result, Err(Error::LoginRequired)) {
            zeroize::Zeroize::zeroize(&mut *self.access);
        }
        let status = result?;
        status.validate(persona)?;
        Ok(status)
    }

    pub fn dreaming_status(&mut self, persona: Uuid) -> Result<DreamingStatus, Error> {
        self.dreaming_call("status", persona, json!({"persona_id": persona}), false)
    }

    pub fn dreaming_control(
        &mut self,
        persona: Uuid,
        enabled: bool,
        expected_revision: Uuid,
        operation_id: Uuid,
    ) -> Result<DreamingStatus, Error> {
        let status = self.dreaming_call(
            "control",
            persona,
            json!({
                "persona_id": persona,
                "enabled": enabled,
                "expected_revision": expected_revision,
                "operation_id": operation_id
            }),
            true,
        )?;
        if status.enabled != enabled
            || status.last_control_id != Some(operation_id)
            || status.config_revision == expected_revision
        {
            return Err(Error::Protocol);
        }
        Ok(status)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::valid_scopes;

    #[test]
    fn dream_permissions_are_additive_and_dependent() {
        assert!(valid_scopes(&["profile", "persona", "dreaming.read"]));
        assert!(valid_scopes(&[
            "profile", "persona", "memory", "dreaming.read", "dreaming.control"
        ]));
        assert!(!valid_scopes(&["profile", "dreaming.read"]));
        assert!(!valid_scopes(&[
            "profile", "persona", "dreaming.read", "dreaming.control"
        ]));
        assert!(!valid_scopes(&["profile", "persona", "memory", "dreaming.control"]));
    }

    fn fixture(persona: Uuid) -> Value {
        json!({
            "version": 1, "persona_id": persona, "enabled": false,
            "configured": false, "config_revision": Uuid::nil(), "status": "disabled",
            "run_id": null, "last_started_ms": 0, "observed_ms": 1,
            "scanned": 0, "saved": 0, "error_code": null, "last_control_id": null
        })
    }

    #[test]
    fn validate_status_and_scope_binding() {
        let persona = Uuid::new_v4();
        let data = fixture(persona);
        let status: DreamingStatus = serde_json::from_value(data.clone()).unwrap();
        assert!(status.validate(persona).is_ok());
        assert!(status.validate(Uuid::new_v4()).is_err());
        for (field, value) in [
            ("version", json!(2)),
            ("enabled", json!(true)),
            ("status", json!("processing")),
            ("saved", json!(6)),
            ("scanned", json!(97)),
        ] {
            let mut changed = data.clone();
            changed[field] = value;
            let status: DreamingStatus = serde_json::from_value(changed).unwrap();
            assert!(status.validate(persona).is_err(), "{field}");
        }
        for field in ["run_id", "error_code", "last_control_id"] {
            let mut missing = data.clone();
            missing.as_object_mut().unwrap().remove(field);
            assert!(serde_json::from_value::<DreamingStatus>(missing).is_err());
        }
        let mut unexpected = data;
        unexpected["model"] = json!("private");
        assert!(serde_json::from_value::<DreamingStatus>(unexpected).is_err());
    }
}
