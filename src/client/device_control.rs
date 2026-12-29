//! Peer operations on the same authenticated, bounded management connection.
use super::{checked_response, send_bounded_reporting_headers, Client};
use crate::{
    CreateDeviceOptions, DeviceConfig, DeviceDefaults, DeviceId, DevicePatch, DeviceRemoval,
    DeviceUpdate, Error, FolderId, Result,
};
use serde::Deserialize;

impl Client {
    pub(super) async fn prepare_device_creation(
        &self,
        options: &CreateDeviceOptions,
    ) -> Result<serde_json::Value> {
        if self
            .devices()
            .list()
            .await?
            .iter()
            .any(|v| v.device_id == options.id)
        {
            return Err(Error::DeviceAlreadyExists {
                id: options.id.clone(),
                context: crate::error::context!("DevicesClient::list", Preflight),
            });
        }
        let defaults = self.devices().defaults().await?;
        let mut body =
            serde_json::to_value(defaults).map_err(|source| crate::Error::EncodingFailed {
                source: crate::OpaqueError::new(source, crate::ErrorCategory::LocalSystem),
                context: crate::error::context!("DevicesClient::list", Validate),
            })?;
        body["deviceID"] = serde_json::json!(options.id.as_str());
        let patch = patch_json(&options.patch)?;
        body.as_object_mut()
            .ok_or(Error::InvalidInput {
                reason: "device defaults must be an object",
                issue: crate::InputIssue::Format,
                context: crate::error::context!("DevicesClient::list", Validate),
            })?
            .extend(
                patch
                    .as_object()
                    .ok_or(Error::InvalidInput {
                        reason: "device settings must be an object",
                        issue: crate::InputIssue::Format,
                        context: crate::error::context!("DevicesClient::list", Validate),
                    })?
                    .clone(),
            );
        Ok(body)
    }

    pub(super) async fn submit_peer_pause(
        &self,
        id: &DeviceId,
        status: &mut Option<u16>,
    ) -> Result<u16> {
        self.send_device_mutation(
            "pause peer before explicit removal",
            reqwest::Method::PATCH,
            id,
            Some(&serde_json::json!({"paused":true})),
            status,
        )
        .await
    }

    pub(super) async fn submit_device_delete(
        &self,
        id: &DeviceId,
        status: &mut Option<u16>,
    ) -> Result<u16> {
        self.send_device_mutation("remove device", reqwest::Method::DELETE, id, None, status)
            .await
    }

    async fn send_device_mutation(
        &self,
        operation: &'static str,
        method: reqwest::Method,
        id: &DeviceId,
        body: Option<&serde_json::Value>,
        status: &mut Option<u16>,
    ) -> Result<u16> {
        let request = self
            .connection
            .authorized_request(method, self.device_url(id)?, body);
        let response = send_bounded_reporting_headers(
            operation,
            request,
            true,
            self.connection.response_limit,
            status,
        )
        .await?;
        Ok(checked_response(operation, response, true)?.status)
    }

    pub(super) async fn device_registration_state(
        &self,
        id: &DeviceId,
    ) -> Result<DeviceRegistrationState> {
        #[derive(Deserialize)]
        struct Snapshot {
            devices: Vec<DeviceConfig>,
            folders: Vec<Associations>,
        }
        #[derive(Deserialize)]
        struct Associations {
            id: FolderId,
            devices: Vec<Peer>,
        }
        #[derive(Deserialize)]
        struct Peer {
            #[serde(rename = "deviceID")]
            id: DeviceId,
        }
        let snapshot: Snapshot = self
            .connection
            .get_json("read device removal associations", "rest/config")
            .await?;
        let remaining_folder_associations = snapshot
            .folders
            .into_iter()
            .filter(|folder| folder.devices.iter().any(|peer| peer.id == *id))
            .map(|folder| folder.id)
            .collect();
        Ok(DeviceRegistrationState {
            configuration_absent: !snapshot.devices.iter().any(|v| v.device_id == *id),
            remaining_folder_associations,
        })
    }

    pub(super) fn require_remote_device(&self, id: &DeviceId) -> Result<()> {
        if *id == self.instance.device_id {
            Err(Error::LocalDeviceProtected {
                context: crate::error::context!("DevicesClient::list", Preflight),
            })
        } else {
            Ok(())
        }
    }
    pub(super) fn device_url(&self, id: &DeviceId) -> Result<url::Url> {
        let mut url = self
            .connection
            .management_url("rest/config/devices/", &[])?;
        url.path_segments_mut()
            .map_err(|_| Error::InvalidInput {
                reason: "management URL cannot contain device segments",
                issue: crate::InputIssue::Format,
                context: crate::error::context!("DevicesClient::list", Validate),
            })?
            .pop_if_empty()
            .push(id.as_str());
        Ok(url)
    }
}
impl crate::devices::DevicesClient<'_> {
    /// Read configured devices, including this instance's own identity.
    /// Configuration does not establish that any device is connected.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn list(self) -> Result<Vec<DeviceConfig>> {
        crate::error::at_entry!("DevicesClient::list", async move {
            #[derive(Deserialize)]
            struct Index {
                devices: Vec<DeviceConfig>,
            }
            let index: Index = self
                .0
                .connection
                .get_json("read configured devices", "rest/config")
                .await?;
            Ok(index.devices)
        })
        .await
    }

    /// Find one exact configured identity, without discovery or peer probing.
    ///
    /// # Errors
    ///
    /// Returns `DeviceNotFound` if the selected device is absent or propagates a request error if
    /// registrations cannot be read.
    pub async fn get(self, id: &DeviceId) -> Result<DeviceConfig> {
        crate::error::at_entry!("DevicesClient::get", async move {
            self.list()
                .await?
                .into_iter()
                .find(|device| device.device_id == *id)
                .ok_or_else(|| Error::DeviceNotFound {
                    id: id.clone(),
                    context: crate::error::context!("DevicesClient::get", Preflight),
                })
        })
        .await
    }

    /// Read the current upstream creation defaults without changing them.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response or `InvalidResponse` if the reply cannot be decoded.
    pub async fn defaults(self) -> Result<DeviceDefaults> {
        crate::error::at_entry!("DevicesClient::defaults", async move {
            self.0
                .connection
                .get_json("read device defaults", "rest/config/defaults/device")
                .await
        })
        .await
    }

    /// Register a new remote identity from actual defaults and explicit settings.
    ///
    /// Existing IDs and the connected instance's own ID are rejected before POST.
    /// Clones serialize mutations and recheck authenticated identity. Upstream
    /// creation is an upsert, so independent writers must still coordinate.
    /// No write is retried; reconcile the exact ID after cancellation or an
    /// unknown outcome. Success/readback does not prove a peer connection.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for incompatible settings.
    /// Preflight failures and explicit access refusals can return directly. If dispatch leaves the
    /// outcome uncertain, keep [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown)
    /// and check the affected state before retrying.
    pub async fn create(self, options: &CreateDeviceOptions) -> Result<DeviceUpdate> {
        crate::error::at_entry!("DevicesClient::create", async move {
            options.patch.validate_selection(false).map_err(|error| {
                crate::core::validation_at(
                    error,
                    crate::error::context!("DevicesClient::create", Validate, Some("options")),
                )
            })?;
            self.0.require_remote_device(&options.id)?;
            let _guard = self.0.connection.mutation_lock.lock().await;
            self.0.system_status().await?;
            let body = self.0.prepare_device_creation(options).await?;
            self.0
                .connection
                .post_json("create device", "rest/config/devices", &body)
                .await?;
            let configuration = self
                .get(&options.id)
                .await
                .map_err(|source| uncertain("read back created device", source))?;
            options
                .patch
                .validate_advanced_readback(&configuration.extra)
                .map_err(|source| uncertain("read back created device", source))?;
            Ok(DeviceUpdate {
                requested_fields_match: options.patch.matches(&configuration),
                configuration,
            })
        })
        .await
    }

    /// Patch only explicit remote-device fields and return actual configuration.
    ///
    /// This method rejects the local identity, an absent ID, an empty patch and
    /// unknown compression inputs. Runtime disconnect or reconnection follows
    /// configuration asynchronously and requires independent observation.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for incompatible settings.
    /// Preflight failures and explicit access refusals can return directly. If dispatch leaves the
    /// outcome uncertain, keep [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown)
    /// and check the affected state before retrying.
    pub async fn update(self, id: &DeviceId, patch: &DevicePatch) -> Result<DeviceUpdate> {
        crate::error::at_entry!("DevicesClient::update", async move {
            patch.validate().map_err(|error| {
                crate::core::validation_at(
                    error,
                    crate::error::context!("DevicesClient::update", Validate, Some("patch")),
                )
            })?;
            self.0.require_remote_device(id)?;
            let body = patch_json(patch)?;
            let url = self.0.device_url(id)?;
            let _guard = self.0.connection.mutation_lock.lock().await;
            self.0.system_status().await?;
            self.get(id).await?;
            self.0
                .connection
                .request_bytes(
                    "update device",
                    reqwest::Method::PATCH,
                    url,
                    Some(&body),
                    true,
                )
                .await?;
            let configuration = self
                .get(id)
                .await
                .map_err(|source| uncertain("read back updated device", source))?;
            patch
                .validate_advanced_readback(&configuration.extra)
                .map_err(|source| uncertain("read back updated device", source))?;
            Ok(DeviceUpdate {
                requested_fields_match: patch.matches(&configuration),
                configuration,
            })
        })
        .await
    }

    /// Pause this peer with `true` or resume it with `false`. Check the returned
    /// configuration separately from live connections and folder pauses.
    ///
    /// # Errors
    ///
    /// Returns `InvalidInput` for incompatible settings.
    /// Preflight failures and explicit access refusals can return directly. If dispatch leaves the
    /// outcome uncertain, keep [`MutationOutcomeUnknown`](crate::Error::MutationOutcomeUnknown)
    /// and check the affected state before retrying.
    pub async fn set_paused(self, id: &DeviceId, paused: bool) -> Result<DeviceUpdate> {
        crate::error::at_entry!("DevicesClient::set_paused", async move {
            self.update(id, &DevicePatch::default().paused(paused))
                .await
        })
        .await
    }
}

pub(super) struct DeviceRegistrationState {
    pub(super) configuration_absent: bool,
    pub(super) remaining_folder_associations: Vec<FolderId>,
}

impl DeviceRegistrationState {
    pub(super) fn removal(self, previous_configuration: DeviceConfig) -> DeviceRemoval {
        DeviceRemoval {
            previous_configuration,
            configuration_absent: self.configuration_absent,
            remaining_folder_associations: self.remaining_folder_associations,
        }
    }
}

pub(super) fn patch_json(patch: &DevicePatch) -> Result<serde_json::Value> {
    serde_json::to_value(patch).map_err(|source| crate::Error::EncodingFailed {
        source: crate::OpaqueError::new(source, crate::ErrorCategory::LocalSystem),
        context: crate::error::context!("DevicesClient::update", Validate),
    })
}
pub(super) fn uncertain(operation: &'static str, source: Error) -> Error {
    Error::MutationOutcomeUnknown {
        operation,
        source: Box::new(source),
        context: crate::error::context!("DevicesClient::set_paused", Dispatch),
    }
}
