//! Native hardware reads with explicit error-envelope and schema checks.
use super::Client;
use crate::{
    Error, NativeBlockHardware, NativeCpuHardware, NativeMemoryHardware, NativeNetworkHardware,
    ResponseDiagnostic, Result,
};
use serde::de::DeserializeOwned;

impl Client {
    async fn read_native_hardware<T: DeserializeOwned>(
        &self,
        operation: &'static str,
        route: &str,
        required: &[&str],
    ) -> Result<T> {
        self.system_status().await?;
        let (status, bytes) = self
            .connection
            .request_bytes(
                operation,
                reqwest::Method::GET,
                self.connection.management_url(route, &[])?,
                None,
                false,
            )
            .await?;
        let invalid = || Error::InvalidResponse {
            operation,
            response: Some(ResponseDiagnostic::new(status, &bytes)),
            issue: crate::ResponseIssue::Decode,
            source: None,
            context: crate::error::context!("AdminClient::native_cpu_hardware", Receive),
        };
        let value: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
        let object = value.as_object().ok_or_else(invalid)?;
        if let Some(error) = object.get("error") {
            let error = error.as_str().ok_or_else(invalid)?;
            if !error.is_empty() {
                return Err(Error::Api {
                    operation,
                    response: ResponseDiagnostic::new(status, bytes),
                    context: crate::error::context!("AdminClient::native_cpu_hardware", Receive),
                });
            }
        }
        if required.iter().any(|name| !object.contains_key(*name)) {
            return Err(invalid());
        }
        serde_json::from_value(value).map_err(|_| invalid())
    }
}
impl crate::admin::AdminClient<'_> {
    /// Read native CPU packages/cores without changing scheduling or measuring performance.
    /// Native null records and private unknown fields are retained.
    /// A null processor list yields `None`. An empty array yields `Some` with no packages.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response, `Api` for a native error or `InvalidResponse` for a missing required field.
    pub async fn native_cpu_hardware(self) -> Result<NativeCpuHardware> {
        crate::error::at_entry!("AdminClient::native_cpu_hardware", async move {
            self.0
                .read_native_hardware(
                    "read native CPU hardware",
                    "rest/hardware/cpu",
                    &["total_cores", "total_threads", "processors"],
                )
                .await
        })
        .await
    }

    /// Read native memory inventory. A native unsupported/permission error is an
    /// error, including HTTP 200 error envelopes; it is never an empty success.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response, `Api` for a native error or `InvalidResponse` for a missing required field.
    pub async fn native_memory_hardware(self) -> Result<NativeMemoryHardware> {
        crate::error::at_entry!("AdminClient::native_memory_hardware", async move {
            self.0
                .read_native_hardware(
                    "read native memory hardware",
                    "rest/hardware/memory",
                    &[
                        "total_physical_bytes",
                        "total_usable_bytes",
                        "supported_page_sizes",
                        "modules",
                    ],
                )
                .await
        })
        .await
    }

    /// Read native disk/partition inventory, not filesystem free space or unique
    /// physical capacity. Mount text uses the connected target's path rules.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response, `Api` for a native error or `InvalidResponse` for a missing required field.
    pub async fn native_block_hardware(self) -> Result<NativeBlockHardware> {
        crate::error::at_entry!("AdminClient::native_block_hardware", async move {
            let mut result: NativeBlockHardware = self
                .0
                .read_native_hardware(
                    "read native block hardware",
                    "rest/hardware/blockstorage",
                    &["total_size_bytes", "disks"],
                )
                .await?;
            let style = self.0.folder_path_style()?;
            for disk in result.disks.iter_mut().flatten().flatten() {
                for partition in disk.partitions.iter_mut().flatten().flatten() {
                    partition.path_style = Some(style);
                }
            }
            Ok(result)
        })
        .await
    }

    /// Read native NIC inventory/capabilities. This changes no network setting,
    /// contacts no peer, and does not interpret link labels as measured throughput.
    ///
    /// # Errors
    ///
    /// Returns `Transport` or `Timeout` if the request fails, `Http` for an unsuccessful HTTP
    /// response, `Api` for a native error or `InvalidResponse` for a missing required field.
    pub async fn native_network_hardware(self) -> Result<NativeNetworkHardware> {
        crate::error::at_entry!("AdminClient::native_network_hardware", async move {
            self.0
                .read_native_hardware(
                    "read native network hardware",
                    "rest/hardware/network",
                    &["nics"],
                )
                .await
        })
        .await
    }
}
