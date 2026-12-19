//! The reading of a senta record as the giganto-client record Giganto stores.
//!
//! This follows `src/comm/endpoint/convert.rs` of aicers/giganto, as of its
//! commit 86b37985d7aa, for the kinds endpoint rules are evaluated on. That
//! code is private to Giganto, so it cannot be depended on.

use std::net::{IpAddr, Ipv4Addr};

use anyhow::{Context, Result, bail};
use giganto_client::ingest::{
    endpoint::{ClockOffset, CollectionMode, EndpointHeader, NetStateSource, OsFamily},
    log::{Amsi, AuditRecord, Auditd, EventData, Journald, LogField, LogValue, WindowsEventLog},
    sysmon::{
        CreateRemoteThread, DnsEvent, DriverLoad, FileCreate, FileCreateStreamHash,
        FileCreationTimeChanged, FileDelete, FileDeleteDetected, ImageLoaded, NetworkConnection,
        PipeEvent, ProcessAccess, ProcessCreate, ProcessTampering, ProcessTerminated,
        RawAccessRead, RegistryKeyValueRename, RegistryObjectAddDel, RegistryValueSet,
        SysmonConfigChange, SysmonError, SysmonServiceStateChange,
    },
};
use jiff::Timestamp;
use rulec::Event;
use senta_protocol::{
    host,
    telemetry::{
        self, Record, RecordHeader,
        amsi::AmsiScanBody,
        fields::{agent, guid, hashes, logon_ids},
        kind, logs, sysmon,
    },
};

/// The separator of the results in a Sysmon `DnsQuery`'s `QueryResults`.
const DNS_QUERY_RESULTS_SEPARATOR: char = ';';

/// The agent columns of a Sysmon record.
struct Agent {
    name: String,
    id: String,
}

/// Converts a senta record into the giganto-client record it is stored as.
///
/// # Errors
///
/// Returns an error when the body does not decode for the record's kind, the
/// kind is one no rule is evaluated on, or a time does not fit an `i64` count
/// of nanoseconds.
pub fn convert(record: &Record) -> Result<Box<dyn Event>> {
    let Record {
        header,
        kind,
        schema,
        body,
    } = record;
    let endpoint = endpoint_header(header.clone(), *schema)?;
    if *kind == kind::AMSI_SCAN {
        amsi_event(AmsiScanBody::decode(body)?, endpoint)
    } else if logs::KINDS.contains(kind) {
        log_event(logs::LogBody::decode(*kind, body)?, endpoint)
    } else {
        let (name, id) = agent(header);
        sysmon_event(
            sysmon::Body::from_record_body(*kind, body)?,
            Agent { name, id },
            endpoint,
        )
    }
}

fn endpoint_header(header: RecordHeader, schema: u16) -> Result<EndpointHeader> {
    Ok(EndpointHeader {
        endpoint_id: header.endpoint_id,
        stream: header.stream,
        seq: header.seq,
        event_time: nanos("event_time", header.event_time)?,
        collected_at: nanos("collected_at", header.collected_at)?,
        clock_offset: header
            .clock_offset
            .map(|offset| {
                anyhow::Ok(ClockOffset {
                    offset_ms: offset.offset_ms,
                    uncertainty_ms: offset.uncertainty_ms,
                    measured_at: nanos("clock_offset.measured_at", offset.measured_at)?,
                })
            })
            .transpose()?,
        hostname: header.hostname,
        ips: header.ips,
        default_route_ip: header.default_route_ip,
        net_state_source: match header.net_state_source {
            telemetry::NetStateSource::Observed => NetStateSource::Observed,
            telemetry::NetStateSource::Inferred => NetStateSource::Inferred,
            telemetry::NetStateSource::Unknown => NetStateSource::Unknown,
            telemetry::NetStateSource::Other(tag) => NetStateSource::Other(tag),
            other => bail!("network state source {other:?} is not known here"),
        },
        os_family: match header.os.family {
            host::OsFamily::Windows => OsFamily::Windows,
            host::OsFamily::Linux => OsFamily::Linux,
            host::OsFamily::Macos => OsFamily::Macos,
            host::OsFamily::Other(tag) => OsFamily::Other(tag),
            other => bail!("OS family {other:?} is not known here"),
        },
        os_version: header.os.version,
        collection_mode: match header.collection_mode {
            host::CollectionMode::Extended => CollectionMode::Extended,
            host::CollectionMode::Essential => CollectionMode::Essential,
            host::CollectionMode::Other(tag) => CollectionMode::Other(tag),
            other => bail!("collection mode {other:?} is not known here"),
        },
        process_key: header.process_key.map(|key| key.value),
        schema,
    })
}

/// Returns `time` as nanoseconds since the Unix epoch.
fn nanos(field: &'static str, time: Timestamp) -> Result<i64> {
    i64::try_from(time.as_nanosecond())
        .with_context(|| format!("{field} {time} is outside the range of i64 nanoseconds"))
}

/// Returns a body time as nanoseconds since the Unix epoch, `0` when absent.
fn body_nanos(field: &'static str, time: Option<Timestamp>) -> Result<i64> {
    time.map_or(Ok(0), |time| nanos(field, time))
}

fn lower_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Returns whether a Sysmon flag written as text is `true`, in any case.
fn text_flag(flag: Option<&str>) -> bool {
    flag.is_some_and(|flag| flag.eq_ignore_ascii_case("true"))
}

/// Returns an IP address and whether it is `IPv6`: `0.0.0.0` and `false` when
/// the address is absent, else the address and the body's flag.
fn ip_with_flag(ip: Option<IpAddr>, is_ipv6: Option<bool>) -> (IpAddr, bool) {
    match ip {
        Some(ip) => (ip, is_ipv6.unwrap_or_default()),
        None => (IpAddr::V4(Ipv4Addr::UNSPECIFIED), false),
    }
}

/// Returns a `DnsQuery`'s `QueryStatus` as a number, `0` when it is absent or
/// not a decimal `u32`.
fn query_status(status: Option<&str>) -> u32 {
    status
        .filter(|status| !status.is_empty() && status.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|status| status.parse().ok())
        .unwrap_or_default()
}

/// Returns a `DnsQuery`'s `QueryResults` split on `;`, every element kept; an
/// empty list when absent.
fn query_results(results: Option<String>) -> Vec<String> {
    results
        .map(|results| {
            results
                .split(DNS_QUERY_RESULTS_SEPARATOR)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// Returns `FileCreateStreamHash`'s `Hash` as a one-element list, or an empty
/// list when absent or empty.
fn stream_hash(hash: Option<String>) -> Vec<String> {
    hash.filter(|hash| !hash.is_empty()).into_iter().collect()
}

#[allow(clippy::too_many_lines)] // One arm per Sysmon kind, each a field list.
fn sysmon_event(
    body: sysmon::Body,
    agent: Agent,
    endpoint: EndpointHeader,
) -> Result<Box<dyn Event>> {
    let Agent {
        name: agent_name,
        id: agent_id,
    } = agent;
    let endpoint = Some(endpoint);
    let event: Box<dyn Event> = match body {
        sysmon::Body::ServiceStateChange(b) => Box::new(SysmonServiceStateChange {
            agent_name,
            agent_id,
            state: b.state.unwrap_or_default(),
            version: b.version.unwrap_or_default(),
            schema_version: b.schema_version.unwrap_or_default(),
            endpoint,
        }),
        sysmon::Body::ConfigChange(b) => Box::new(SysmonConfigChange {
            agent_name,
            agent_id,
            configuration: b.configuration.unwrap_or_default(),
            configuration_file_hash: b.configuration_file_hash.unwrap_or_default(),
            endpoint,
        }),
        sysmon::Body::ErrorReport(b) => Box::new(SysmonError {
            agent_name,
            agent_id,
            id: b.id.unwrap_or_default(),
            description: b.description.unwrap_or_default(),
            endpoint,
        }),
        sysmon::Body::ProcessCreate(b) => {
            let (logon_id, logon_id_full) = logon_ids(b.logon_id);
            Box::new(ProcessCreate {
                agent_name,
                agent_id,
                process_guid: guid(b.process_guid),
                process_id: b.process_id.unwrap_or_default(),
                image: b.image.unwrap_or_default(),
                file_version: b.file_version.unwrap_or_default(),
                description: b.description.unwrap_or_default(),
                product: b.product.unwrap_or_default(),
                company: b.company.unwrap_or_default(),
                original_file_name: b.original_file_name.unwrap_or_default(),
                command_line: b.command_line.unwrap_or_default(),
                current_directory: b.current_directory.unwrap_or_default(),
                user: b.user.unwrap_or_default(),
                logon_guid: guid(b.logon_guid),
                logon_id,
                terminal_session_id: b.terminal_session_id.unwrap_or_default(),
                integrity_level: b.integrity_level.unwrap_or_default(),
                hashes: hashes(b.hashes.as_deref()),
                parent_process_guid: guid(b.parent_process_guid),
                parent_process_id: b.parent_process_id.unwrap_or_default(),
                parent_image: b.parent_image.unwrap_or_default(),
                parent_command_line: b.parent_command_line.unwrap_or_default(),
                parent_user: b.parent_user.unwrap_or_default(),
                endpoint,
                logon_id_full,
            })
        }
        sysmon::Body::FileCreateTime(b) => Box::new(FileCreationTimeChanged {
            agent_name,
            agent_id,
            process_guid: guid(b.process_guid),
            process_id: b.process_id.unwrap_or_default(),
            image: b.image.unwrap_or_default(),
            target_filename: b.target_filename.unwrap_or_default(),
            creation_utc_time: body_nanos("creation_utc_time", b.creation_utc_time)?,
            previous_creation_utc_time: body_nanos(
                "previous_creation_utc_time",
                b.previous_creation_utc_time,
            )?,
            user: b.user.unwrap_or_default(),
            endpoint,
        }),
        sysmon::Body::NetworkConnect(b) => {
            let (source_ip, source_is_ipv6) = ip_with_flag(b.source_ip, b.source_is_ipv6);
            let (destination_ip, destination_is_ipv6) =
                ip_with_flag(b.destination_ip, b.destination_is_ipv6);
            Box::new(NetworkConnection {
                agent_name,
                agent_id,
                process_guid: guid(b.process_guid),
                process_id: b.process_id.unwrap_or_default(),
                image: b.image.unwrap_or_default(),
                user: b.user.unwrap_or_default(),
                protocol: b.protocol.unwrap_or_default(),
                initiated: b.initiated.unwrap_or_default(),
                source_is_ipv6,
                source_ip,
                source_hostname: b.source_hostname.unwrap_or_default(),
                source_port: b.source_port.unwrap_or_default(),
                source_port_name: b.source_port_name.unwrap_or_default(),
                destination_is_ipv6,
                destination_ip,
                destination_hostname: b.destination_hostname.unwrap_or_default(),
                destination_port: b.destination_port.unwrap_or_default(),
                destination_port_name: b.destination_port_name.unwrap_or_default(),
                endpoint,
            })
        }
        sysmon::Body::ProcessTerminate(b) => Box::new(ProcessTerminated {
            agent_name,
            agent_id,
            process_guid: guid(b.process_guid),
            process_id: b.process_id.unwrap_or_default(),
            image: b.image.unwrap_or_default(),
            user: b.user.unwrap_or_default(),
            endpoint,
        }),
        sysmon::Body::DriverLoad(b) => Box::new(DriverLoad {
            agent_name,
            agent_id,
            image_loaded: b.image_loaded.unwrap_or_default(),
            hashes: hashes(b.hashes.as_deref()),
            signed: text_flag(b.signed.as_deref()),
            signature: b.signature.unwrap_or_default(),
            signature_status: b.signature_status.unwrap_or_default(),
            endpoint,
        }),
        sysmon::Body::ImageLoad(b) => Box::new(ImageLoaded {
            agent_name,
            agent_id,
            process_guid: guid(b.process_guid),
            process_id: b.process_id.unwrap_or_default(),
            image: b.image.unwrap_or_default(),
            image_loaded: b.image_loaded.unwrap_or_default(),
            file_version: b.file_version.unwrap_or_default(),
            description: b.description.unwrap_or_default(),
            product: b.product.unwrap_or_default(),
            company: b.company.unwrap_or_default(),
            original_file_name: b.original_file_name.unwrap_or_default(),
            hashes: hashes(b.hashes.as_deref()),
            signed: text_flag(b.signed.as_deref()),
            signature: b.signature.unwrap_or_default(),
            signature_status: b.signature_status.unwrap_or_default(),
            user: b.user.unwrap_or_default(),
            endpoint,
        }),
        sysmon::Body::CreateRemoteThread(b) => Box::new(CreateRemoteThread {
            agent_name,
            agent_id,
            source_process_guid: guid(b.source_process_guid),
            source_process_id: b.source_process_id.unwrap_or_default(),
            source_image: b.source_image.unwrap_or_default(),
            target_process_guid: guid(b.target_process_guid),
            target_process_id: b.target_process_id.unwrap_or_default(),
            target_image: b.target_image.unwrap_or_default(),
            new_thread_id: b.new_thread_id.unwrap_or_default(),
            start_address: b.start_address.unwrap_or_default(),
            start_module: b.start_module.unwrap_or_default(),
            start_function: b.start_function.unwrap_or_default(),
            source_user: b.source_user.unwrap_or_default(),
            target_user: b.target_user.unwrap_or_default(),
            endpoint,
        }),
        sysmon::Body::RawAccessRead(b) => Box::new(RawAccessRead {
            agent_name,
            agent_id,
            process_guid: guid(b.process_guid),
            process_id: b.process_id.unwrap_or_default(),
            image: b.image.unwrap_or_default(),
            device: b.device.unwrap_or_default(),
            user: b.user.unwrap_or_default(),
            endpoint,
        }),
        sysmon::Body::ProcessAccess(b) => Box::new(ProcessAccess {
            agent_name,
            agent_id,
            source_process_guid: guid(b.source_process_guid),
            source_process_id: b.source_process_id.unwrap_or_default(),
            source_thread_id: b.source_thread_id.unwrap_or_default(),
            source_image: b.source_image.unwrap_or_default(),
            target_process_guid: guid(b.target_process_guid),
            target_process_id: b.target_process_id.unwrap_or_default(),
            target_image: b.target_image.unwrap_or_default(),
            granted_access: b.granted_access.unwrap_or_default(),
            call_trace: b.call_trace.unwrap_or_default(),
            source_user: b.source_user.unwrap_or_default(),
            target_user: b.target_user.unwrap_or_default(),
            endpoint,
        }),
        sysmon::Body::FileCreate(b) => Box::new(FileCreate {
            agent_name,
            agent_id,
            process_guid: guid(b.process_guid),
            process_id: b.process_id.unwrap_or_default(),
            image: b.image.unwrap_or_default(),
            target_filename: b.target_filename.unwrap_or_default(),
            creation_utc_time: body_nanos("creation_utc_time", b.creation_utc_time)?,
            user: b.user.unwrap_or_default(),
            endpoint,
        }),
        sysmon::Body::RegistryAddDelete(b) => Box::new(RegistryObjectAddDel {
            agent_name,
            agent_id,
            event_type: b.event_type.unwrap_or_default(),
            process_guid: guid(b.process_guid),
            process_id: b.process_id.unwrap_or_default(),
            image: b.image.unwrap_or_default(),
            target_object: b.target_object.unwrap_or_default(),
            user: b.user.unwrap_or_default(),
            endpoint,
        }),
        sysmon::Body::RegistryValueSet(b) => Box::new(RegistryValueSet {
            agent_name,
            agent_id,
            event_type: b.event_type.unwrap_or_default(),
            process_guid: guid(b.process_guid),
            process_id: b.process_id.unwrap_or_default(),
            image: b.image.unwrap_or_default(),
            target_object: b.target_object.unwrap_or_default(),
            details: b.details.unwrap_or_default(),
            user: b.user.unwrap_or_default(),
            endpoint,
        }),
        sysmon::Body::RegistryRename(b) => Box::new(RegistryKeyValueRename {
            agent_name,
            agent_id,
            event_type: b.event_type.unwrap_or_default(),
            process_guid: guid(b.process_guid),
            process_id: b.process_id.unwrap_or_default(),
            image: b.image.unwrap_or_default(),
            target_object: b.target_object.unwrap_or_default(),
            new_name: b.new_name.unwrap_or_default(),
            user: b.user.unwrap_or_default(),
            endpoint,
        }),
        sysmon::Body::FileCreateStreamHash(b) => Box::new(FileCreateStreamHash {
            agent_name,
            agent_id,
            process_guid: guid(b.process_guid),
            process_id: b.process_id.unwrap_or_default(),
            image: b.image.unwrap_or_default(),
            target_filename: b.target_filename.unwrap_or_default(),
            creation_utc_time: body_nanos("creation_utc_time", b.creation_utc_time)?,
            hash: stream_hash(b.hash),
            contents: b.contents.unwrap_or_default(),
            user: b.user.unwrap_or_default(),
            endpoint,
        }),
        sysmon::Body::PipeCreated(b) => Box::new(PipeEvent {
            agent_name,
            agent_id,
            event_type: b.event_type.unwrap_or_default(),
            process_guid: guid(b.process_guid),
            process_id: b.process_id.unwrap_or_default(),
            pipe_name: b.pipe_name.unwrap_or_default(),
            image: b.image.unwrap_or_default(),
            user: b.user.unwrap_or_default(),
            endpoint,
        }),
        sysmon::Body::DnsQuery(b) => Box::new(DnsEvent {
            agent_name,
            agent_id,
            process_guid: guid(b.process_guid),
            process_id: b.process_id.unwrap_or_default(),
            query_name: b.query_name.unwrap_or_default(),
            query_status: query_status(b.query_status.as_deref()),
            query_results: query_results(b.query_results),
            image: b.image.unwrap_or_default(),
            user: b.user.unwrap_or_default(),
            endpoint,
        }),
        sysmon::Body::FileDelete(b) => Box::new(FileDelete {
            agent_name,
            agent_id,
            process_guid: guid(b.process_guid),
            process_id: b.process_id.unwrap_or_default(),
            user: b.user.unwrap_or_default(),
            image: b.image.unwrap_or_default(),
            target_filename: b.target_filename.unwrap_or_default(),
            hashes: hashes(b.hashes.as_deref()),
            is_executable: b.is_executable.unwrap_or_default(),
            archived: text_flag(b.archived.as_deref()),
            endpoint,
        }),
        sysmon::Body::ProcessTampering(b) => Box::new(ProcessTampering {
            agent_name,
            agent_id,
            process_guid: guid(b.process_guid),
            process_id: b.process_id.unwrap_or_default(),
            image: b.image.unwrap_or_default(),
            tamper_type: b.r#type.unwrap_or_default(),
            user: b.user.unwrap_or_default(),
            endpoint,
        }),
        sysmon::Body::FileDeleteDetected(b) => Box::new(FileDeleteDetected {
            agent_name,
            agent_id,
            process_guid: guid(b.process_guid),
            process_id: b.process_id.unwrap_or_default(),
            user: b.user.unwrap_or_default(),
            image: b.image.unwrap_or_default(),
            target_filename: b.target_filename.unwrap_or_default(),
            hashes: hashes(b.hashes.as_deref()),
            is_executable: b.is_executable.unwrap_or_default(),
            endpoint,
        }),
        // `sysmon::Body` is non-exhaustive.
        other => bail!("record kind {} has no stored form here", other.kind()),
    };
    Ok(event)
}

fn amsi_event(b: AmsiScanBody, endpoint: EndpointHeader) -> Result<Box<dyn Event>> {
    Ok(Box::new(Amsi {
        app_name: b.app_name,
        app_family: b.app_family,
        content_name: b.content_name,
        session: b.session,
        process_id: b.process_id,
        process_start_time: b
            .process_start_time
            .map(|time| nanos("process_start_time", time))
            .transpose()?,
        process_image: b.process_image,
        user_sid: b.user_sid,
        content_state: b.content_state,
        content_text: b.content_text,
        content_bytes: b.content_bytes,
        original_size: b.original_size,
        truncated: b.truncated,
        content_sha256: lower_hex(&b.content_sha256),
        stored_sha256: b.stored_sha256.map(|hash| lower_hex(&hash)),
        suppressed_count: b.suppressed_count,
        provider_dropped: b.provider_dropped,
        endpoint,
    }))
}

fn log_event(body: logs::LogBody, endpoint: EndpointHeader) -> Result<Box<dyn Event>> {
    let event: Box<dyn Event> = match body {
        logs::LogBody::WindowsEventLog(b) => Box::new(WindowsEventLog {
            channel: b.channel,
            provider: b.provider,
            event_id: b.event_id,
            version: b.version,
            level: b.level,
            task: b.task,
            opcode: b.opcode,
            keywords: b.keywords,
            record_id: b.record_id,
            computer: b.computer,
            user_sid: b.user_sid,
            event_data: b.event_data.map(|data| {
                data.into_iter()
                    .map(|logs::EventData { name, value }| EventData { name, value })
                    .collect()
            }),
            user_data_xml: b.user_data_xml,
            endpoint,
        }),
        logs::LogBody::Journald(b) => Box::new(Journald {
            fields: b.fields.map(log_fields),
            endpoint,
        }),
        logs::LogBody::Auditd(b) => Box::new(Auditd {
            serial: b.serial,
            records: b.records.map(|records| {
                records
                    .into_iter()
                    .map(
                        |logs::AuditRecord {
                             record_type,
                             fields,
                         }| AuditRecord {
                            record_type,
                            fields: log_fields(fields),
                        },
                    )
                    .collect()
            }),
            endpoint,
        }),
        // `logs::LogBody` is non-exhaustive.
        other => bail!("record kind {} has no stored form here", other.kind()),
    };
    Ok(event)
}

fn log_fields(fields: Vec<logs::LogField>) -> Vec<LogField> {
    fields
        .into_iter()
        .map(|logs::LogField { name, value }| LogField {
            name,
            value: match value {
                logs::LogValue::Text(text) => LogValue::Text(text),
                logs::LogValue::Bytes(bytes) => LogValue::Bytes(bytes),
            },
        })
        .collect()
}
