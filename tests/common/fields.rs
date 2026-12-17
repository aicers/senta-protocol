use senta_protocol::{
    host::{CollectionMode, OsFamily, OsInfo},
    telemetry::{NetStateSource, Record, RecordBody, RecordHeader},
};
use uuid::Uuid;

pub fn record(kind: u16, body: RecordBody) -> Record {
    let time = "2024-01-01T00:00:00Z".parse().unwrap();
    Record {
        kind,
        schema: 1,
        body,
        header: RecordHeader {
            endpoint_id: Uuid::from_u128(0xabcdef01234567890123456789abcdef),
            stream: Uuid::nil(),
            seq: 0,
            event_time: time,
            collected_at: time,
            clock_offset: None,
            hostname: "host".into(),
            ips: vec![],
            default_route_ip: None,
            net_state_source: NetStateSource::Unknown,
            os: OsInfo {
                family: OsFamily::Windows,
                version: "test".into(),
            },
            collection_mode: CollectionMode::Extended,
            process_key: None,
        },
    }
}
