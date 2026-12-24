//! Run with scripts/verification/subsystems.py. Timings are independent, never additive.
use super::{BatchCanonicalizer, FlowTable};
use crate::{
    args::{ExportMethodType, OutputConfig},
    flows::{row::CsvRow, util::FlowExpireCause},
    output::{spawn_output_writer, FlowSink},
    pcap::decode_frame,
    Flow, RustiFlow,
};
use std::{env, fmt::Write, fs, hint::black_box, time::Instant};
use tokio::sync::mpsc;

const EPOCH_US: i64 = 1_700_000_000_000_000;

async fn export(format: ExportMethodType, path: &str, rows: Vec<RustiFlow>) -> String {
    let count = rows.len();
    let config = OutputConfig {
        output: format,
        export_path: Some(path.into()),
        header: true,
        ..OutputConfig::default()
    };
    let start = Instant::now();
    let (writer, task) = spawn_output_writer(config, None).unwrap();
    let mut shard = writer.shard_output();
    drop(writer);
    for row in rows {
        shard.export(row).await;
    }
    let tail = Instant::now();
    shard.flush().await;
    drop(shard);
    task.await.unwrap().unwrap();
    let end = Instant::now();
    let elapsed = end.duration_since(start).as_nanos();
    let drain = end.duration_since(tail).as_nanos();
    format!("{path} {count} {elapsed}\n{path}_tail 1 {drain}\n")
}

#[tokio::test]
#[ignore = "scripts/verification/subsystems.py prepares the frames and checks all output fields"]
async fn measure() {
    let flows: usize = env::var("BENCH_FLOWS").unwrap().parse().unwrap();
    let bytes: usize = env::var("BENCH_BYTES").unwrap().parse().unwrap();
    let mut timings = String::new();
    let mut report = |stage: &str, count: usize, start: Instant| {
        writeln!(timings, "{stage} {count} {}", start.elapsed().as_nanos()).unwrap();
    };
    let input = fs::read("frames").unwrap();
    let mut frames = input.chunks_exact(bytes);
    assert!(frames.remainder().is_empty());
    let first = &input[..bytes * flows];
    let passes = 1_000_000_usize.div_ceil(flows);
    let start = Instant::now();
    for _ in 0..passes {
        for data in first.chunks_exact(bytes) {
            black_box(decode_frame(black_box(data), EPOCH_US, false).unwrap());
        }
    }
    report("parse", passes * flows, start);

    // One checksummed frame per tuple, then one template per subsequent round.
    let mut packets = Vec::with_capacity((frames.len() - flows + 1) * flows);
    for data in frames.by_ref().take(flows) {
        let p = decode_frame(data, EPOCH_US, false).unwrap();
        assert_eq!(usize::from(p.source_port), 1024 + packets.len());
        packets.push(p);
    }
    for (round, data) in frames.enumerate() {
        for index in 0..flows {
            let time = EPOCH_US + 100 * (round as i64 + 1);
            let mut p = decode_frame(data, time, false).unwrap();
            let port = if p.source_port == 443 {
                &mut p.destination_port
            } else {
                &mut p.source_port
            };
            *port = packets[index].source_port;
            packets.push(p);
        }
    }
    let (initial, updates) = packets.split_at(flows);
    let end = packets.last().unwrap().timestamp_us;
    let (tx, mut rx) = mpsc::channel(flows + 1);
    let mut table = FlowTable::<RustiFlow>::new(120, 2, None, tx, 1);
    let mut keys = BatchCanonicalizer::new(false);
    let start = Instant::now();
    for batch in initial.chunks(64) {
        table.process_batch(batch, &mut keys).await;
    }
    report("insert", flows, start);
    assert_eq!(table.flow_map.len(), flows);

    let start = Instant::now();
    let mut forward = 0;
    for p in updates {
        let k = table.packet_lookup(p);
        #[cfg(not(feature = "staged-flow-lookup"))]
        let hit = table.flow_map.get(&k.key);
        #[cfg(feature = "staged-flow-lookup")]
        let hit = table.flow_map.find(k.hash, |e| e.key == k.key);
        forward += usize::from(hit.unwrap().forward_orientation == k.orientation);
    }
    report("lookup", updates.len(), start);
    assert_eq!(
        forward,
        updates.iter().filter(|p| p.destination_port == 443).count()
    );

    let mut direct: Vec<_> = initial
        .iter()
        .map(|p| {
            let mut row = RustiFlow::new(
                None,
                p.source_ip,
                p.source_port,
                p.destination_ip,
                p.destination_port,
                p.protocol,
                p.timestamp_us,
            );
            assert!(!row.update_flow(p, true));
            row
        })
        .collect();
    let start = Instant::now();
    for batch in updates.chunks_exact(flows) {
        for (row, p) in direct.iter_mut().zip(batch) {
            assert!(!row.update_flow(p, p.destination_port == 443));
        }
    }
    report("update", updates.len(), start);

    let start = Instant::now();
    for batch in updates.chunks(64) {
        table.process_batch(batch, &mut keys).await;
    }
    report("batch", updates.len(), start);
    let start = Instant::now();
    table.export_expired_flows(end).await;
    report("scan", flows, start);
    assert!(rx.is_empty());
    assert_eq!(table.flow_map.len(), flows);

    let expired = end + 3_000_000;
    let start = Instant::now();
    table.export_expired_flows(expired).await;
    report("expire", flows, start);
    assert!(table.flow_map.is_empty());
    assert_eq!(rx.len(), flows);
    let rows: Vec<_> = (0..flows).map(|_| rx.try_recv().unwrap()).collect();
    drop(table);

    let start = Instant::now();
    for row in &mut direct {
        row.close_flow(expired, FlowExpireCause::IdleTimeout);
    }
    report("finalize", flows, start);
    let mut buffer = RustiFlow::get_features();
    buffer.push('\n');
    buffer.reserve(1024 * flows);
    let start = Instant::now();
    for row in &direct {
        row.write_fields(&mut CsvRow::new(&mut buffer));
        buffer.push('\n');
    }
    report("csv_fields", flows, start);
    fs::write("fields.csv", buffer).unwrap();
    drop(direct);

    let csv = export(ExportMethodType::Csv, "writer.csv", rows.clone());
    let parquet = export(ExportMethodType::Parquet, "writer.parquet", rows);
    if env::var_os("BENCH_PARQUET_FIRST").is_some() {
        timings.push_str(&parquet.await);
        timings.push_str(&csv.await);
    } else {
        timings.push_str(&csv.await);
        timings.push_str(&parquet.await);
    }
    fs::write("timings", timings).unwrap();
}
