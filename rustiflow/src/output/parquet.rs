use std::{
    fs::File,
    net::Ipv4Addr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Instant,
};

use anyhow::{ensure, Context, Result};
use arrow_schema::{DataType, Field, Schema, TimeUnit};
use bytes::Bytes;
use parquet::{
    arrow::{add_encoded_arrow_schema_to_metadata, ArrowSchemaConverter},
    basic::{Compression, Encoding, Type},
    column::writer::{get_column_writer, ColumnCloseResult, ColumnWriter},
    data_type::ByteArray,
    file::{
        properties::{EnabledStatistics, WriterProperties},
        writer::{SerializedFileWriter, SerializedPageWriter, TrackedWrite},
    },
    schema::types::{ColumnDescPtr, TypePtr},
};
use tokio::{
    sync::{mpsc, oneshot},
    task::JoinHandle,
};

use super::{project, ExportDestination, FlowExporter, Member, Rotation, Series, ShardOutput};
use crate::{
    export_profile,
    flow_key::write_address,
    flows::{
        flow::Flow,
        row::{Record, Value},
    },
};

// Start compression early on short captures, then amortize column metadata
// and encoder setup across larger groups in sustained exports.
const FIRST_GROUP_ROWS: usize = 512;
const MAX_GROUP_ROWS: usize = 4096;

struct EncodedGroup {
    bytes: Bytes,
    columns: Vec<ColumnCloseResult>,
}

struct TextColumn {
    data: String,
    ends: Vec<usize>,
}

impl TextColumn {
    fn into_values(self) -> Vec<ByteArray> {
        let data = Bytes::from(self.data);
        let mut start = 0;
        self.ends
            .into_iter()
            .map(|end| {
                let value = ByteArray::from(data.slice(start..end));
                start = end;
                value
            })
            .collect()
    }
}

enum Column {
    Integer(Vec<i64>),
    Float(Vec<f64>),
    Text(Box<TextColumn>),
}

impl Column {
    fn new(ty: Type, capacity: usize) -> Self {
        match ty {
            Type::INT64 => Self::Integer(Vec::with_capacity(capacity)),
            Type::DOUBLE => Self::Float(Vec::with_capacity(capacity)),
            Type::BYTE_ARRAY => Self::Text(Box::new(TextColumn {
                data: String::with_capacity(capacity * 8),
                ends: Vec::with_capacity(capacity),
            })),
            _ => unreachable!("unsupported flow column type"),
        }
    }
}

// Export projections have fixed arity and Rust types for each feature set.
// Visit one empty flow at startup so even a zero-record file has its schema.
#[derive(Default)]
struct Layout {
    types: Vec<DataType>,
}

impl Record for Layout {
    fn append(&mut self, value: Value<'_>) {
        self.types.push(match value {
            Value::Integer(_) => DataType::Int64,
            Value::Float(_) => DataType::Float64,
            Value::Address(_) | Value::Text(_) | Value::FlowKey(_) => DataType::Utf8,
            Value::Timestamp(_) => DataType::Timestamp(TimeUnit::Microsecond, Some("UTC".into())),
        });
    }
}

struct BatchRow<'a>(std::slice::IterMut<'a, Column>);

impl Record for BatchRow<'_> {
    // At each field call the Value variant is known. Fold it away instead
    // of dispatching on a dynamic type for every numeric measurement.
    #[inline(always)]
    fn append(&mut self, value: Value<'_>) {
        match (self.0.next(), value) {
            (Some(Column::Integer(b)), Value::Integer(n)) => b.push(n),
            (Some(Column::Float(b)), Value::Float(n)) => b.push(n),
            (Some(Column::Integer(b)), Value::Timestamp(ts)) => b.push(ts.timestamp_micros()),
            (Some(Column::Text(b)), Value::Text(s)) => {
                b.data.push_str(s);
                b.ends.push(b.data.len());
            }
            (Some(Column::Text(b)), Value::FlowKey(key)) => {
                key.write_to(&mut b.data)
                    .expect("writing flow key to string");
                b.ends.push(b.data.len());
            }
            (Some(Column::Text(b)), Value::Address(ip)) => {
                write_address(&mut b.data, ip).expect("writing address to string");
                b.ends.push(b.data.len());
            }
            _ => unreachable!("flow projection must match its schema"),
        }
    }
}

struct Encoder {
    descriptors: Vec<ColumnDescPtr>,
    properties: Arc<WriterProperties>,
    interrupted: AtomicBool,
}

impl Encoder {
    fn interrupt(&self) {
        self.interrupted.store(true, Ordering::Relaxed);
    }

    fn columns(&self, capacity: usize) -> Vec<Column> {
        self.descriptors
            .iter()
            .map(|d| Column::new(d.physical_type(), capacity))
            .collect()
    }

    fn encode(&self, columns: Vec<Column>) -> Result<EncodedGroup> {
        let mut bytes = TrackedWrite::new(Vec::new());
        let mut chunks = Vec::with_capacity(columns.len());
        for (column, descriptor) in columns.into_iter().zip(&self.descriptors) {
            let pages = Box::new(SerializedPageWriter::new(&mut bytes));
            let mut writer = get_column_writer(descriptor.clone(), self.properties.clone(), pages);
            match (&mut writer, column) {
                (ColumnWriter::Int64ColumnWriter(w), Column::Integer(v)) => {
                    w.write_batch(&v, None, None)?
                }
                (ColumnWriter::DoubleColumnWriter(w), Column::Float(v)) => {
                    w.write_batch(&v, None, None)?
                }
                (ColumnWriter::ByteArrayColumnWriter(w), Column::Text(v)) => {
                    w.write_batch(&v.into_values(), None, None)?
                }
                _ => unreachable!("flow projection must match the physical Parquet schema"),
            };
            chunks.push(writer.close()?);
        }
        Ok(EncodedGroup {
            bytes: bytes.into_inner()?.into(),
            columns: chunks,
        })
    }
}

type GroupJob = JoinHandle<Result<EncodedGroup>>;

#[derive(Clone)]
pub struct Exporter<T> {
    projection_capacity: Option<usize>,
    encoder: Arc<Encoder>,
    jobs: mpsc::Sender<GroupJob>,
    project: fn(&T, &mut BatchRow<'_>),
}

impl<T: Flow> Exporter<T> {
    pub(super) fn is_closed(&self) -> bool {
        self.jobs.is_closed()
    }

    pub(super) async fn closed(&self) {
        self.jobs.closed().await
    }

    pub(super) fn output(&self) -> ShardOutput<T> {
        let mut shard = Shard {
            exporter: self.clone(),
            columns: self.encoder.columns(FIRST_GROUP_ROWS),
            capacity: FIRST_GROUP_ROWS,
            rows: 0,
        };
        let Some(capacity) = self.projection_capacity else {
            return ShardOutput::Parquet(shard);
        };

        // One FIFO per table preserves row order and bounds the extra flows
        // in memory. The shard holds the writer open until the queue drains.
        let (input, mut queue) = mpsc::channel(capacity);
        tokio::spawn(async move {
            while let Some(work) = queue.recv().await {
                match work {
                    Projection::Row(flow) => shard.export(&flow).await,
                    Projection::Flush(ack) => {
                        shard.flush().await;
                        let _ = ack.send(());
                    }
                }
            }
        });
        ShardOutput::QueuedParquet(Queued {
            input,
            exporter: self.clone(),
            pending: false,
        })
    }
}

enum Projection<T> {
    Row(T),
    Flush(oneshot::Sender<()>),
}

pub struct Queued<T> {
    input: mpsc::Sender<Projection<T>>,
    // Keep the writer from finalizing before this producer reports failure.
    exporter: Exporter<T>,
    pending: bool,
}

impl<T> Queued<T> {
    pub(super) async fn export(&mut self, flow: T) {
        self.pending = true;
        if self.input.send(Projection::Row(flow)).await.is_err() {
            self.exporter.encoder.interrupt();
        }
    }

    pub(super) async fn flush(&mut self) {
        if !self.pending {
            return;
        }
        // Acknowledge once every preceding row has reached the group writer.
        // Cancellation must leave the producer marked as incomplete.
        let (ack, done) = oneshot::channel();
        if self.input.send(Projection::Flush(ack)).await.is_ok() && done.await.is_ok() {
            self.pending = false;
        } else {
            self.exporter.encoder.interrupt();
        }
    }
}

impl<T> Drop for Queued<T> {
    fn drop(&mut self) {
        if self.pending {
            self.exporter.encoder.interrupt();
        }
    }
}

pub struct Shard<T> {
    exporter: Exporter<T>,
    columns: Vec<Column>,
    rows: usize,
    capacity: usize,
}

impl<T: Flow> Shard<T> {
    pub(super) async fn export(&mut self, flow: &T) {
        let start = Instant::now();
        if self.columns.is_empty() {
            self.columns = self.exporter.encoder.columns(self.capacity);
        }
        let mut row = BatchRow(self.columns.iter_mut());
        (self.exporter.project)(flow, &mut row);
        assert_eq!(row.0.len(), 0, "flow has fewer fields than its schema");
        export_profile::record_dump(start.elapsed(), 0);
        self.rows += 1;
        if self.rows == self.capacity {
            self.flush().await;
        }
    }

    pub(super) async fn flush(&mut self) {
        if self.rows == 0 {
            return;
        }
        let encoder = self.exporter.encoder.clone();
        // Reserve before spawning so a slow disk bounds both work and memory.
        // Sending the handle here preserves each shard's row order even when
        // later compression jobs finish first.
        if let Ok(permit) = self.exporter.jobs.reserve().await {
            let full = std::mem::take(&mut self.columns);
            permit.send(tokio::task::spawn_blocking(move || {
                let start = Instant::now();
                let group = encoder.encode(full)?;
                export_profile::record_write(start.elapsed());
                Ok(group)
            }));
        } else {
            // The writer returns the underlying error to the CLI.
            self.columns.clear();
        }
        self.rows = 0;
        self.capacity = (2 * self.capacity).min(MAX_GROUP_ROWS);
    }
}

impl<T> Drop for Shard<T> {
    fn drop(&mut self) {
        if self.rows != 0 || std::thread::panicking() {
            self.exporter.encoder.interrupt();
        }
    }
}

impl Member for SerializedFileWriter<File> {
    fn bytes(&self) -> u64 {
        self.bytes_written() as u64
    }

    fn finish(mut self) -> Result<()> {
        SerializedFileWriter::finish(&mut self)?;
        self.inner().sync_output()?;
        export_profile::record_file_bytes(self.bytes_written());
        Ok(())
    }
}

fn write_groups(
    mut files: Series<SerializedFileWriter<File>>,
    schema: TypePtr,
    mut jobs: mpsc::Receiver<GroupJob>,
    encoder: Arc<Encoder>,
) -> Result<()> {
    let runtime = tokio::runtime::Handle::current();
    while let Some(job) = jobs.blocking_recv() {
        let encoded = runtime.block_on(job).context("Parquet encoder failed")??;
        #[cfg(feature = "gpu-fold")]
        if crate::gpu::failed() {
            encoder.interrupt();
            continue;
        }
        let start = Instant::now();
        files.write(
            |file| {
                Ok(SerializedFileWriter::new(
                    file,
                    schema.clone(),
                    encoder.properties.clone(),
                )?)
            },
            |file| {
                let mut group = file.next_row_group()?;
                for column in encoded.columns {
                    group.append_column(&encoded.bytes, column)?;
                }
                group.close()?;
                Ok(())
            },
        )?;
        export_profile::record_write(start.elapsed());
    }
    let start = Instant::now();
    ensure!(
        !encoder.interrupted.load(Ordering::Relaxed),
        "Parquet shard stopped before its final flush"
    );
    files.finish()?;
    export_profile::record_write(start.elapsed());
    Ok(())
}

pub(super) fn spawn<T: Flow>(
    file: File,
    rotation: Option<Rotation>,
    headers: &str,
    clean: bool,
    projection_capacity: Option<usize>,
) -> Result<(FlowExporter<T>, JoinHandle<Result<()>>)> {
    let mut layout = Layout::default();
    let ip = Ipv4Addr::UNSPECIFIED.into();
    project(
        &T::new(String::new(), ip, 0, ip, 0, 0, 0),
        clean,
        &mut layout,
    );
    ensure!(
        layout.types.len() == headers.split(',').count(),
        "flow header and field counts differ"
    );
    let fields: Vec<_> = headers
        .split(',')
        .zip(layout.types)
        .map(|(name, ty)| Field::new(name, ty, false))
        .collect();
    let schema = Schema::new(fields);
    // Keep row-group min/max for predicate pushdown. These short, flat chunks
    // typically contain one data page, so page-level indexes duplicate it.
    let mut properties = WriterProperties::builder()
        .set_compression(Compression::SNAPPY)
        .set_dictionary_enabled(false)
        .set_statistics_enabled(EnabledStatistics::Chunk)
        .set_offset_index_disabled(true);
    for f in &schema.fields {
        let path = f.name().as_str().into();
        match f.data_type() {
            DataType::Utf8 => properties = properties.set_column_dictionary_enabled(path, true),
            DataType::Int64 | DataType::Timestamp(..) => {
                properties = properties.set_column_encoding(path, Encoding::DELTA_BINARY_PACKED)
            }
            DataType::Float64 => {}
            _ => unreachable!("unsupported flow column type"),
        }
    }
    let mut properties = properties.build();
    add_encoded_arrow_schema_to_metadata(&schema, &mut properties);
    let properties = Arc::new(properties);
    let physical = ArrowSchemaConverter::new().convert(&schema)?;
    let root = physical.root_schema_ptr();
    let file = SerializedFileWriter::new(file, root.clone(), properties.clone())?;
    let files = Series::new(file, rotation);
    let encoder = Arc::new(Encoder {
        descriptors: physical.columns().to_vec(),
        properties,
        interrupted: AtomicBool::new(false),
    });
    // At most one queued group per available CPU, plus the group being written.
    let (jobs, receiver) = mpsc::channel(num_cpus::get());
    let writer = {
        let encoder = encoder.clone();
        tokio::task::spawn_blocking(move || write_groups(files, root, receiver, encoder))
    };
    let exporter = Exporter::<T> {
        projection_capacity,
        encoder,
        jobs,
        project: if clean {
            |flow, row| flow.write_clean_fields(row)
        } else {
            |flow, row| flow.write_fields(row)
        },
    };
    Ok((FlowExporter::Parquet(exporter), writer))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{flows::basic_flow::BasicFlow, output::FlowSink};

    #[tokio::test]
    async fn an_interrupted_shard_cannot_finalize_a_partial_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("flows.parquet");
        let (file, rotation) = Rotation::open(path.to_str().unwrap(), 1).unwrap();
        let (exporter, writer) = spawn::<BasicFlow>(
            file,
            Some(rotation),
            &BasicFlow::get_features(),
            false,
            None,
        )
        .unwrap();
        let mut shard = exporter.shard_output();
        let ip = Ipv4Addr::LOCALHOST.into();
        shard
            .export(BasicFlow::new(String::new(), ip, 0, ip, 0, 0, 0))
            .await;
        drop(shard);
        drop(exporter);
        assert!(writer.await.unwrap().is_err());
        assert!(dir.path().join("flows.000001.parquet.partial").is_file());
        assert!(!dir.path().join("flows.000001.parquet").exists());
    }

    #[tokio::test]
    async fn each_rotated_parquet_group_has_a_complete_schema_and_footer() {
        use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("flows.parquet");
        let (file, rotation) = Rotation::open(path.to_str().unwrap(), 1).unwrap();
        let (exporter, writer) = spawn::<BasicFlow>(
            file,
            Some(rotation),
            &BasicFlow::get_features(),
            false,
            Some(1),
        )
        .unwrap();
        let mut shard = exporter.shard_output();
        let ip = Ipv4Addr::LOCALHOST.into();
        for i in 0..FIRST_GROUP_ROWS + 1 {
            shard
                .export(BasicFlow::new(None, ip, 9, ip, 13, 17, i as i64))
                .await;
        }
        shard.flush().await;
        drop(shard);
        drop(exporter);
        writer.await.unwrap().unwrap();
        for (index, expected) in [(1, FIRST_GROUP_ROWS), (2, 1)] {
            let file = File::open(dir.path().join(format!("flows.{index:06}.parquet"))).unwrap();
            let reader = ParquetRecordBatchReaderBuilder::try_new(file).unwrap();
            let fields: Vec<_> = reader
                .schema()
                .fields()
                .iter()
                .map(|f| f.name().as_str())
                .collect();
            assert_eq!(fields.join(","), BasicFlow::get_features());
            assert_eq!(
                reader.metadata().file_metadata().num_rows(),
                expected as i64
            );
        }
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
    }

    #[tokio::test]
    async fn bounded_queue_preserves_order_across_flushes() {
        use arrow_array::{Array, TimestampMicrosecondArray};
        use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
        let file = tempfile::tempfile().unwrap();
        let (exporter, writer) = spawn::<BasicFlow>(
            file.try_clone().unwrap(),
            None,
            &BasicFlow::get_features(),
            false,
            Some(1),
        )
        .unwrap();
        let mut shard = exporter.shard_output();
        let ip = Ipv4Addr::LOCALHOST.into();
        for i in 0..1_731 {
            shard
                .export(BasicFlow::new(None, ip, 9, ip, 13, 17, i))
                .await;
            if i == 623 {
                shard.flush().await;
            }
        }
        shard.flush().await;
        shard.flush().await;
        drop(shard);
        drop(exporter);
        writer.await.unwrap().unwrap();

        let mut times = Vec::new();
        let reader = ParquetRecordBatchReaderBuilder::try_new(file).unwrap();
        for batch in reader.build().unwrap() {
            let batch = batch.unwrap();
            let timestamps = batch
                .column_by_name("first_timestamp")
                .unwrap()
                .as_any()
                .downcast_ref::<TimestampMicrosecondArray>()
                .unwrap();
            times.extend_from_slice(timestamps.values());
        }
        assert_eq!(times, (0..1_731).collect::<Vec<_>>());
    }

    #[tokio::test]
    async fn dropping_unacknowledged_rows_fails_even_for_an_exact_group() {
        let (exporter, writer) = spawn::<BasicFlow>(
            tempfile::tempfile().unwrap(),
            None,
            &BasicFlow::get_features(),
            false,
            Some(1),
        )
        .unwrap();
        let mut shard = exporter.shard_output();
        let ip = Ipv4Addr::LOCALHOST.into();
        for i in 0..FIRST_GROUP_ROWS {
            shard
                .export(BasicFlow::new(None, ip, 9, ip, 13, 17, i as i64))
                .await;
        }
        drop(shard);
        drop(exporter);
        let error = writer.await.unwrap().unwrap_err();
        assert!(error.to_string().contains("final flush"));
    }
}
