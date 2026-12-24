mod connection_order;
mod parquet;
mod rotation;

use crate::{
    args::{ExportMethodType, OutputConfig},
    export_profile,
    flows::{
        flow::Flow,
        row::{CsvRow, Record},
    },
};
use anyhow::{ensure, Context, Result};
use connection_order::Message;
use log::error;
use rotation::{Member, Rotation, Series};
use std::{
    fs::File,
    io::{BufWriter, Write},
    sync::{Arc, Mutex},
    time::Instant,
};
use tokio::{sync::mpsc, task::JoinHandle};

const SHARD_FLOW_QUEUE_CAPACITY: usize = 256;
const ENCODER_FLOW_BATCH: usize = 64;
const ENCODED_CHUNK_BYTES: usize = 64 * 1024;
const ENCODED_CHUNK_QUEUE_CAPACITY: usize = 64;

pub enum FlowExporter<T> {
    Shared(mpsc::Sender<Message<T>>),
    Parquet(parquet::Exporter<T>),
    Csv {
        clean: bool,
        chunks: mpsc::Sender<String>,
        queue_capacity: usize,
        encoders: Arc<Mutex<Vec<JoinHandle<()>>>>,
    },
}

pub enum ShardOutput<T> {
    Shared {
        messages: mpsc::Sender<Message<T>>,
        offline_shard: Option<usize>,
    },
    Channel(mpsc::Sender<T>),
    Parquet(parquet::Shard<T>),
    QueuedParquet(parquet::Queued<T>),
    Closed,
}

impl<T> From<mpsc::Sender<T>> for ShardOutput<T> {
    fn from(sender: mpsc::Sender<T>) -> Self {
        Self::Channel(sender)
    }
}

impl<T: Flow> ShardOutput<T> {
    pub async fn export(&mut self, flow: T) {
        let closed = match self {
            Self::Channel(sender) => sender.send(flow).await.is_err(),
            Self::Shared { messages, .. } => messages.send(Message::Flow(flow)).await.is_err(),
            Self::Parquet(shard) => return shard.export(&flow).await,
            Self::QueuedParquet(queue) => return queue.export(flow).await,
            Self::Closed => return,
        };
        if closed {
            *self = Self::Closed;
            error!("Failed to send flow: export channel is closed");
        }
    }

    pub async fn publish_watermark(&self, timestamp_us: i64) {
        if let Self::Shared {
            messages,
            offline_shard: Some(shard),
        } = self
        {
            let _ = messages
                .send(Message::Watermark {
                    shard: *shard,
                    timestamp_us,
                })
                .await;
        }
    }

    pub async fn flush(&mut self) {
        match self {
            Self::Parquet(shard) => shard.flush().await,
            Self::QueuedParquet(queue) => queue.flush().await,
            Self::Shared { .. } | Self::Channel(_) | Self::Closed => {}
        }
    }
}

pub trait FlowSink<T>: Send + 'static {
    fn is_closed(&self) -> bool;
    fn closed(&self) -> impl std::future::Future<Output = ()> + Send;

    fn shard_output(&self) -> ShardOutput<T>;

    fn pcap_shard_output(&self, _shard: usize) -> ShardOutput<T> {
        self.shard_output()
    }
}

impl<T: Flow> FlowSink<T> for mpsc::Sender<T> {
    fn is_closed(&self) -> bool {
        self.is_closed()
    }

    async fn closed(&self) {
        self.closed().await
    }

    fn shard_output(&self) -> ShardOutput<T> {
        self.clone().into()
    }
}

impl<T: Flow> FlowSink<T> for FlowExporter<T> {
    fn is_closed(&self) -> bool {
        match self {
            Self::Shared(messages) => messages.is_closed(),
            Self::Parquet(exporter) => exporter.is_closed(),
            Self::Csv { chunks, .. } => chunks.is_closed(),
        }
    }

    async fn closed(&self) {
        match self {
            Self::Shared(messages) => messages.closed().await,
            Self::Parquet(exporter) => exporter.closed().await,
            Self::Csv { chunks, .. } => chunks.closed().await,
        }
    }

    fn shard_output(&self) -> ShardOutput<T> {
        let (clean, chunk_sender, capacity, encoders) = match self {
            Self::Shared(messages) => {
                return ShardOutput::Shared {
                    messages: messages.clone(),
                    offline_shard: None,
                }
            }
            Self::Parquet(exporter) => return exporter.output(),
            Self::Csv {
                clean,
                chunks,
                queue_capacity,
                encoders,
            } => (*clean, chunks.clone(), *queue_capacity, encoders),
        };
        let (flow_sender, mut flow_receiver) = mpsc::channel::<T>(capacity);

        let encoder = tokio::spawn(async move {
            let mut flows = Vec::with_capacity(ENCODER_FLOW_BATCH);
            let mut chunk = String::with_capacity(ENCODED_CHUNK_BYTES);

            while flow_receiver
                .recv_many(&mut flows, ENCODER_FLOW_BATCH)
                .await
                > 0
            {
                for flow in flows.drain(..) {
                    let dump_start = Instant::now();
                    let start = chunk.len();
                    project(&flow, clean, &mut CsvRow::new(&mut chunk));
                    export_profile::record_dump(dump_start.elapsed(), chunk.len() - start);
                    chunk.push('\n');
                }

                // Publish partial chunks when a shard goes quiet.
                if chunk.len() >= ENCODED_CHUNK_BYTES || flow_receiver.is_empty() {
                    let full_chunk =
                        std::mem::replace(&mut chunk, String::with_capacity(ENCODED_CHUNK_BYTES));
                    if chunk_sender.send(full_chunk).await.is_err() {
                        error!("Failed to send encoded flows: output writer is closed");
                        return;
                    }
                }
            }

            if !chunk.is_empty() && chunk_sender.send(chunk).await.is_err() {
                error!("Failed to send encoded flows: output writer is closed");
            }
        });

        encoders.lock().unwrap().push(encoder);
        flow_sender.into()
    }

    fn pcap_shard_output(&self, shard: usize) -> ShardOutput<T> {
        match self {
            Self::Shared(messages) => ShardOutput::Shared {
                messages: messages.clone(),
                offline_shard: Some(shard),
            },
            _ => self.shard_output(),
        }
    }
}

fn project<T: Flow>(flow: &T, clean: bool, row: &mut impl Record) {
    if clean {
        flow.write_clean_fields(row);
    } else {
        flow.write_fields(row);
    }
}

#[cfg(all(target_os = "linux", feature = "verbs-ingress"))]
pub(crate) fn domain_outputs(output: OutputConfig, count: usize) -> Result<Vec<OutputConfig>> {
    use std::os::unix::fs::DirBuilderExt;
    if count == 1 {
        return Ok(vec![output]);
    }
    let extension = match output.output {
        ExportMethodType::Csv => "csv",
        ExportMethodType::Parquet => "parquet",
        ExportMethodType::Print => anyhow::bail!("independent domains require file output"),
    };
    let dir = output.export_path.as_deref().unwrap_or("output");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(dir)
        .with_context(|| {
            format!("creating {dir:?} (use a new directory for independent domains)")
        })?;
    Ok((0..count)
        .map(|index| OutputConfig {
            export_path: Some(format!("{dir}/port-{index}.{extension}")),
            ..output.clone()
        })
        .collect())
}

pub fn spawn_output_writer<T: Flow>(
    output: OutputConfig,
    offline_shards: Option<u8>,
) -> Result<(FlowExporter<T>, JoinHandle<Result<()>>)> {
    let (exporter, writer) = spawn_writer::<T>(output)?;
    if !T::USES_CONNECTION_HISTORY {
        return Ok((exporter, writer));
    }

    // History and output must agree on connection order across shards.
    let (sender, receiver) = mpsc::channel(SHARD_FLOW_QUEUE_CAPACITY);
    let task = tokio::spawn(async move {
        let mut output = exporter.shard_output();
        let result = tokio::select! {
            result = connection_order::export(receiver, &mut output, offline_shards) => result,
            () = exporter.closed() => Err(anyhow::anyhow!("output writer stopped")),
        };
        drop(exporter);
        output.flush().await;
        drop(output);
        writer.await??;
        result
    });
    Ok((FlowExporter::Shared(sender), task))
}

fn queue_capacity(key: &str) -> Result<Option<usize>> {
    let value = match std::env::var(key) {
        Ok(value) => value,
        Err(std::env::VarError::NotPresent) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let capacity = value
        .parse::<usize>()
        .with_context(|| format!("invalid {key}"))?;
    ensure!(
        (1..=tokio::sync::Semaphore::MAX_PERMITS).contains(&capacity),
        "{key} outside channel limits"
    );
    Ok(Some(capacity))
}

fn text_queue_capacity() -> Result<usize> {
    Ok(queue_capacity("RUSTIFLOW_TEXT_QUEUE_CAPACITY")?.unwrap_or(SHARD_FLOW_QUEUE_CAPACITY))
}

trait ExportDestination: Write + Send {
    fn sync_output(&self) -> Result<()>;
}

impl ExportDestination for File {
    fn sync_output(&self) -> Result<()> {
        // Check delayed errors only on regular files. This does not sync the parent directory.
        if self
            .metadata()
            .context("checking output file type")?
            .is_file()
        {
            self.sync_all().context("syncing output file")?;
        }
        Ok(())
    }
}

impl ExportDestination for std::io::Stdout {
    fn sync_output(&self) -> Result<()> {
        Ok(())
    }
}

struct TextWriter {
    output: BufWriter<Box<dyn ExportDestination>>,
    bytes: u64,
}

impl TextWriter {
    fn new(destination: Box<dyn ExportDestination>, header: Option<&str>) -> Result<Self> {
        let mut output = BufWriter::new(destination);
        if let Some(header) = header {
            writeln!(output, "{header}")?;
        }
        Ok(Self {
            output,
            bytes: header.map_or(0, |h| h.len() as u64 + 1),
        })
    }
}

impl Member for TextWriter {
    fn bytes(&self) -> u64 {
        self.bytes
    }

    fn finish(mut self) -> Result<()> {
        self.output.flush()?;
        self.output.get_ref().sync_output()
    }
}

fn open_explicit(path: &str, inputs: &[Arc<same_file::Handle>]) -> Result<File> {
    // Check open file identities before truncating, including hard links.
    let file = File::options()
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?;
    if !inputs.is_empty() {
        let handle = same_file::Handle::from_file(file.try_clone()?)?;
        ensure!(
            !inputs.iter().any(|input| **input == handle),
            "input and output refer to the same file"
        );
    }
    if file.metadata()?.is_file() {
        file.set_len(0)?;
    }
    Ok(file)
}

fn spawn_writer<T: Flow>(
    output: OutputConfig,
) -> Result<(FlowExporter<T>, JoinHandle<Result<()>>)> {
    let clean = output.drop_contaminant_features;
    let headers = if clean {
        T::get_features_without_contamination()
    } else {
        T::get_features()
    };
    let open = |default_path: &str| -> Result<_> {
        if let Some(mib) = output.rotate_mib {
            let path = output.export_path.as_deref().unwrap_or(default_path);
            let limit = mib
                .get()
                .checked_mul(1 << 20)
                .context("--rotate-mib exceeds the file size range")?;
            let (file, rotation) = Rotation::open(path, limit)?;
            return Ok((file, Some(rotation)));
        }
        let file = match output.export_path.as_deref() {
            Some(path) => open_explicit(path, &output.inputs)
                .with_context(|| format!("creating output file {path}")),
            None => File::create_new(default_path).with_context(|| {
                format!("creating {default_path} (set --export-path to choose a destination)")
            }),
        }?;
        Ok((file, None))
    };
    let (destination, rotation, queue_capacity): (Box<dyn ExportDestination>, _, _) =
        match output.output {
            ExportMethodType::Parquet => {
                let capacity = queue_capacity("RUSTIFLOW_PARQUET_QUEUE_CAPACITY")?;
                if let Some(capacity) = capacity {
                    log::info!("Parquet projection queue capacity={capacity} per shard");
                }
                let (file, rotation) = open("output.parquet")?;
                return parquet::spawn::<T>(file, rotation, &headers, clean, capacity);
            }
            ExportMethodType::Csv => {
                let capacity = text_queue_capacity()?;
                let (file, rotation) = open("output.csv")?;
                (Box::new(file), rotation, capacity)
            }
            ExportMethodType::Print => {
                ensure!(
                    output.rotate_mib.is_none(),
                    "--rotate-mib requires CSV or Parquet file output"
                );
                (Box::new(std::io::stdout()), None, text_queue_capacity()?)
            }
        };
    let header = output.header.then_some(headers);
    let mut files = Series::new(TextWriter::new(destination, header.as_deref())?, rotation);
    let (chunks, mut receiver) = mpsc::channel::<String>(ENCODED_CHUNK_QUEUE_CAPACITY);
    let encoders = Arc::new(Mutex::new(Vec::<JoinHandle<()>>::new()));
    let tasks = Arc::clone(&encoders);
    let task = tokio::task::spawn_blocking(move || {
        while let Some(rows) = receiver.blocking_recv() {
            // A failed GPU projection can leave a partial row. Drain without publishing.
            #[cfg(feature = "gpu-fold")]
            if crate::gpu::failed() {
                continue;
            }
            let start = Instant::now();
            files.write(
                |file| TextWriter::new(Box::new(file), header.as_deref()),
                |writer| {
                    writer.output.write_all(rows.as_bytes())?;
                    writer.bytes += rows.len() as u64;
                    if !writer.output.buffer().is_empty() && receiver.is_empty() {
                        writer.output.flush()?;
                    }
                    Ok(())
                },
            )?;
            export_profile::record_write(start.elapsed());
        }
        // Drain first so encoders cannot block on a full queue during join.
        let runtime = tokio::runtime::Handle::current();
        let tasks = std::mem::take(&mut *tasks.lock().unwrap());
        for encoder in tasks {
            runtime.block_on(encoder).context("text encoder failed")?;
        }
        files.finish()
    });
    Ok((
        FlowExporter::Csv {
            clean,
            chunks,
            queue_capacity,
            encoders,
        },
        task,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flows::basic_flow::BasicFlow;
    use std::time::Duration;

    #[cfg(all(target_os = "linux", feature = "verbs-ingress"))]
    #[tokio::test]
    async fn independent_files_preserve_order_clean_headers_and_existing_directories() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("domains");
        let output = OutputConfig {
            export_path: Some(base.to_str().unwrap().to_owned()),
            output: ExportMethodType::Csv,
            header: true,
            drop_contaminant_features: true,
            ..Default::default()
        };
        let configs = domain_outputs(output.clone(), 2).unwrap();
        assert_eq!(configs.len(), 2);
        for (index, config) in configs.into_iter().enumerate() {
            let (sender, writer) = spawn_output_writer::<BasicFlow>(config, None).unwrap();
            let FlowExporter::Csv { chunks, .. } = sender else {
                panic!("expected CSV")
            };
            chunks.send(format!("row-{index}\n")).await.unwrap();
            drop(chunks);
            writer.await.unwrap().unwrap();
        }
        assert!(domain_outputs(output, 2).is_err());
        let header = BasicFlow::get_features_without_contamination();
        for index in 0..2 {
            let bytes = std::fs::read_to_string(base.join(format!("port-{index}.csv"))).unwrap();
            assert_eq!(bytes, format!("{header}\nrow-{index}\n"));
        }
    }

    #[tokio::test]
    async fn csv_rotation_counts_repeated_headers_and_has_no_empty_tail() {
        let dir = tempfile::tempdir().unwrap();
        let config = OutputConfig {
            output: ExportMethodType::Csv,
            export_path: Some(dir.path().join("flows").to_str().unwrap().to_owned()),
            header: true,
            rotate_mib: std::num::NonZeroU64::new(1),
            ..OutputConfig::default()
        };
        let (exporter, task) = spawn_writer::<BasicFlow>(config).unwrap();
        let FlowExporter::Csv { chunks, .. } = exporter else {
            unreachable!()
        };
        let header = format!("{}\n", BasicFlow::get_features());
        let rows = format!("{}\n", "x".repeat((1 << 20) - header.len() - 1));
        for _ in 0..2 {
            chunks.send(rows.clone()).await.unwrap();
        }
        drop(chunks);
        task.await.unwrap().unwrap();
        for name in ["flows.000001", "flows.000002"] {
            let actual = std::fs::read_to_string(dir.path().join(name)).unwrap();
            assert!(actual.strip_prefix(&header) == Some(&rows));
        }
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn streams_do_not_require_file_sync() {
        let (reader, writer) = std::io::pipe().unwrap();
        let file = File::from(std::os::fd::OwnedFd::from(writer));
        file.sync_output().unwrap();
        drop(reader);
    }

    #[tokio::test]
    async fn a_shard_releases_a_closed_channel_after_one_failure() {
        let (sender, receiver) = mpsc::channel(1);
        let channel = sender.downgrade();
        let mut shard = ShardOutput::from(sender);
        drop(receiver);
        let ip = std::net::Ipv4Addr::LOCALHOST.into();
        shard
            .export(BasicFlow::new(None, ip, 9, ip, 13, 17, 0))
            .await;
        assert!(channel.upgrade().is_none());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn history_export_reports_writer_failure_while_the_producer_is_alive() {
        use crate::flows::unsw_nb15_flow::UnswNb15Flow;

        let config = OutputConfig {
            output: ExportMethodType::Csv,
            export_path: Some("/dev/full".to_owned()),
            ..OutputConfig::default()
        };
        let (exporter, writer) = spawn_output_writer::<UnswNb15Flow>(config, None).unwrap();
        let mut shard = exporter.shard_output();
        let ip = std::net::Ipv4Addr::LOCALHOST.into();
        shard
            .export(UnswNb15Flow::new(None, ip, 9, ip, 13, 17, 0))
            .await;
        tokio::time::timeout(Duration::from_secs(3), exporter.closed())
            .await
            .expect("history task kept the input open after a write error");
        assert!(exporter.is_closed());
        let error = writer.await.unwrap().unwrap_err();
        assert_eq!(
            error.downcast_ref::<std::io::Error>().unwrap().kind(),
            std::io::ErrorKind::StorageFull
        );
    }

    #[tokio::test]
    async fn cancelled_text_encoder_invalidates_the_export() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let config = OutputConfig {
            output: ExportMethodType::Csv,
            export_path: Some(file.path().to_str().unwrap().to_owned()),
            ..OutputConfig::default()
        };
        let (exporter, writer) = spawn_writer::<BasicFlow>(config).unwrap();
        // Queue one valid row, then cancel its encoder before its first poll.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let mut shard = {
            let _guard = runtime.enter();
            exporter.shard_output()
        };
        let ip = std::net::Ipv4Addr::LOCALHOST.into();
        shard
            .export(BasicFlow::new(None, ip, 9, ip, 13, 17, 0))
            .await;
        drop(shard);
        drop(exporter);
        runtime.shutdown_background();

        let error = writer.await.unwrap().unwrap_err();
        assert!(error
            .downcast_ref::<tokio::task::JoinError>()
            .unwrap()
            .is_cancelled());
    }

    #[tokio::test]
    async fn quiet_csv_writer_publishes_partial_chunks_before_shutdown() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let config = OutputConfig {
            output: ExportMethodType::Csv,
            export_path: Some(file.path().to_str().unwrap().to_owned()),
            ..OutputConfig::default()
        };
        let (exporter, task) = spawn_writer::<BasicFlow>(config).unwrap();
        let FlowExporter::Csv { chunks, .. } = exporter else {
            panic!("expected CSV writer");
        };

        let mut expected = String::new();
        for row in ["first,row\n", "second,row\n"] {
            chunks.send(row.to_owned()).await.unwrap();
            expected.push_str(row);
            tokio::time::timeout(Duration::from_secs(3), async {
                while file.as_file().metadata().unwrap().len() < expected.len() as u64 {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await
            .expect("queued CSV rows stayed buffered while idle");
            assert_eq!(std::fs::read_to_string(file.path()).unwrap(), expected);
        }
        drop(chunks);
        task.await.unwrap().unwrap();
        assert_eq!(std::fs::read_to_string(file.path()).unwrap(), expected);
    }
}
