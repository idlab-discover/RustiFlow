use anyhow::{ensure, Context, Result};
use std::{
    fs::{self, File},
    io::ErrorKind,
    path::{Path, PathBuf},
};

pub(super) struct Rotation {
    directory: PathBuf,
    prefix: String,
    extension: String,
    index: u64,
    limit: u64,
}

impl Rotation {
    pub(super) fn open(path: &str, limit: u64) -> Result<(File, Self)> {
        let base = Path::new(path);
        ensure!(
            !path.ends_with(std::path::is_separator),
            "rotation requires a file name"
        );
        match base.metadata() {
            Ok(meta) => ensure!(
                meta.is_file(),
                "rotation requires a regular file path: {path}"
            ),
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("checking rotation path {path}")),
        }
        let directory = base
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let prefix = format!(
            "{}.",
            base.file_stem()
                .context("rotation requires a file name")?
                .to_string_lossy()
        );
        let extension = base
            .extension()
            .map(|ext| format!(".{}", ext.to_string_lossy()))
            .unwrap_or_default();
        let mut rotation = Self {
            directory: directory.to_owned(),
            prefix,
            extension,
            index: 0,
            limit,
        };
        // Reject stale later members too. Readers may enumerate the entire series.
        for entry in
            fs::read_dir(directory).with_context(|| format!("checking {}", directory.display()))?
        {
            let entry = entry?;
            ensure!(
                !rotation.matches(&entry.file_name().to_string_lossy()),
                "rotation member already exists: {}",
                entry.path().display()
            );
        }
        Ok((rotation.create()?, rotation))
    }

    fn matches(&self, name: &str) -> bool {
        let Some(tail) = name.strip_prefix(&self.prefix) else {
            return false;
        };
        let digits = tail.bytes().take_while(u8::is_ascii_digit).count();
        let suffix = &tail[digits..];
        digits >= 6
            && (suffix == self.extension
                || suffix.strip_suffix(".partial") == Some(&self.extension))
    }

    fn member(&self, suffix: &str) -> PathBuf {
        self.directory.join(format!(
            "{}{:06}{}{suffix}",
            self.prefix, self.index, self.extension
        ))
    }

    fn create(&mut self) -> Result<File> {
        self.index += 1;
        let path = self.member(".partial");
        File::create_new(&path).with_context(|| format!("creating {}", path.display()))
    }

    fn publish(&self) -> Result<()> {
        let partial = self.member(".partial");
        let path = self.member("");
        #[cfg(feature = "gpu-fold")]
        ensure!(
            !crate::gpu::failed(),
            "GPU projection failed before publishing {}",
            path.display()
        );
        // A rename could replace a file created since preflight.
        fs::hard_link(&partial, &path)
            .with_context(|| format!("publishing {} with a hard link", path.display()))?;
        fs::remove_file(&partial).with_context(|| format!("removing {}", partial.display()))
    }
}

pub(super) trait Member {
    fn bytes(&self) -> u64;
    fn finish(self) -> Result<()>;
}

pub(super) struct Series<W> {
    current: Option<W>,
    rotation: Option<Rotation>,
}

impl<W: Member> Series<W> {
    pub(super) fn new(first: W, rotation: Option<Rotation>) -> Self {
        Self {
            current: Some(first),
            rotation,
        }
    }

    pub(super) fn write(
        &mut self,
        open: impl FnOnce(File) -> Result<W>,
        append: impl FnOnce(&mut W) -> Result<()>,
    ) -> Result<()> {
        let writer = match self.current.as_mut() {
            Some(w) => w,
            None => {
                let file = self
                    .rotation
                    .as_mut()
                    .context("write after export finished")?
                    .create()?;
                self.current.insert(open(file)?)
            }
        };
        append(writer)?;
        if self
            .rotation
            .as_ref()
            .is_some_and(|r| writer.bytes() >= r.limit)
        {
            self.finish()?;
        }
        Ok(())
    }

    pub(super) fn finish(&mut self) -> Result<()> {
        if let Some(writer) = self.current.take() {
            writer.finish()?;
            if let Some(rotation) = &self.rotation {
                rotation.publish()?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn existing_and_racing_members_are_never_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("x.csv");
        let path = base.to_str().unwrap();
        let stale = dir.path().join("x.000009.csv.partial");
        fs::write(&stale, "keep").unwrap();
        assert!(Rotation::open(path, 1).is_err());
        assert_eq!(fs::read(&stale).unwrap(), b"keep");
        fs::remove_file(stale).unwrap();
        let (file, rotation) = Rotation::open(path, 1).unwrap();
        drop(file);
        let raced = dir.path().join("x.000001.csv");
        fs::write(&raced, "preserve").unwrap();
        assert!(rotation.publish().is_err());
        assert_eq!(fs::read(&raced).unwrap(), b"preserve");
    }
}
