use std::{
    collections::HashMap,
    fs::File,
    io::{BufRead, BufReader, Read},
    path::{Path, PathBuf},
};

pub trait InputReader: Clone + 'static {
    type Reader: BufRead;
    fn exists(&mut self, path: &Path) -> bool;
    fn buf_reader(&mut self, path: &Path) -> std::io::Result<Self::Reader>;
}

pub trait Input {
    fn open(&mut self, name: &str) -> std::io::Result<String>;
}

#[derive(Clone, Copy)]
pub struct FileReader;
impl InputReader for FileReader {
    type Reader = BufReader<std::fs::File>;
    fn exists(&mut self, path: &Path) -> bool {
        path.exists()
    }
    fn buf_reader(&mut self, path: &Path) -> std::io::Result<Self::Reader> {
        File::open(path).map(BufReader::new)
    }
}

pub struct FileLoader<I: InputReader = FileReader> {
    root: PathBuf,
    cache: HashMap<String, String>,
    file_reader: I,
}

impl FileLoader {
    pub fn new(root: PathBuf) -> Self {
        Self { root, cache: HashMap::new(), file_reader: FileReader }
    }
}

impl<I: InputReader> FileLoader<I> {
    pub fn new_with_file_reader(file_reader: I, root: PathBuf) -> Self {
        Self { root, cache: HashMap::new(), file_reader }
    }

    pub fn open_file(&mut self, name: &str) -> std::io::Result<String> {
        if let Some(content) = self.cache.get(name) {
            return Ok(content.clone());
        }

        let mut reader = self.file_reader.buf_reader(&self.root.join(name))?;
        let mut content = String::new();
        let _len = reader.read_to_string(&mut content)?;
        self.cache.insert(name.to_owned(), content.clone());
        Ok(content)
    }
}

impl<I: InputReader> Input for FileLoader<I> {
    fn open(&mut self, name: &str) -> std::io::Result<String> {
        self.open_file(name)
    }
}

impl Input for HashMap<String, String> {
    fn open(&mut self, name: &str) -> std::io::Result<String> {
        let content = self.get(name).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::NotFound, "file not found".to_owned())
        })?;
        Ok(content.clone())
    }
}
