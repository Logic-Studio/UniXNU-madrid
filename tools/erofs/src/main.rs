//! Read one directory or file from a bounded read-only OTA partition stream.
use std::error::Error;
use std::io::{self, Read, Write};
use std::sync::Arc;

struct Partition(u64);

impl fs_core::BlockRead for Partition {
    fn read_at(&self, offset: u64, data: &mut [u8]) -> fs_core::Result<()> {
        if offset > self.0 || data.len() as u64 > self.0 - offset {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "outside image").into());
        }
        println!("R {} {}", offset, data.len());
        io::stdout().flush()?;
        io::stdin().read_exact(data)?;
        Ok(())
    }

    fn size_bytes(&self) -> u64 {
        self.0
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    let size = args.next().ok_or("missing byte count")?.parse::<u64>()?;
    let path = args.next().ok_or("missing partition path")?;
    let fs = fs_erofs::Filesystem::open(Arc::new(Partition(size)))?;
    let inode = fs.lookup_path(&path)?;
    let bytes = if inode.is_dir() {
        let mut files = Vec::new();
        for row in fs.read_dir(&inode)? {
            if fs.read_inode(row.nid)?.is_regular_file() {
                files.extend_from_slice(&row.name);
                files.push(0);
            }
        }
        files
    } else if inode.is_regular_file() && inode.size <= 32 << 20 {
        let mut data = vec![0; inode.size as usize];
        fs.read_file(&inode, 0, &mut data)?;
        data
    } else {
        return Err("expected a directory or small regular file".into());
    };
    println!("DONE");
    io::stdout().write_all(&bytes)?;
    Ok(())
}
