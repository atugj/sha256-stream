use std::env;
use std::fs::File;
use std::io::{self, BufReader, Read};
use std::process;

mod sha256;

const DEFAULT_CHUNK_SIZE: usize = 65_536;
const MAX_CHUNK_SIZE: usize = 8 * 1024 * 1024;

#[derive(Debug, PartialEq)]
struct Options {
    path: Option<String>,
    chunk_size: usize,
}

fn usage() -> &'static str {
    "Usage: sha256s [FILE] [--chunk BYTES]\n\nHash stdin when FILE is omitted or a single dash is used.\n\nOptions:\n  --chunk BYTES  Read size per update (default: 65536)\n  -h, --help     Show this help\n"
}

fn parse_args(args: &[String]) -> Result<Options, String> {
    let mut path = None;
    let mut chunk_size = DEFAULT_CHUNK_SIZE;
    let mut index = 0;

    while index < args.len() {
        let arg = &args[index];
        if arg == "--chunk" {
            index += 1;
            let raw = args
                .get(index)
                .ok_or_else(|| "--chunk requires a value".to_string())?;
            chunk_size = parse_chunk_size(raw)?;
        } else if let Some(raw) = arg.strip_prefix("--chunk=") {
            chunk_size = parse_chunk_size(raw)?;
        } else if arg.starts_with('-') && arg != "-" {
            return Err(format!("unknown option: {arg}"));
        } else if path.is_some() {
            return Err("only one input path is supported".to_string());
        } else {
            path = Some(arg.clone());
        }
        index += 1;
    }

    Ok(Options { path, chunk_size })
}

fn parse_chunk_size(raw: &str) -> Result<usize, String> {
    let size = raw
        .parse::<usize>()
        .map_err(|_| format!("invalid chunk size: {raw}"))?;
    if size == 0 {
        return Err("chunk size must be greater than zero".to_string());
    }
    if size > MAX_CHUNK_SIZE {
        return Err(format!("chunk size must be at most {MAX_CHUNK_SIZE}"));
    }
    Ok(size)
}

fn hash_reader<R: Read>(mut reader: R, chunk_size: usize) -> io::Result<[u8; 32]> {
    let mut hasher = sha256::Sha256::new();
    let mut buffer = vec![0u8; chunk_size];
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hasher.finalize())
}

fn run(args: &[String]) -> Result<(), String> {
    if args.iter().any(|arg| arg == "-h" || arg == "--help") {
        print!("{}", usage());
        return Ok(());
    }

    let options = parse_args(args)?;
    let digest = match options.path.as_deref() {
        None | Some("-") => {
            let stdin = io::stdin();
            let reader = stdin.lock();
            hash_reader(reader, options.chunk_size)
                .map_err(|error| format!("failed to read stdin: {error}"))?
        }
        Some(path) => {
            let file = File::open(path).map_err(|error| format!("failed to open {path}: {error}"))?;
            let reader = BufReader::new(file);
            hash_reader(reader, options.chunk_size)
                .map_err(|error| format!("failed to read {path}: {error}"))?
        }
    };
    println!("{}", sha256::to_hex(&digest));
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if let Err(message) = run(&args) {
        eprintln!("error: {message}");
        process::exit(2);
    }
}
