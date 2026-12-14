use std::{
    collections::HashMap,
    io::{BufRead, BufReader, Write},
    net::{TcpListener, TcpStream},
    sync::{Arc, Mutex},
};

type Store = Arc<Mutex<HashMap<String, String>>>;

fn main() -> std::io::Result<()> {
    let store: Store = Arc::new(Mutex::new(HashMap::new()));

    println!("listening on 0.0.0.0:9001");
    for stream in TcpListener::bind("0.0.0.0:9001")?.incoming().flatten() {
        let store = store.clone();
        std::thread::spawn(move || handle_conn(stream, &store));
    }
    Ok(())
}

fn handle_conn(stream: TcpStream, store: &Store) {
    let mut out = match stream.try_clone() {
        Ok(out) => out,
        Err(_) => return,
    };
    let mut reader = BufReader::new(stream);
    let mut line = String::new();

    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => return, // client closed, or read error
            Ok(_) => {}
        }
        let response = respond(line.trim_end_matches(['\r', '\n']), store);
        if writeln!(out, "{response}").is_err() {
            return;
        }
    }
}

fn respond(line: &str, store: &Store) -> String {
    let (cmd, args) = match line.split_once(' ') {
        Some((cmd, args)) => (cmd, args),
        None => (line, ""),
    };
    match cmd {
        "PING" if args.is_empty() => "PONG".to_string(),
        "ECHO" if !args.is_empty() => args.to_string(),
        "SET" => match args.split_once(' ') {
            Some((key, value)) if !key.is_empty() => {
                store.lock().unwrap().insert(key.into(), value.into());
                "OK".to_string()
            }
            _ => "ERR".to_string(),
        },
        "GET" if !args.is_empty() => store
            .lock()
            .unwrap()
            .get(args)
            .cloned()
            .unwrap_or_else(|| "NOT_FOUND".to_string()),
        _ => "ERR".to_string(),
    }
}
