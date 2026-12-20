use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use std::path::PathBuf;
use tauri::command;

// read a local file and return its content as base64
// used by execmem to send local exe files to clients
#[command]
async fn read_local_file(path: String) -> Result<String, String> {
    let p = PathBuf::from(&path);

    if !p.exists() {
        return Err(format!("file not found: {}", path));
    }

    let bytes = tokio::fs::read(&p)
        .await
        .map_err(|e| format!("read error: {}", e))?;

    Ok(B64.encode(&bytes))
}

// list files in a directory
#[command]
async fn list_directory(path: String) -> Result<Vec<String>, String> {
    let p = PathBuf::from(&path);

    if !p.is_dir() {
        return Err(format!("not a directory: {}", path));
    }

    let mut entries = Vec::new();
    let mut dir = tokio::fs::read_dir(&p)
        .await
        .map_err(|e| format!("read dir error: {}", e))?;

    while let Some(entry) = dir.next_entry().await.map_err(|e| e.to_string())? {
        if let Some(name) = entry.file_name().to_str() {
            entries.push(name.to_string());
        }
    }

    entries.sort();
    Ok(entries)
}

// save base64-encoded file data to a local path
// used to download generated payloads from the teamserver to the GUI host
#[command]
async fn save_file(path: String, data_b64: String) -> Result<String, String> {
    let bytes = B64
        .decode(&data_b64)
        .map_err(|e| format!("base64 decode error: {}", e))?;

    let p = PathBuf::from(&path);

    // create parent directory if needed
    if let Some(parent) = p.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| format!("mkdir error: {}", e))?;
    }

    tokio::fs::write(&p, &bytes)
        .await
        .map_err(|e| format!("write error: {}", e))?;

    Ok(format!("saved {} bytes to {}", bytes.len(), path))
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .invoke_handler(tauri::generate_handler![read_local_file, list_directory, save_file])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}