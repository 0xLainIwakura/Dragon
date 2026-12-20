import { useState, FormEvent } from "react";
import { useApp, Listener } from "../context/AppContext";
import * as api from "../api/client";
import { getOutputDir } from "./SettingsDialog";

declare global {
  interface Window {
    __TAURI_INTERNALS__?: any;
  }
}

async function tauriInvoke(cmd: string, args: Record<string, unknown>): Promise<any> {
  if (window.__TAURI_INTERNALS__) {
    const { invoke } = await import("@tauri-apps/api/core");
    return invoke(cmd, args);
  }
  throw new Error("not running in Tauri");
}

interface Props {
  onClose: () => void;
}

export default function GenerateDialog({ onClose }: Props) {
  const { listeners, sessions } = useApp();
  const [transport, setTransport] = useState("tcp");
  const [level, setLevel] = useState(1);
  const [ip, setIp] = useState("");
  const [port, setPort] = useState("4444");
  const [listenerName, setListenerName] = useState("");
  const [fatherId, setFatherId] = useState("");
  const [result, setResult] = useState("");
  const [resultOk, setResultOk] = useState(true);
  const [loading, setLoading] = useState(false);

  const isSMB = transport === "smb";
  const isMultiLevel = level >= 2;

  /* server-only listeners (owner == "server") */
  const serverListeners = listeners.filter(
    (l) => l.owner === "server"
  );

  /* remote listeners belonging to the selected father */
  const fatherListeners = fatherId
    ? listeners.filter((l) => l.ownerClientId === fatherId)
    : [];

  /* which set to show in the dropdown */
  const visibleListeners = isMultiLevel ? fatherListeners : serverListeners;

  // auto-fill from selected listener (works for both server and father listeners)
  function selectListener(name: string) {
    setListenerName(name);
    const l = visibleListeners.find((x) => x.name === name);
    if (l) {
      const proto = l.proto.toLowerCase().trim();
      if (proto && ["tcp", "http", "https", "dns", "smb"].includes(proto)) {
        setTransport(proto);
      }
      if (l.port) {
        setPort(l.port);
      }
    }
  }

  // when level changes, reset listener selection
  function handleLevelChange(newLevel: number) {
    setLevel(newLevel);
    setListenerName("");
    if (newLevel < 2) {
      setFatherId("");
    }
  }

  // when father changes, reset listener selection and clear the stale IP
  function handleFatherChange(selectedId: string) {
    setFatherId(selectedId);
    setListenerName("");
    // do NOT auto-fill IP from session -- session.ip is unreliable for
    // sub-clients (all inherit L1's socket address on the server side).
    // the user must enter the father's internal network IP manually.
    setIp("");
  }

  // when transport changes, reset port for SMB
  function handleTransportChange(newTransport: string) {
    setTransport(newTransport);
    if (newTransport === "smb") {
      setPort("445");
    }
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (!listenerName.trim() || !ip.trim()) return;

    setLoading(true);
    setResult("");

    try {
      const req: api.GenerateRequest = {
        transport,
        level,
        ip: ip.trim(),
        port: parseInt(port) || 4444,
        listener_name: listenerName.trim(),
      };

      if (isMultiLevel && fatherId.trim()) {
        req.father_id = fatherId.trim();
      }

      const res = await api.generatePayload(req);
      if (res.success && res.data) {
        const output = (res.data as any).output || "done";
        const failed =
          output.toLowerCase().includes("error") ||
          output.toLowerCase().includes("fail");
        setResultOk(!failed);
        setResult(output);

        // auto-download the generated file to the GUI host
        if (!failed) {
          try {
            // extract filename from output (e.g. "[GENERATE] Success: ./output/client_L1_tcp_1.2.3.4_4444.exe")
            const fnMatch = output.match(/Success:\s*(?:\.\/output\/)?(\S+\.exe)/i);
            if (fnMatch) {
              const fname = fnMatch[1];
              const dlRes = await api.downloadOutputFile(fname);
              if (dlRes.success && dlRes.data) {
                const fileData = dlRes.data as any;
                const outputDir = getOutputDir() || "C:\\dragon-output";
                const savePath = outputDir.replace(/[\\/]+$/, "") + "\\" + fileData.filename;
                try {
                  const saveMsg = await tauriInvoke("save_file", {
                    path: savePath,
                    dataB64: fileData.data,
                  });
                  setResult(output + "\n\n[DOWNLOAD] " + saveMsg);
                } catch (tauriErr: any) {
                  // fallback: browser download if not in Tauri
                  const bytes = Uint8Array.from(atob(fileData.data), (c) => c.charCodeAt(0));
                  const blob = new Blob([bytes], { type: "application/octet-stream" });
                  const url = URL.createObjectURL(blob);
                  const a = document.createElement("a");
                  a.href = url;
                  a.download = fileData.filename;
                  a.click();
                  URL.revokeObjectURL(url);
                  setResult(output + "\n\n[DOWNLOAD] Browser download started: " + fileData.filename);
                }
              }
            }
          } catch (dlErr: any) {
            setResult(output + "\n\n[DOWNLOAD] Auto-download failed: " + (dlErr?.message || dlErr));
          }
        }
      } else {
        setResultOk(false);
        setResult(res.error || "generation failed");
      }
    } catch {
      setResultOk(false);
      setResult("connection error");
    }

    setLoading(false);
  }

  return (
    <div
      className="fixed inset-0 bg-black/70 dialog-backdrop flex items-center justify-center z-50"
      onClick={(e) => { if (e.target === e.currentTarget) onClose(); }}
    >
      <div className="bg-dragon-surface border border-dragon-border/50 rounded-xl w-96 p-5 shadow-2xl">
        <div className="flex items-center justify-between mb-4">
          <h3 className="text-sm font-medium text-dragon-text tracking-wide">
            Generate Payload
          </h3>
          <button
            onClick={onClose}
            className="text-dragon-dim hover:text-dragon-muted text-xs transition"
          >
            [x]
          </button>
        </div>

        <form onSubmit={handleSubmit} className="space-y-3">
          {/* father session for multi-level (shown BEFORE listener so the
              father's remote listeners populate the dropdown below) */}
          {isMultiLevel && (
            <div>
              <label className="block text-dragon-muted text-[10px] mb-1 tracking-wide uppercase">
                Father Session
              </label>
              {sessions.length > 0 ? (
                <select
                  value={fatherId}
                  onChange={(e) => handleFatherChange(e.target.value)}
                  className="w-full bg-dragon-bg border border-dragon-border rounded px-3 py-1.5 text-sm text-dragon-text focus:outline-none focus:border-dragon-accent/40 transition"
                >
                  <option value="">-- select session --</option>
                  {sessions
                    .filter((s) => s.level < level)
                    .map((s) => (
                      <option key={s.id} value={s.id}>
                        {s.id.substring(0, 10)} - L{s.level} {s.transport} ({s.hostname || s.ip})
                      </option>
                    ))}
                </select>
              ) : (
                <input
                  type="text"
                  value={fatherId}
                  onChange={(e) => setFatherId(e.target.value)}
                  className="w-full bg-dragon-bg border border-dragon-border rounded px-3 py-1.5 text-sm text-dragon-text focus:outline-none focus:border-dragon-accent/40 transition"
                  placeholder="client ID of the father"
                  required
                />
              )}
            </div>
          )}

          {/* listener selection -- shows server listeners for L1,
              father's remote listeners for L2+ */}
          <div>
            <label className="block text-dragon-muted text-[10px] mb-1 tracking-wide uppercase">
              {isMultiLevel ? "Father Listener" : "Listener"}
            </label>
            {visibleListeners.length > 0 ? (
              <select
                value={listenerName}
                onChange={(e) => selectListener(e.target.value)}
                className="w-full bg-dragon-bg border border-dragon-border rounded px-3 py-1.5 text-sm text-dragon-text focus:outline-none focus:border-dragon-accent/40 transition"
              >
                <option value="">-- select --</option>
                {visibleListeners.map((l) => (
                  <option key={l.name} value={l.name}>
                    {l.name} ({l.proto} :{l.port})
                  </option>
                ))}
              </select>
            ) : (
              <>
                <input
                  type="text"
                  value={listenerName}
                  onChange={(e) => setListenerName(e.target.value)}
                  className="w-full bg-dragon-bg border border-dragon-border rounded px-3 py-1.5 text-sm text-dragon-text focus:outline-none focus:border-dragon-accent/40 transition"
                  placeholder={isMultiLevel ? "remote listener name on father" : "listener name"}
                  required
                />
                {isMultiLevel && fatherId && (
                  <p className="text-[9px] text-dragon-amber mt-1">
                    No remote listeners found for this father. Start one with stlistener first, or type the name manually.
                  </p>
                )}
              </>
            )}
          </div>

          <div className="flex gap-3">
            {/* transport */}
            <div className="flex-1">
              <label className="block text-dragon-muted text-[10px] mb-1 tracking-wide uppercase">
                Transport
              </label>
              <select
                value={transport}
                onChange={(e) => handleTransportChange(e.target.value)}
                className="w-full bg-dragon-bg border border-dragon-border rounded px-3 py-1.5 text-sm text-dragon-text focus:outline-none focus:border-dragon-accent/40 transition"
              >
                <option value="tcp">TCP</option>
                <option value="http">HTTP</option>
                <option value="https">HTTPS</option>
                <option value="dns">DNS</option>
                <option value="smb">SMB</option>
              </select>
            </div>

            {/* level */}
            <div className="w-20">
              <label className="block text-dragon-muted text-[10px] mb-1 tracking-wide uppercase">
                Level
              </label>
              <input
                type="number"
                value={level}
                onChange={(e) => handleLevelChange(parseInt(e.target.value) || 1)}
                min={1}
                max={10}
                className="w-full bg-dragon-bg border border-dragon-border rounded px-3 py-1.5 text-sm text-dragon-text focus:outline-none focus:border-dragon-accent/40 transition"
              />
            </div>
          </div>

          <div className="flex gap-3">
            {/* target IP */}
            <div className="flex-1">
              <label className="block text-dragon-muted text-[10px] mb-1 tracking-wide uppercase">
                {isMultiLevel ? "Father IP (internal)" : "Target IP"}
              </label>
              <input
                type="text"
                value={ip}
                onChange={(e) => setIp(e.target.value)}
                className="w-full bg-dragon-bg border border-dragon-border rounded px-3 py-1.5 text-sm text-dragon-text focus:outline-none focus:border-dragon-accent/40 transition"
                placeholder={isMultiLevel ? "internal IP of the father" : "192.168.1.100"}
                required
              />
            </div>

            {/* port (hidden for SMB) */}
            {!isSMB && (
              <div className="w-24">
                <label className="block text-dragon-muted text-[10px] mb-1 tracking-wide uppercase">
                  {isMultiLevel ? "Father Port" : "Port"}
                </label>
                <input
                  type="number"
                  value={port}
                  onChange={(e) => setPort(e.target.value)}
                  className="w-full bg-dragon-bg border border-dragon-border rounded px-3 py-1.5 text-sm text-dragon-text focus:outline-none focus:border-dragon-accent/40 transition"
                  required
                />
              </div>
            )}
          </div>

          {/* info */}
          <div className="text-[10px] text-dragon-dim bg-dragon-bg/50 rounded px-3 py-2 border border-dragon-border/20">
            {isSMB && level < 2 && (
              <p className="text-dragon-amber">SMB requires level 2 or higher</p>
            )}
            {isMultiLevel && !fatherId && (
              <p className="text-dragon-amber">Select a father session first</p>
            )}
            {!isSMB && (
              <p>
                Command: generate {transport} {level} {ip || "<ip>"} {port}{" "}
                {isMultiLevel && fatherId ? `${fatherId.substring(0, 8)} ` : ""}
                {listenerName || "<listener>"}
              </p>
            )}
            {isSMB && level >= 2 && (
              <p>
                Command: generate smb {level} {ip || "<ip>"}{" "}
                {fatherId ? fatherId.substring(0, 8) : "<father_id>"}{" "}
                {listenerName || "<listener>"}
              </p>
            )}
          </div>

          {result && (
            <div className={`text-xs p-2.5 rounded border max-h-40 overflow-y-auto ${
              resultOk
                ? "bg-dragon-green/5 border-dragon-green/15 text-dragon-green"
                : "bg-dragon-red/5 border-dragon-red/15 text-dragon-red"
            }`}>
              <pre className="whitespace-pre-wrap font-mono">{result}</pre>
            </div>
          )}

          <button
            type="submit"
            disabled={
              loading ||
              !listenerName.trim() ||
              !ip.trim() ||
              (isSMB && level < 2) ||
              (isMultiLevel && !fatherId.trim())
            }
            className="btn-glow w-full bg-dragon-accent/10 text-dragon-accenthi text-xs py-2.5 rounded-lg border border-dragon-accent/15 hover:bg-dragon-accent/18 disabled:opacity-30 transition tracking-wide font-medium mt-1"
          >
            {loading ? "Generating..." : "Generate"}
          </button>
        </form>
      </div>
    </div>
  );
}