import { useState, useRef, useEffect, KeyboardEvent } from "react";
import { useApp, TermLine } from "../context/AppContext";
import RemoteListenerDialog from "./RemoteListenerDialog";
import * as api from "../api/client";

function ts(): string {
  return new Date().toLocaleTimeString("en-GB", { hour12: false });
}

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

// suggestions for tab-complete inside a session
const SUGGESTIONS = [
  "whoami",
  "hostname",
  "ipconfig",
  "ipconfig /all",
  "systeminfo",
  "net user",
  "net localgroup administrators",
  "tasklist",
  "netstat -ano",
  "dir",
  "cd",
  "type",
  "reg query",
  "wmic process list brief",
  "powershell -c",
  "execmem",
];

function LineEntry({ line }: { line: TermLine }) {
  let color = "text-dragon-muted";
  let prefix = "";

  switch (line.type) {
    case "input":
      color = "text-dragon-accenthi";
      prefix = "$ ";
      break;
    case "output":
      color = "text-dragon-text";
      break;
    case "info":
      color = "text-dragon-green";
      prefix = "[+] ";
      break;
    case "error":
      color = "text-dragon-red";
      prefix = "[!] ";
      break;
  }

  return (
    <div className={`${color} whitespace-pre-wrap break-all leading-relaxed`}>
      <span className="text-dragon-dim/50 text-[10px] mr-2 select-none">
        {line.time}
      </span>
      {prefix && (
        <span className={line.type === "input" ? "text-dragon-accent" : ""}>
          {prefix}
        </span>
      )}
      {line.text}
    </div>
  );
}

interface TermProps {
  sessionId: string;
  onClose?: () => void;
}

export default function Terminal({ sessionId, onClose }: TermProps) {
  const { termHistory, sendCommand, addTermLine, sessions } = useApp();
  const [input, setInput] = useState("");
  const [cmdHistory, setCmdHistory] = useState<string[]>([]);
  const [historyIdx, setHistoryIdx] = useState(-1);
  const [showSuggestions, setShowSuggestions] = useState(false);
  const [showListenerDialog, setShowListenerDialog] = useState(false);
  const bottomRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  const lines = termHistory[sessionId] || [];
  const session = sessions.find((s) => s.id === sessionId);

  const filtered = input.trim()
    ? SUGGESTIONS.filter((s) =>
        s.toLowerCase().startsWith(input.toLowerCase())
      )
    : [];

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [lines.length]);

  useEffect(() => {
    inputRef.current?.focus();
  }, [sessionId]);

  async function doSend(cmd: string) {
    if (!cmd.trim()) return;
    setCmdHistory((prev) => [cmd, ...prev]);
    setHistoryIdx(-1);
    setInput("");
    setShowSuggestions(false);

    // intercept "execmem <path> [args]" — read PE from operator's local
    // Windows filesystem via Tauri, upload base64 to teamserver
    const execmemMatch = cmd.match(/^execmem\s+(.+)/i);
    if (execmemMatch) {
      const rest = execmemMatch[1].trim();
      // split: first token is the path (may be quoted), rest are args
      let filePath: string;
      let args: string | undefined;
      if (rest.startsWith('"') || rest.startsWith("'")) {
        const quote = rest[0];
        const endIdx = rest.indexOf(quote, 1);
        if (endIdx > 0) {
          filePath = rest.substring(1, endIdx);
          args = rest.substring(endIdx + 1).trim() || undefined;
        } else {
          filePath = rest.substring(1);
        }
      } else {
        const spaceIdx = rest.indexOf(" ");
        if (spaceIdx > 0) {
          filePath = rest.substring(0, spaceIdx);
          args = rest.substring(spaceIdx + 1).trim() || undefined;
        } else {
          filePath = rest;
        }
      }

      // show the command in terminal as input
      addTermLine(sessionId, { time: ts(), type: "input", text: cmd });
      addTermLine(sessionId, { time: ts(), type: "info", text: `[execmem] uploading ${filePath}...` });

      try {
        // read file from operator's Windows machine via Tauri
        const b64: string = await tauriInvoke("read_local_file", { path: filePath });
        addTermLine(sessionId, { time: ts(), type: "info", text: `[execmem] read ${Math.round(b64.length * 3 / 4 / 1024)} KB, sending to teamserver...` });
        // upload to teamserver
        const res = await api.execMemory(sessionId, b64, args);
        if (res.success && res.data?.output) {
          addTermLine(sessionId, { time: ts(), type: "output", text: res.data.output });
        } else if (res.error) {
          addTermLine(sessionId, { time: ts(), type: "error", text: `[execmem] ${res.error}` });
        }
      } catch (err: any) {
        addTermLine(sessionId, { time: ts(), type: "error", text: `[execmem] ${err.message || err}` });
      }
      return;
    }

    sendCommand(sessionId, cmd);
  }

  function handleKey(e: KeyboardEvent<HTMLInputElement>) {
    if (e.key === "Enter") {
      doSend(input.trim());
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      if (showSuggestions) return;
      if (historyIdx < cmdHistory.length - 1) {
        const next = historyIdx + 1;
        setHistoryIdx(next);
        setInput(cmdHistory[next]);
      }
    } else if (e.key === "ArrowDown") {
      e.preventDefault();
      if (showSuggestions) return;
      if (historyIdx > 0) {
        const next = historyIdx - 1;
        setHistoryIdx(next);
        setInput(cmdHistory[next]);
      } else {
        setHistoryIdx(-1);
        setInput("");
      }
    } else if (e.key === "Tab") {
      e.preventDefault();
      if (filtered.length === 1) {
        setInput(filtered[0]);
        setShowSuggestions(false);
      } else if (filtered.length > 1) {
        setShowSuggestions(true);
      }
    } else if (e.key === "Escape") {
      setShowSuggestions(false);
    }
  }

  function useSuggestion(s: string) {
    setInput(s);
    setShowSuggestions(false);
    inputRef.current?.focus();
  }

  function shortId(id: string): string {
    return id.substring(0, 10);
  }

  function transportColor(t: string): string {
    switch (t?.toLowerCase()) {
      case "tcp": return "text-dragon-accent";
      case "http": case "https": return "text-dragon-green";
      case "dns": return "text-dragon-amber";
      case "smb": return "text-dragon-purple";
      default: return "text-dragon-muted";
    }
  }

  const quickActions = [
    { label: "whoami", cmd: "whoami" },
    { label: "sysinfo", cmd: "systeminfo" },
    { label: "ipconfig", cmd: "ipconfig" },
    { label: "ps", cmd: "tasklist" },
    { label: "netstat", cmd: "netstat -ano" },
    { label: "dir", cmd: "dir" },
  ];

  return (
    <div className="flex-1 flex flex-col min-h-0">
      {/* session bar */}
      <div className="px-4 py-2 border-b border-dragon-border/40 bg-dragon-surface flex items-center gap-3 text-xs flex-shrink-0">
        {onClose && (
          <button
            onClick={onClose}
            className="text-dragon-dim hover:text-dragon-red text-[10px] transition mr-1"
            title="Close terminal"
          >
            [x]
          </button>
        )}
        <span className="text-dragon-accenthi font-mono text-[11px] font-medium">
          {shortId(sessionId)}
        </span>
        {session && (
          <>
            <div className="w-px h-3 bg-dragon-border/40" />
            <span className="text-dragon-dim px-1.5 py-0.5 rounded bg-dragon-surface2 border border-dragon-border/20 text-[10px]">
              L{session.level}
            </span>
            <span className={`text-[10px] font-medium ${transportColor(session.transport)}`}>
              {session.transport}
            </span>
            <span className="text-dragon-muted text-[11px] font-mono">
              {session.ip}
            </span>
            {session.hostname && (
              <span className="text-dragon-dim text-[10px]">
                ({session.hostname})
              </span>
            )}
            {session.father && session.father !== "N/A" && (
              <>
                <div className="w-px h-3 bg-dragon-border/40" />
                <span className="text-dragon-dim text-[10px]">
                  via {session.father.substring(0, 8)}
                </span>
              </>
            )}
          </>
        )}

        {/* quick actions */}
        <div className="ml-auto flex items-center gap-1">
          {quickActions.map((qa) => (
            <button
              key={qa.cmd}
              onClick={() => doSend(qa.cmd)}
              className="text-[9px] px-1.5 py-0.5 rounded bg-dragon-bg text-dragon-dim border border-dragon-border/20 hover:text-dragon-accent hover:border-dragon-accent/20 hover:bg-dragon-accent/5 transition"
              title={qa.cmd}
            >
              {qa.label}
            </button>
          ))}
          <div className="w-px h-3 bg-dragon-border/30 mx-0.5" />
          <button
            onClick={() => setShowListenerDialog(true)}
            className="btn-glow text-[9px] px-1.5 py-0.5 rounded bg-dragon-accent/8 text-dragon-accent border border-dragon-accent/15 hover:bg-dragon-accent/15 hover:text-dragon-accenthi transition"
            title="Start a listener on this client"
          >
            + listener
          </button>
        </div>
      </div>

      {/* output */}
      <div className="relative flex-1 overflow-y-auto p-4 font-mono text-[13px] space-y-0.5 scanline">
        {lines.length === 0 && (
          <div className="text-dragon-dim text-xs py-8 text-center">
            <div className="text-dragon-accent/15 text-lg mb-2 font-mono">_</div>
            <p className="text-dragon-muted">Session {shortId(sessionId)}</p>
            <p className="mt-1">Type a command below or use the quick buttons</p>
            <p className="mt-0.5 text-dragon-dim">Output arrives when the client beacons back</p>
          </div>
        )}
        {lines.map((line, i) => (
          <LineEntry key={i} line={line} />
        ))}
        <div ref={bottomRef} />
      </div>

      {/* suggestions popup */}
      {showSuggestions && filtered.length > 0 && (
        <div className="px-4">
          <div className="bg-dragon-surface2 border border-dragon-border/40 rounded-lg p-1 mb-1 shadow-xl">
            {filtered.map((s) => (
              <button
                key={s}
                onClick={() => useSuggestion(s)}
                className="block w-full text-left px-2 py-1 text-xs text-dragon-muted hover:text-dragon-accenthi hover:bg-dragon-bg/50 rounded font-mono transition"
              >
                {s}
              </button>
            ))}
          </div>
        </div>
      )}

      {/* input */}
      <div className="px-4 py-3 border-t border-dragon-border/40 bg-dragon-surface">
        <div className="flex items-center gap-2 bg-dragon-bg/80 rounded-lg px-3 py-1.5 border border-dragon-border/30 focus-within:border-dragon-accent/30 transition">
          <span className="text-dragon-accent text-sm font-mono select-none">$</span>
          <input
            ref={inputRef}
            type="text"
            value={input}
            onChange={(e) => {
              setInput(e.target.value);
              setHistoryIdx(-1);
              if (e.target.value.length > 0) {
                setShowSuggestions(true);
              } else {
                setShowSuggestions(false);
              }
            }}
            onKeyDown={handleKey}
            onFocus={() => {
              if (input.length > 0 && filtered.length > 0) {
                setShowSuggestions(true);
              }
            }}
            onBlur={() => {
              setTimeout(() => setShowSuggestions(false), 150);
            }}
            className="flex-1 bg-transparent text-sm text-dragon-text font-mono focus:outline-none placeholder-dragon-dim/40"
            placeholder="command..."
            spellCheck={false}
          />
          <button
            onClick={() => doSend(input.trim())}
            className="text-dragon-dim hover:text-dragon-accent text-[10px] transition px-2 py-0.5 rounded hover:bg-dragon-accent/5"
          >
            Send
          </button>
        </div>
      </div>

      {showListenerDialog && (
        <RemoteListenerDialog
          sessionId={sessionId}
          onClose={() => setShowListenerDialog(false)}
        />
      )}
    </div>
  );
}