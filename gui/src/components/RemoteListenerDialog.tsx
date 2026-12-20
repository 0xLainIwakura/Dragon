import { useState, FormEvent } from "react";
import { useApp } from "../context/AppContext";
import * as api from "../api/client";

interface Props {
  sessionId: string;
  onClose: () => void;
}

export default function RemoteListenerDialog({ sessionId, onClose }: Props) {
  const { sessions, refreshListeners } = useApp();
  const session = sessions.find((s) => s.id === sessionId);

  const [name, setName] = useState("");
  const [protocol, setProtocol] = useState("tcp");
  const [lport, setLport] = useState("8443");
  const [result, setResult] = useState("");
  const [resultOk, setResultOk] = useState(true);
  const [loading, setLoading] = useState(false);

  const isSMB = protocol === "smb";

  // parent port: the port of the listener the client is connected through
  const parentPort = parseInt(session?.listenerPort || "0") || 0;

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (!name.trim()) return;
    if (!isSMB && !lport.trim()) return;
    if (parentPort === 0) {
      setResultOk(false);
      setResult("cannot determine parent port from session data");
      return;
    }

    setLoading(true);
    setResult("");

    try {
      const body: any = {
        name: name.trim(),
        protocol,
        level: session?.level || 1,
        parent_port: parentPort,
      };
      if (!isSMB) {
        body.lport = parseInt(lport) || 8443;
      }

      const res = await api.request<api.CommandResponse>(
        "POST",
        `/api/sessions/${sessionId}/listener`,
        body
      );

      if (res.success && res.data) {
        const output = (res.data as any).output || "listener started";
        const failed =
          output.toLowerCase().includes("error") ||
          output.toLowerCase().includes("fail");
        setResultOk(!failed);
        setResult(output);
        if (!failed) refreshListeners();
      } else {
        setResultOk(false);
        setResult(res.error || "failed to start remote listener");
      }
    } catch (err: any) {
      setResultOk(false);
      setResult(err?.message || "connection error");
    }

    setLoading(false);
  }

  // real command preview matching C server format
  function cmdPreview(): string {
    const pp = parentPort || "?";
    const lvl = session?.level || "?";
    const sid = sessionId.substring(0, 8);
    const n = name || "?";
    if (isSMB) {
      return `stlistener ${pp} ${lvl} ${sid} ${n} smb`;
    }
    return `stlistener ${pp} ${lvl} ${sid} ${n} ${lport || "?"} ${protocol}`;
  }

  return (
    <div
      className="fixed inset-0 bg-black/70 flex items-center justify-center z-50"
      onClick={(e) => { if (e.target === e.currentTarget) onClose(); }}
    >
      <div className="bg-dragon-surface border border-dragon-border/50 rounded-lg w-96 p-5">
        <div className="flex items-center justify-between mb-4">
          <h3 className="text-sm font-medium text-dragon-text tracking-wide">
            Start Remote Listener
          </h3>
          <button
            onClick={onClose}
            className="text-dragon-dim hover:text-dragon-muted text-xs transition"
          >
            [x]
          </button>
        </div>

        <div className="text-[10px] text-dragon-dim mb-3 bg-dragon-bg/50 rounded px-3 py-2 border border-dragon-border/20">
          <span className="text-dragon-muted">Client:</span>{" "}
          <span className="text-dragon-accenthi font-mono">{sessionId.substring(0, 10)}</span>
          {session && (
            <span className="text-dragon-dim ml-2">
              {session.ip} | port {session.port} | level {session.level}
            </span>
          )}
        </div>

        <form onSubmit={handleSubmit} className="space-y-3">
          <div>
            <label className="block text-dragon-muted text-[10px] mb-1 tracking-wide uppercase">
              Listener Name
            </label>
            <input
              type="text"
              value={name}
              onChange={(e) => setName(e.target.value)}
              className="w-full bg-dragon-bg border border-dragon-border rounded px-3 py-1.5 text-sm text-dragon-text focus:outline-none focus:border-dragon-accent/40 transition"
              placeholder="pivot-01"
              required
            />
          </div>

          <div className="flex gap-3">
            <div className="flex-1">
              <label className="block text-dragon-muted text-[10px] mb-1 tracking-wide uppercase">
                Protocol
              </label>
              <select
                value={protocol}
                onChange={(e) => setProtocol(e.target.value)}
                className="w-full bg-dragon-bg border border-dragon-border rounded px-3 py-1.5 text-sm text-dragon-text focus:outline-none focus:border-dragon-accent/40 transition"
              >
                <option value="tcp">TCP</option>
                <option value="http">HTTP</option>
                <option value="https">HTTPS</option>
                <option value="smb">SMB</option>
              </select>
            </div>

            {!isSMB && (
              <div className="w-28">
                <label className="block text-dragon-muted text-[10px] mb-1 tracking-wide uppercase">
                  Listener Port
                </label>
                <input
                  type="number"
                  value={lport}
                  onChange={(e) => setLport(e.target.value)}
                  className="w-full bg-dragon-bg border border-dragon-border rounded px-3 py-1.5 text-sm text-dragon-text focus:outline-none focus:border-dragon-accent/40 transition"
                  placeholder="8443"
                  required
                />
              </div>
            )}
          </div>

          <div className="text-[10px] text-dragon-dim bg-dragon-bg/50 rounded px-3 py-2 border border-dragon-border/20 font-mono">
            {cmdPreview()}
          </div>

          {result && (
            <div className={`text-xs p-2.5 rounded border ${
              resultOk
                ? "bg-dragon-green/5 border-dragon-green/15 text-dragon-green"
                : "bg-dragon-red/5 border-dragon-red/15 text-dragon-red"
            }`}>
              <pre className="whitespace-pre-wrap font-mono">{result}</pre>
            </div>
          )}

          <button
            type="submit"
            disabled={loading || !name.trim() || (!isSMB && !lport.trim()) || parentPort === 0}
            className="w-full bg-dragon-accent/10 text-dragon-accenthi text-xs py-2.5 rounded border border-dragon-accent/15 hover:bg-dragon-accent/18 disabled:opacity-30 transition tracking-wide font-medium"
          >
            {loading ? "Starting..." : "Start Listener on Client"}
          </button>
        </form>
      </div>
    </div>
  );
}