import { useState, FormEvent } from "react";
import { useApp } from "../context/AppContext";

interface Props {
  onClose: () => void;
}

export default function ListenerDialog({ onClose }: Props) {
  const { sendRaw, refreshListeners } = useApp();
  const [name, setName] = useState("");
  const [port, setPort] = useState("4444");
  const [proto, setProto] = useState("tcp");
  const [result, setResult] = useState("");
  const [resultOk, setResultOk] = useState(true);
  const [loading, setLoading] = useState(false);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (!name.trim()) return;

    setLoading(true);
    setResult("");

    // reload profile before starting so changes from the editor are applied
    await sendRaw("profile_reload");

    // C server expects: start <name> <proto> <port>
    const cmd = `start ${name.trim()} ${proto} ${port}`;
    const output = await sendRaw(cmd);

    const failed = output.toLowerCase().includes("fail") ||
                   output.toLowerCase().includes("error");
    setResultOk(!failed);
    setResult(output);
    setLoading(false);

    if (!failed) {
      refreshListeners();
    }
  }

  return (
    <div className="fixed inset-0 bg-black/70 dialog-backdrop flex items-center justify-center z-50"
         onClick={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div className="bg-dragon-surface border border-dragon-border/50 rounded-xl w-80 p-5 shadow-2xl">
        <div className="flex items-center justify-between mb-4">
          <h3 className="text-sm font-medium text-dragon-text tracking-wide">
            New Listener
          </h3>
          <button
            onClick={onClose}
            className="text-dragon-dim hover:text-dragon-muted text-xs transition"
          >
            [x]
          </button>
        </div>

        <form onSubmit={handleSubmit} className="space-y-3">
          <div>
            <label className="block text-dragon-muted text-[10px] mb-1 tracking-wide uppercase">
              Name
            </label>
            <input
              type="text"
              value={name}
              onChange={(e) => setName(e.target.value)}
              className="w-full bg-dragon-bg border border-dragon-border rounded px-3 py-1.5 text-sm text-dragon-text focus:outline-none focus:border-dragon-accent/40 transition"
              placeholder="http_listener"
              autoFocus
              required
            />
          </div>

          <div className="flex gap-3">
            <div className="flex-1">
              <label className="block text-dragon-muted text-[10px] mb-1 tracking-wide uppercase">
                Protocol
              </label>
              <select
                value={proto}
                onChange={(e) => setProto(e.target.value)}
                className="w-full bg-dragon-bg border border-dragon-border rounded px-3 py-1.5 text-sm text-dragon-text focus:outline-none focus:border-dragon-accent/40 transition"
              >
                <option value="tcp">TCP</option>
                <option value="http">HTTP</option>
                <option value="https">HTTPS</option>
                <option value="dns">DNS</option>
              </select>
            </div>

            <div className="w-24">
              <label className="block text-dragon-muted text-[10px] mb-1 tracking-wide uppercase">
                Port
              </label>
              <input
                type="number"
                value={port}
                onChange={(e) => setPort(e.target.value)}
                className="w-full bg-dragon-bg border border-dragon-border rounded px-3 py-1.5 text-sm text-dragon-text focus:outline-none focus:border-dragon-accent/40 transition"
                required
              />
            </div>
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
            disabled={loading || !name.trim()}
            className="btn-glow w-full bg-dragon-accent/10 text-dragon-accenthi text-xs py-2.5 rounded-lg border border-dragon-accent/15 hover:bg-dragon-accent/18 disabled:opacity-30 transition tracking-wide font-medium mt-1"
          >
            {loading ? "Starting..." : "Start Listener"}
          </button>
        </form>
      </div>
    </div>
  );
}