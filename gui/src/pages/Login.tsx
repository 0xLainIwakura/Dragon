import { useState, FormEvent } from "react";
import { useAuth } from "../context/AuthContext";

export default function Login() {
  const { login } = useAuth();
  const [server, setServer] = useState("https://localhost:8443");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError("");
    setLoading(true);

    const err = await login(server, username, password);
    if (err) {
      setError(err);
    }
    setLoading(false);
  }

  return (
    <div className="min-h-screen bg-dragon-bg bg-dots flex items-center justify-center p-4">
      <div className="w-full max-w-sm">
        <div className="text-center mb-10">
          <img
            src="/logo.png"
            alt="Dragon"
            className="w-28 h-28 mx-auto mb-5 logo-glow"
            draggable={false}
          />
          <h1 className="text-2xl font-semibold text-dragon-text tracking-[0.3em]">
            DRAGON
          </h1>
          <div className="brand-line mt-3 mx-auto w-32" />
          <p className="text-dragon-dim text-[10px] mt-3 tracking-widest uppercase">
            Command & Control
          </p>
        </div>

        <form
          onSubmit={handleSubmit}
          className="bg-dragon-surface/80 border border-dragon-border/50 rounded-xl p-6 space-y-4 shadow-2xl"
          style={{ backdropFilter: "blur(12px)" }}
        >
          <div>
            <label className="block text-dragon-muted text-[10px] mb-1.5 tracking-widest uppercase">
              Teamserver
            </label>
            <input
              type="text"
              value={server}
              onChange={(e) => setServer(e.target.value)}
              className="input-dragon w-full bg-dragon-bg border border-dragon-border rounded-lg px-3 py-2 text-sm text-dragon-text focus:outline-none transition"
              placeholder="https://host:port"
            />
          </div>

          <div>
            <label className="block text-dragon-muted text-[10px] mb-1.5 tracking-widest uppercase">
              Username
            </label>
            <input
              type="text"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              className="input-dragon w-full bg-dragon-bg border border-dragon-border rounded-lg px-3 py-2 text-sm text-dragon-text focus:outline-none transition"
              autoFocus
            />
          </div>

          <div>
            <label className="block text-dragon-muted text-[10px] mb-1.5 tracking-widest uppercase">
              Password
            </label>
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="input-dragon w-full bg-dragon-bg border border-dragon-border rounded-lg px-3 py-2 text-sm text-dragon-text focus:outline-none transition"
            />
          </div>

          {error && (
            <div className="bg-dragon-red/8 border border-dragon-red/15 rounded-lg px-3 py-2">
              <p className="text-dragon-red text-xs">{error}</p>
            </div>
          )}

          <button
            type="submit"
            disabled={loading}
            className="btn-glow w-full bg-dragon-accent/10 text-dragon-accenthi font-medium py-2.5 rounded-lg border border-dragon-accent/20 hover:bg-dragon-accent/20 hover:border-dragon-accent/35 disabled:opacity-40 transition text-sm tracking-wide mt-2"
          >
            {loading ? "Connecting..." : "Connect"}
          </button>
        </form>

      </div>
    </div>
  );
}