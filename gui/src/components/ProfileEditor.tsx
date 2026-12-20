import { useState, useEffect, FormEvent } from "react";
import * as api from "../api/client";

interface ProfileFields {
  beacon_interval_s: string;
  jitter_pct: string;
  reconnect_delay_ms: string;
  http_user_agent: string;
  http_content_type: string;
  http_path_data: string;
  http_path_hs: string;
  http_extra_headers: string;
  smb_pipe_name: string;
  dns_domain: string;
  dns_poll_ms: string;
  pkt_pad_min: string;
  pkt_pad_max: string;
}

const defaultFields: ProfileFields = {
  beacon_interval_s: "20",
  jitter_pct: "20",
  reconnect_delay_ms: "5000",
  http_user_agent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
  http_content_type: "application/octet-stream",
  http_path_data: "/c2",
  http_path_hs: "/c2/hs",
  http_extra_headers: "",
  smb_pipe_name: "dragon_pipe",
  dns_domain: "",
  dns_poll_ms: "3000",
  pkt_pad_min: "64",
  pkt_pad_max: "512",
};

function parseProfileContent(content: string): ProfileFields {
  const fields = { ...defaultFields };
  if (!content) return fields;

  for (const line of content.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;

    const eq = trimmed.indexOf("=");
    if (eq < 0) continue;

    const key = trimmed.substring(0, eq).trim();
    const val = trimmed.substring(eq + 1).trim();

    if (key in fields) {
      (fields as any)[key] = val;
    }
  }

  return fields;
}

function fieldsToContent(fields: ProfileFields): string {
  const lines: string[] = [
    "# Dragon C2 - Malleable Profile Configuration",
    "# Format: key = value",
    "",
    "# -- Beacon behavior --",
    `beacon_interval_s = ${fields.beacon_interval_s}`,
    `jitter_pct = ${fields.jitter_pct}`,
    `reconnect_delay_ms = ${fields.reconnect_delay_ms}`,
    "",
    "# -- HTTP / HTTPS --",
    `http_user_agent = ${fields.http_user_agent}`,
    `http_content_type = ${fields.http_content_type}`,
    `http_path_data = ${fields.http_path_data}`,
    `http_path_hs = ${fields.http_path_hs}`,
    `http_extra_headers = ${fields.http_extra_headers}`,
    "",
    "# -- SMB --",
    `smb_pipe_name = ${fields.smb_pipe_name}`,
    "",
    "# -- DNS --",
    `dns_domain = ${fields.dns_domain}`,
    `dns_poll_ms = ${fields.dns_poll_ms}`,
    "",
    "# -- Packet padding --",
    `pkt_pad_min = ${fields.pkt_pad_min}`,
    `pkt_pad_max = ${fields.pkt_pad_max}`,
  ];
  return lines.join("\n") + "\n";
}

interface Props {
  onClose: () => void;
}

export default function ProfileEditor({ onClose }: Props) {
  const [fields, setFields] = useState<ProfileFields>(defaultFields);
  const [rawMode, setRawMode] = useState(false);
  const [rawContent, setRawContent] = useState("");
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [result, setResult] = useState("");
  const [resultOk, setResultOk] = useState(true);

  useEffect(() => {
    loadProfile();
  }, []);

  async function loadProfile() {
    setLoading(true);
    try {
      const res = await api.getProfile();
      if (res.success && res.data) {
        const content = (res.data as any).content || "";
        setRawContent(content);
        setFields(parseProfileContent(content));
      }
    } catch {}
    setLoading(false);
  }

  function updateField(key: keyof ProfileFields, value: string) {
    setFields((prev) => ({ ...prev, [key]: value }));
  }

  async function handleSave(e: FormEvent) {
    e.preventDefault();
    setSaving(true);
    setResult("");

    const content = rawMode ? rawContent : fieldsToContent(fields);

    try {
      const res = await api.saveProfile(content);
      if (res.success) {
        // auto-reload after save
        const reload = await api.reloadProfile();
        const msg = reload.success && reload.data
          ? `Profile saved and reloaded. ${(reload.data as any).output || ""}`
          : "Profile saved (reload may have failed)";
        setResult(msg);
        setResultOk(true);
      } else {
        setResult(res.error || "save failed");
        setResultOk(false);
      }
    } catch {
      setResult("connection error");
      setResultOk(false);
    }

    setSaving(false);
  }

  function switchMode() {
    if (rawMode) {
      // switching from raw to form
      setFields(parseProfileContent(rawContent));
    } else {
      // switching from form to raw
      setRawContent(fieldsToContent(fields));
    }
    setRawMode(!rawMode);
  }

  function fieldInput(
    label: string,
    key: keyof ProfileFields,
    type: string = "text",
    placeholder?: string
  ) {
    return (
      <div>
        <label className="block text-dragon-muted text-[10px] mb-1 tracking-wide uppercase">
          {label}
        </label>
        <input
          type={type}
          value={fields[key]}
          onChange={(e) => updateField(key, e.target.value)}
          className="w-full bg-dragon-bg border border-dragon-border rounded px-2.5 py-1.5 text-xs text-dragon-text font-mono focus:outline-none focus:border-dragon-accent/40 transition"
          placeholder={placeholder}
        />
      </div>
    );
  }

  return (
    <div
      className="fixed inset-0 bg-black/70 flex items-center justify-center z-50"
      onClick={(e) => { if (e.target === e.currentTarget) onClose(); }}
    >
      <div className="bg-dragon-surface border border-dragon-border/50 rounded-lg w-[640px] max-h-[90vh] flex flex-col">
        {/* header */}
        <div className="flex items-center justify-between px-5 py-3 border-b border-dragon-border/40">
          <h3 className="text-sm font-medium text-dragon-text tracking-wide">
            Malleable Profile
          </h3>
          <div className="flex items-center gap-3">
            <button
              onClick={switchMode}
              className="text-[10px] text-dragon-accent hover:text-dragon-accenthi transition tracking-wide"
            >
              {rawMode ? "Form view" : "Raw view"}
            </button>
            <button
              onClick={onClose}
              className="text-dragon-dim hover:text-dragon-muted text-xs transition"
            >
              [x]
            </button>
          </div>
        </div>

        {/* content */}
        <form onSubmit={handleSave} className="flex-1 overflow-y-auto p-5">
          {loading ? (
            <p className="text-dragon-dim text-xs text-center py-8">Loading profile...</p>
          ) : rawMode ? (
            <textarea
              value={rawContent}
              onChange={(e) => setRawContent(e.target.value)}
              className="w-full bg-dragon-bg border border-dragon-border rounded p-3 text-xs text-dragon-text font-mono resize-none focus:outline-none focus:border-dragon-accent/40"
              style={{ height: "500px", whiteSpace: "pre", overflowWrap: "normal", overflowX: "auto" }}
              spellCheck={false}
              wrap="off"
            />
          ) : (
            <div className="space-y-4">
              {/* beacon section */}
              <div>
                <p className="text-dragon-accent text-[10px] tracking-wider uppercase mb-2 font-medium">
                  Beacon
                </p>
                <div className="grid grid-cols-3 gap-3">
                  {fieldInput("Interval (s)", "beacon_interval_s", "number")}
                  {fieldInput("Jitter (%)", "jitter_pct", "number")}
                  {fieldInput("Reconnect (ms)", "reconnect_delay_ms", "number")}
                </div>
              </div>

              {/* http section */}
              <div>
                <p className="text-dragon-accent text-[10px] tracking-wider uppercase mb-2 font-medium">
                  HTTP / HTTPS
                </p>
                <div className="space-y-2">
                  {fieldInput("User-Agent", "http_user_agent")}
                  {fieldInput("Content-Type", "http_content_type")}
                  <div className="grid grid-cols-2 gap-3">
                    {fieldInput("Data Path", "http_path_data", "text", "/c2")}
                    {fieldInput("Handshake Path", "http_path_hs", "text", "/c2/hs")}
                  </div>
                  {fieldInput("Extra Headers", "http_extra_headers", "text", "X-Custom: value")}
                </div>
              </div>

              {/* smb section */}
              <div>
                <p className="text-dragon-accent text-[10px] tracking-wider uppercase mb-2 font-medium">
                  SMB
                </p>
                {fieldInput("Pipe Name", "smb_pipe_name", "text", "dragon_pipe")}
              </div>

              {/* dns section */}
              <div>
                <p className="text-dragon-accent text-[10px] tracking-wider uppercase mb-2 font-medium">
                  DNS
                </p>
                <div className="grid grid-cols-2 gap-3">
                  {fieldInput("Domain", "dns_domain", "text", "c2.example.com")}
                  {fieldInput("Poll (ms)", "dns_poll_ms", "number")}
                </div>
              </div>

              {/* padding section */}
              <div>
                <p className="text-dragon-accent text-[10px] tracking-wider uppercase mb-2 font-medium">
                  Packet Padding
                </p>
                <div className="grid grid-cols-2 gap-3">
                  {fieldInput("Min bytes", "pkt_pad_min", "number")}
                  {fieldInput("Max bytes", "pkt_pad_max", "number")}
                </div>
              </div>
            </div>
          )}

          {result && (
            <div className={`mt-3 text-xs p-2.5 rounded border ${
              resultOk
                ? "bg-dragon-green/5 border-dragon-green/15 text-dragon-green"
                : "bg-dragon-red/5 border-dragon-red/15 text-dragon-red"
            }`}>
              <pre className="whitespace-pre-wrap font-mono">{result}</pre>
            </div>
          )}

          <button
            type="submit"
            disabled={saving || loading}
            className="w-full mt-4 bg-dragon-accent/10 text-dragon-accenthi text-xs py-2.5 rounded border border-dragon-accent/15 hover:bg-dragon-accent/18 disabled:opacity-30 transition tracking-wide font-medium"
          >
            {saving ? "Saving..." : "Save & Reload"}
          </button>
        </form>
      </div>
    </div>
  );
}