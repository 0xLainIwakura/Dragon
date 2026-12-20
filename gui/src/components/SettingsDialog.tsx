import { useState, useEffect } from "react";
import * as api from "../api/client";

interface Settings {
  outputDir: string;
  serverUrl: string;
}

interface Props {
  onClose: () => void;
}

const STORAGE_KEY = "dragon_settings";

function loadSettings(): Settings {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw);
      return {
        outputDir: parsed.outputDir || "",
        serverUrl: parsed.serverUrl || api.getServer(),
      };
    }
  } catch {}
  return {
    outputDir: "",
    serverUrl: api.getServer(),
  };
}

export function getOutputDir(): string {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw);
      return parsed.outputDir || "";
    }
  } catch {}
  return "";
}

export default function SettingsDialog({ onClose }: Props) {
  const [settings, setSettings] = useState<Settings>(loadSettings);
  const [saved, setSaved] = useState(false);
  const [storageOk, setStorageOk] = useState(true);

  // verify localStorage works on mount
  useEffect(() => {
    try {
      const testKey = "__dragon_storage_test__";
      localStorage.setItem(testKey, "1");
      const val = localStorage.getItem(testKey);
      localStorage.removeItem(testKey);
      setStorageOk(val === "1");
    } catch {
      setStorageOk(false);
    }
  }, []);

  function handleSave() {
    try {
      // save to localStorage
      const data = JSON.stringify(settings);
      localStorage.setItem(STORAGE_KEY, data);

      // also sync the server url key that client.ts reads on startup
      if (settings.serverUrl) {
        localStorage.setItem("dragon_server", settings.serverUrl);
        // update the runtime variable so it takes effect immediately
        api.setServer(settings.serverUrl);
      }

      setSaved(true);
      setTimeout(() => setSaved(false), 2000);
    } catch (err) {
      setStorageOk(false);
    }
  }

  return (
    <div
      className="fixed inset-0 bg-black/70 flex items-center justify-center z-50"
      onClick={(e) => { if (e.target === e.currentTarget) onClose(); }}
    >
      <div className="bg-dragon-surface border border-dragon-border/50 rounded-lg w-[440px] p-5">
        <div className="flex items-center justify-between mb-5">
          <h3 className="text-sm font-medium text-dragon-text tracking-wide">
            Settings
          </h3>
          <button
            onClick={onClose}
            className="text-dragon-dim hover:text-dragon-muted text-xs transition"
          >
            [x]
          </button>
        </div>

        <div className="space-y-4">
          {/* output directory */}
          <div>
            <label className="block text-dragon-muted text-[10px] mb-1 tracking-wide uppercase">
              Default Output Directory
            </label>
            <p className="text-dragon-dim text-[10px] mb-2">
              Compiled clients will be saved here after generation.
            </p>
            <input
              type="text"
              value={settings.outputDir}
              onChange={(e) =>
                setSettings((prev) => ({ ...prev, outputDir: e.target.value }))
              }
              className="w-full bg-dragon-bg border border-dragon-border rounded px-3 py-1.5 text-sm text-dragon-text font-mono focus:outline-none focus:border-dragon-accent/40 transition"
              placeholder="C:\Users\user\dragon-output"
            />
          </div>

          {/* server url */}
          <div>
            <label className="block text-dragon-muted text-[10px] mb-1 tracking-wide uppercase">
              Teamserver URL
            </label>
            <input
              type="text"
              value={settings.serverUrl}
              onChange={(e) =>
                setSettings((prev) => ({ ...prev, serverUrl: e.target.value }))
              }
              className="w-full bg-dragon-bg border border-dragon-border rounded px-3 py-1.5 text-sm text-dragon-text font-mono focus:outline-none focus:border-dragon-accent/40 transition"
              placeholder="http://localhost:40056"
            />
          </div>

          {/* storage warning */}
          {!storageOk && (
            <div className="text-xs text-dragon-red bg-dragon-red/5 border border-dragon-red/15 rounded p-2">
              localStorage not available in this WebView. Settings will not persist.
            </div>
          )}

          {/* feedback */}
          {saved && (
            <div className="text-xs text-dragon-green bg-dragon-green/5 border border-dragon-green/15 rounded p-2">
              Settings saved
            </div>
          )}

          {/* actions */}
          <div className="flex justify-end gap-2 pt-2">
            <button
              onClick={onClose}
              className="px-4 py-2 text-xs text-dragon-dim hover:text-dragon-muted border border-dragon-border/30 rounded transition"
            >
              Cancel
            </button>
            <button
              onClick={handleSave}
              className="px-4 py-2 text-xs bg-dragon-accent/10 text-dragon-accenthi border border-dragon-accent/15 rounded hover:bg-dragon-accent/18 transition font-medium"
            >
              Save
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}