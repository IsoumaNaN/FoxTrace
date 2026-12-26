import React, { useMemo, useState } from "react";
import {
  buildCamoucatConfig,
  buildCategoryMask,
  CAMOUCAT_PRESETS,
  type CamoucatPreset,
  type CaptureCategoryToggles,
} from "../lib/presets";
import type { RecordingMode, StartSessionRequest } from "../types/api";

interface NewSessionModalProps {
  open: boolean;
  busy: boolean;
  onClose: () => void;
  onStart: (req: StartSessionRequest) => Promise<void>;
}

const DEFAULT_PRESET: CamoucatPreset = CAMOUCAT_PRESETS[0]!;

export function NewSessionModal({ open, busy, onClose, onStart }: NewSessionModalProps) {
  const [name, setName] = useState("re-session");
  const [startUrl, setStartUrl] = useState("about:blank");
  const [preset, setPreset] = useState<CamoucatPreset>({ ...DEFAULT_PRESET });
  const [categories, setCategories] = useState<CaptureCategoryToggles>({
    network: true,
    fingerprinting: true,
    sources: true,
    wasmVm: true,
  });
  const [quietMode, setQuietMode] = useState(true);
  const [metadataOnly, setMetadataOnly] = useState(false);
  const [captureCanvasImages, setCaptureCanvasImages] = useState(true);
  const [spawnBrowser, setSpawnBrowser] = useState(true);
  const [wasmDispatch, setWasmDispatch] = useState(false);
  const [recordingMode, setRecordingMode] = useState<RecordingMode>("off");
  const [pausingDebugger, setPausingDebugger] = useState(false);
  const [expirySeconds, setExpirySeconds] = useState(3600);
  const [error, setError] = useState<string | null>(null);

  const categoryMask = useMemo(() => buildCategoryMask(categories), [categories]);

  if (!open) return null;

  const handlePresetChange = (id: string) => {
    const found = CAMOUCAT_PRESETS.find((p) => p.id === id);
    if (found) {
      setPreset({ ...found });
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (categoryMask === 0) {
      setError("Select at least one capture category.");
      return;
    }
    const req: StartSessionRequest = {
      name: name.trim() || "foxtrace-session",
      start_url: startUrl.trim() || "about:blank",
      category_mask: categoryMask,
      quiet_mode: quietMode,
      metadata_only: metadataOnly,
      capture_canvas_images: metadataOnly ? false : captureCanvasImages,
      expiry_seconds: Math.max(60, Math.min(86400, Number(expirySeconds) || 3600)),
      spawn_browser: spawnBrowser,
      wasm_dispatch: wasmDispatch,
      recording_mode: recordingMode,
      pausing_debugger: pausingDebugger,
      camou_config: buildCamoucatConfig(preset),
      proxy: preset.proxyServer.trim() || null,
    };
    try {
      await onStart(req);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  return (
    <div className="modal-backdrop" role="dialog" aria-modal="true" aria-label="New Capture Session">
      <form className="modal-card" onSubmit={handleSubmit}>
        <div className="modal-header">
          <div>
            <strong>Start New FoxTrace Capture Session</strong>
            <div style={{ fontSize: 11.5, color: "var(--text-secondary)" }}>
              Camoucat MaskConfig + Native Gecko/SpiderMonkey Probes (Windows Job Object Supervised)
            </div>
          </div>
          <button type="button" className="btn btn-sm" onClick={onClose}>
            ✕
          </button>
        </div>

        <div className="modal-body">
          {error && <div className="wb-banner danger">{error}</div>}

          <div className="form-grid">
            <div className="form-field">
              <label className="form-label">Session Name</label>
              <input
                className="input"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="checkout-antibot-re"
              />
            </div>

            <div className="form-field">
              <label className="form-label">Initial URL</label>
              <input
                className="input mono"
                value={startUrl}
                onChange={(e) => setStartUrl(e.target.value)}
                placeholder="https://target.example"
              />
            </div>

            <div className="form-field full">
              <label className="form-label">Camoucat Anti-Detect Profile Preset</label>
              <select
                className="select"
                value={preset.id}
                onChange={(e) => handlePresetChange(e.target.value)}
              >
                {CAMOUCAT_PRESETS.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.label}
                  </option>
                ))}
              </select>
            </div>

            <div className="form-field full">
              <label className="form-label">User-Agent</label>
              <input
                className="input mono"
                value={preset.userAgent}
                onChange={(e) => setPreset({ ...preset, userAgent: e.target.value })}
              />
            </div>

            <div className="form-field">
              <label className="form-label">Screen Resolution (W × H)</label>
              <div style={{ display: "flex", gap: 6 }}>
                <input
                  className="input mono"
                  type="number"
                  min={800}
                  max={7680}
                  value={preset.screenWidth}
                  onChange={(e) => setPreset({ ...preset, screenWidth: Number(e.target.value) || 1920 })}
                  style={{ width: "50%" }}
                />
                <input
                  className="input mono"
                  type="number"
                  min={600}
                  max={4320}
                  value={preset.screenHeight}
                  onChange={(e) => setPreset({ ...preset, screenHeight: Number(e.target.value) || 1080 })}
                  style={{ width: "50%" }}
                />
              </div>
            </div>

            <div className="form-field">
              <label className="form-label">OS Platform / Cores / DPR</label>
              <div style={{ display: "flex", gap: 6 }}>
                <input
                  className="input mono"
                  value={preset.platform}
                  onChange={(e) => setPreset({ ...preset, platform: e.target.value })}
                  style={{ width: "44%" }}
                />
                <input
                  className="input mono"
                  type="number"
                  min={2}
                  max={64}
                  value={preset.hardwareConcurrency}
                  onChange={(e) =>
                    setPreset({ ...preset, hardwareConcurrency: Number(e.target.value) || 8 })
                  }
                  title="hardwareConcurrency"
                  style={{ width: "28%" }}
                />
                <input
                  className="input mono"
                  type="number"
                  step="0.25"
                  min={1}
                  max={4}
                  value={preset.devicePixelRatio}
                  onChange={(e) =>
                    setPreset({ ...preset, devicePixelRatio: Number(e.target.value) || 1 })
                  }
                  title="devicePixelRatio"
                  style={{ width: "28%" }}
                />
              </div>
            </div>

            <div className="form-field">
              <label className="form-label">Timezone</label>
              <input
                className="input mono"
                value={preset.timezone}
                onChange={(e) => setPreset({ ...preset, timezone: e.target.value })}
                placeholder="America/New_York"
              />
            </div>

            <div className="form-field">
              <label className="form-label">Locale (BCP-47)</label>
              <input
                className="input mono"
                value={preset.locale}
                onChange={(e) => setPreset({ ...preset, locale: e.target.value })}
                placeholder="en-US"
              />
            </div>

            <div className="form-field">
              <label className="form-label">Proxy Server (optional)</label>
              <input
                className="input mono"
                value={preset.proxyServer}
                onChange={(e) => setPreset({ ...preset, proxyServer: e.target.value })}
                placeholder="http://127.0.0.1:8080 or socks5://..."
              />
            </div>

            <div className="form-field">
              <label className="form-label">Session Expiry (seconds)</label>
              <input
                className="input mono"
                type="number"
                min={60}
                max={86400}
                value={expirySeconds}
                onChange={(e) => setExpirySeconds(Number(e.target.value) || 3600)}
              />
            </div>
          </div>

          <div className="card">
            <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 8 }}>
              <span className="form-label">Capture Categories</span>
              <span className="mono" style={{ fontSize: 11, color: "var(--cyan)" }}>
                mask = 0x{categoryMask.toString(16).padStart(4, "0")} ({categoryMask})
              </span>
            </div>
            <div className="check-row">
              <label className="check-label">
                <input
                  type="checkbox"
                  checked={categories.network}
                  onChange={(e) => setCategories({ ...categories, network: e.target.checked })}
                />
                Network (HTTP/WS/Cookies)
              </label>
              <label className="check-label">
                <input
                  type="checkbox"
                  checked={categories.fingerprinting}
                  onChange={(e) => setCategories({ ...categories, fingerprinting: e.target.checked })}
                />
                Fingerprinting (8 Families)
              </label>
              <label className="check-label">
                <input
                  type="checkbox"
                  checked={categories.sources}
                  onChange={(e) => setCategories({ ...categories, sources: e.target.checked })}
                />
                Sources (JS / Eval / Worker / Wasm)
              </label>
              <label className="check-label">
                <input
                  type="checkbox"
                  checked={categories.wasmVm}
                  onChange={(e) => setCategories({ ...categories, wasmVm: e.target.checked })}
                />
                Wasm / VM Dispatch
              </label>
            </div>
          </div>

          <div className="card">
            <div className="form-label" style={{ marginBottom: 8 }}>
              Stealth & Evidence Policy
            </div>
            <div className="check-row">
              <label className="check-label">
                <input
                  type="checkbox"
                  checked={quietMode}
                  onChange={(e) => setQuietMode(e.target.checked)}
                />
                Quiet Mode (bypass <code>debugger;</code> invisibly)
              </label>
              <label className="check-label">
                <input
                  type="checkbox"
                  checked={metadataOnly}
                  onChange={(e) => setMetadataOnly(e.target.checked)}
                />
                Metadata-Only (omit bodies/cookies/canvas PNGs)
              </label>
              <label className="check-label">
                <input
                  type="checkbox"
                  checked={!metadataOnly && captureCanvasImages}
                  disabled={metadataOnly}
                  onChange={(e) => setCaptureCanvasImages(e.target.checked)}
                />
                Capture Canvas <code>toDataURL</code> PNGs
              </label>
              <label className="check-label">
                <input
                  type="checkbox"
                  checked={spawnBrowser}
                  onChange={(e) => setSpawnBrowser(e.target.checked)}
                />
                Launch <code>foxtrace.exe</code> browser
              </label>
            </div>
          </div>

          <div className="card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            <div className="form-label">Deep Instrumentation (Opt-In)</div>
            <div className="form-grid">
              <div className="form-field">
                <label className="form-label">Deterministic Recording Mode</label>
                <select
                  className="select"
                  value={recordingMode}
                  onChange={(e) => setRecordingMode(e.target.value as RecordingMode)}
                >
                  <option value="off">Off (Default — zero recording overhead)</option>
                  <option value="light">Light (Branches & External Inputs)</option>
                  <option value="complete">Complete (Full Replay + Wasm Flow)</option>
                </select>
              </div>
              <div className="form-field" style={{ justifyContent: "center" }}>
                <label className="check-label">
                  <input
                    type="checkbox"
                    checked={wasmDispatch}
                    onChange={(e) => {
                      const checked = e.target.checked;
                      setWasmDispatch(checked);
                      if (checked) {
                        setCategories((prev) => ({ ...prev, wasmVm: true }));
                      }
                    }}
                  />
                  Enable Wasm/JS VM Dispatch & Linear Memory Read
                </label>
                <label className="check-label" style={{ marginTop: 6 }}>
                  <input
                    type="checkbox"
                    checked={pausingDebugger}
                    onChange={(e) => setPausingDebugger(e.target.checked)}
                  />
                  Enable Pausing Native Debugger (default off)
                </label>
              </div>
            </div>

            {pausingDebugger && (
              <div className="wb-banner warn" style={{ borderRadius: 2, border: "1px solid var(--warn)" }}>
                <span>
                  <strong>Timing Parity Notice:</strong> Pausing Native Debugger intentionally suspends
                  JS execution at breakpoints/steps (altering page timing vs. passive Quiet Mode). No
                  CDP/DevTools server is opened.
                </span>
              </div>
            )}
          </div>
        </div>

        <div className="modal-footer">
          <button type="button" className="btn" onClick={onClose} disabled={busy}>
            Cancel
          </button>
          <button type="submit" className="btn btn-primary" disabled={busy}>
            {busy ? "Launching..." : "Start Capture Session"}
          </button>
        </div>
      </form>
    </div>
  );
}
