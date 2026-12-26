import { useEffect, useState } from "react";
import type { FoxTraceApiClient } from "../lib/apiClient";
import type {
  CollectionDocument,
  CollectionItem,
  NotebookDocument,
  NotebookNote,
} from "../types/api";

interface NotebookViewProps {
  api: FoxTraceApiClient | null;
  sessionId: string | null;
  pendingPin?: { requestId: number; summary: string } | null;
  pendingTemplate?: CollectionItem | null;
  onConsumePending?: () => void;
  onDirtyChange: (dirty: boolean) => void;
  onJumpToRequest?: (requestId: number) => void;
  onNotify?: (message: string, tone?: "ok" | "warn" | "danger") => void;
}

const EMPTY_NOTEBOOK: NotebookDocument = { version: 1, updated_at_unix_ms: 0, notes: [] };
const EMPTY_COLLECTION: CollectionDocument = { version: 1, updated_at_unix_ms: 0, items: [] };

export function NotebookView({
  api,
  sessionId,
  pendingPin,
  pendingTemplate,
  onConsumePending,
  onDirtyChange,
  onJumpToRequest,
  onNotify,
}: NotebookViewProps) {
  const [subTab, setSubTab] = useState<"notes" | "collection">("notes");
  const [notebook, setNotebook] = useState<NotebookDocument>(EMPTY_NOTEBOOK);
  const [collection, setCollection] = useState<CollectionDocument>(EMPTY_COLLECTION);
  const [selectedNoteId, setSelectedNoteId] = useState<string | null>(null);
  const [dirty, setDirty] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    onDirtyChange(dirty);
  }, [dirty, onDirtyChange]);

  useEffect(() => {
    if (!api || !sessionId) {
      setNotebook(EMPTY_NOTEBOOK);
      setCollection(EMPTY_COLLECTION);
      setDirty(false);
      return;
    }
    const ctrl = new AbortController();
    setError(null);
    Promise.all([
      api.getNotebook(sessionId, ctrl.signal).catch(() => EMPTY_NOTEBOOK),
      api.getCollection(sessionId, ctrl.signal).catch(() => EMPTY_COLLECTION),
    ]).then(([nb, col]) => {
      setNotebook(nb);
      setCollection(col);
      setSelectedNoteId(nb.notes[0]?.id ?? null);
      setDirty(false);
    });
    return () => ctrl.abort();
  }, [api, sessionId]);

  useEffect(() => {
    if (!pendingPin) return;
    const id = `note-${Date.now()}`;
    const newNote: NotebookNote = {
      id,
      title: `Evidence Request #${pendingPin.requestId}`,
      markdown: `Pinned from Traffic:\n\n- \`${pendingPin.summary}\`\n\nAnalyst observations:\n`,
      pinned_request_ids: [pendingPin.requestId],
      pinned_event_seqs: [],
      pinned_artifact_sha256s: [],
    };
    setNotebook((prev) => ({
      ...prev,
      notes: [newNote, ...prev.notes],
    }));
    setSelectedNoteId(id);
    setSubTab("notes");
    setDirty(true);
    onConsumePending?.();
  }, [pendingPin, onConsumePending]);

  useEffect(() => {
    if (!pendingTemplate) return;
    setCollection((prev) => ({
      ...prev,
      items: [pendingTemplate, ...prev.items],
    }));
    setSubTab("collection");
    setDirty(true);
    onConsumePending?.();
  }, [pendingTemplate, onConsumePending]);

  const selectedNote = notebook.notes.find((n) => n.id === selectedNoteId) ?? null;

  const handleAddNote = () => {
    const id = `note-${Date.now()}`;
    const note: NotebookNote = {
      id,
      title: "Untitled Investigation Note",
      markdown: "",
      pinned_request_ids: [],
      pinned_event_seqs: [],
      pinned_artifact_sha256s: [],
    };
    setNotebook((prev) => ({ ...prev, notes: [note, ...prev.notes] }));
    setSelectedNoteId(id);
    setDirty(true);
  };

  const updateSelectedNote = (patch: Partial<NotebookNote>) => {
    if (!selectedNoteId) return;
    setNotebook((prev) => ({
      ...prev,
      notes: prev.notes.map((n) => (n.id === selectedNoteId ? { ...n, ...patch } : n)),
    }));
    setDirty(true);
  };

  const handleDeleteNote = (id: string) => {
    setNotebook((prev) => {
      const next = prev.notes.filter((n) => n.id !== id);
      if (selectedNoteId === id) {
        setSelectedNoteId(next[0]?.id ?? null);
      }
      return { ...prev, notes: next };
    });
    setDirty(true);
  };

  const handleDeleteCollectionItem = (id: string) => {
    setCollection((prev) => ({
      ...prev,
      items: prev.items.filter((it) => it.id !== id),
    }));
    setDirty(true);
  };

  const handleSaveAll = async () => {
    if (!api || !sessionId) return;
    setSaving(true);
    setError(null);
    const now = Date.now();
    try {
      const [savedNb, savedCol] = await Promise.all([
        api.saveNotebook(sessionId, { ...notebook, updated_at_unix_ms: now }),
        api.saveCollection(sessionId, { ...collection, updated_at_unix_ms: now }),
      ]);
      setNotebook(savedNb);
      setCollection(savedCol);
      setDirty(false);
      onNotify?.("Notebook & request templates saved atomically to session directory.", "ok");
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setError(msg);
      onNotify?.(`Save failed: ${msg}`, "danger");
    } finally {
      setSaving(false);
    }
  };

  if (!sessionId) {
    return <div className="empty-state">Select a session to edit evidence-pinned notes and request templates.</div>;
  }

  return (
    <div className="view-container">
      <div className="view-toolbar">
        <button
          type="button"
          className={`btn btn-sm${subTab === "notes" ? " btn-primary" : ""}`}
          onClick={() => setSubTab("notes")}
        >
          Notebook ({notebook.notes.length})
        </button>
        <button
          type="button"
          className={`btn btn-sm${subTab === "collection" ? " btn-primary" : ""}`}
          onClick={() => setSubTab("collection")}
        >
          Request Templates ({collection.items.length})
        </button>

        {subTab === "notes" && (
          <button type="button" className="btn btn-sm" onClick={handleAddNote}>
            + New Note
          </button>
        )}

        <div style={{ marginLeft: "auto", display: "flex", gap: 8, alignItems: "center" }}>
          {dirty && <span className="pill warn">Unsaved Changes (CloseGuard Armed)</span>}
          <button
            type="button"
            className="btn btn-primary btn-sm"
            disabled={!dirty || saving}
            onClick={() => void handleSaveAll()}
          >
            {saving ? "Saving..." : "Save Atomically"}
          </button>
        </div>
      </div>

      {error && <div className="wb-banner danger">{error}</div>}

      {subTab === "notes" ? (
        <div className="split-h">
          <div className="pane" style={{ width: 290, flexShrink: 0 }}>
            <div className="pane-header">
              <span>Evidence-Pinned Notes</span>
            </div>
            <div className="pane-scroll" style={{ padding: 6, display: "flex", flexDirection: "column", gap: 6 }}>
              {notebook.notes.map((n) => (
                <div
                  key={n.id}
                  className={`card clickable${n.id === selectedNoteId ? " selected" : ""}`}
                  style={{ padding: "8px 10px" }}
                  onClick={() => setSelectedNoteId(n.id)}
                >
                  <div className="card-title">{n.title || "(Untitled)"}</div>
                  <div style={{ fontSize: 11, color: "var(--text-muted)" }}>
                    {n.pinned_request_ids.length} req · {n.pinned_event_seqs.length} ev ·{" "}
                    {n.pinned_artifact_sha256s.length} blobs
                  </div>
                </div>
              ))}
              {notebook.notes.length === 0 && (
                <div className="empty-state">Click "+ New Note" or pin any request from Traffic.</div>
              )}
            </div>
          </div>

          <div className="pane" style={{ flex: 1 }}>
            {selectedNote ? (
              <div className="pane-scroll" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
                  <input
                    className="input"
                    value={selectedNote.title}
                    onChange={(e) => updateSelectedNote({ title: e.target.value })}
                    style={{ flex: 1, fontWeight: 600 }}
                  />
                  <button
                    type="button"
                    className="btn btn-danger btn-sm"
                    onClick={() => handleDeleteNote(selectedNote.id)}
                  >
                    Delete
                  </button>
                </div>

                <div style={{ display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}>
                  <span className="form-label">Pinned Evidence:</span>
                  {selectedNote.pinned_request_ids.map((reqId) => (
                    <button
                      key={reqId}
                      type="button"
                      className="btn btn-sm mono"
                      onClick={() => onJumpToRequest?.(reqId)}
                    >
                      req #{reqId}
                    </button>
                  ))}
                  {selectedNote.pinned_request_ids.length === 0 && (
                    <span style={{ fontSize: 11.5, color: "var(--text-muted)" }}>none</span>
                  )}
                </div>

                <textarea
                  className="textarea mono"
                  rows={18}
                  value={selectedNote.markdown}
                  onChange={(e) => updateSelectedNote({ markdown: e.target.value })}
                  placeholder="Write reverse engineering findings in Markdown... Evidence files remain strictly read-only."
                  style={{ flex: 1 }}
                />
              </div>
            ) : (
              <div className="empty-state">Select or create a note.</div>
            )}
          </div>
        </div>
      ) : (
        <div className="pane-scroll" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
          <div className="wb-banner warn">
            Template-only collection storage: FoxTrace never auto-replays saved requests in the background.
          </div>
          {collection.items.length === 0 ? (
            <div className="empty-state">
              Save request templates from the Traffic detail inspector ("+ Template") to keep reference payloads here.
            </div>
          ) : (
            collection.items.map((item) => (
              <div key={item.id} className="card">
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 6 }}>
                  <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
                    <span className="pill info mono">{item.method}</span>
                    <strong>{item.name}</strong>
                    {item.source_request_id !== null && (
                      <button
                        type="button"
                        className="btn btn-sm mono"
                        onClick={() => onJumpToRequest?.(item.source_request_id!)}
                      >
                        src req #{item.source_request_id}
                      </button>
                    )}
                  </div>
                  <button
                    type="button"
                    className="btn btn-danger btn-sm"
                    onClick={() => handleDeleteCollectionItem(item.id)}
                  >
                    Remove
                  </button>
                </div>
                <div className="mono" style={{ fontSize: 11.5, marginBottom: 6, wordBreak: "break-all" }}>
                  {item.url}
                </div>
                {item.body && <pre className="code-block">{item.body}</pre>}
              </div>
            ))
          )}
        </div>
      )}
    </div>
  );
}
