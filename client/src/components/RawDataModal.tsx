import React, { useMemo } from "react";
import { Code2, Copy, ShieldCheck, X } from "lucide-react";

interface RawDataModalProps {
  rawBlob: string | null;
  version: number;
  lastSyncedAt: string | null;
  onCopy: (text: string, label: string) => void;
  onClose: () => void;
}

/**
 * Sanity Check Deliverable: "View Raw Data" Modal
 * Displays the exact AES-256-GCM ciphertext JSON envelope stored on the server,
 * proving that an attacker compromising the database sees only unreadable gibberish.
 */
export const RawDataModal: React.FC<RawDataModalProps> = ({
  rawBlob,
  version,
  lastSyncedAt,
  onCopy,
  onClose,
}) => {
  const formatted = useMemo(() => {
    if (!rawBlob) return "No encrypted blob stored yet.";
    try {
      return JSON.stringify(JSON.parse(rawBlob), null, 2);
    } catch {
      return rawBlob;
    }
  }, [rawBlob]);

  const byteSize = rawBlob ? new Blob([rawBlob]).size : 0;

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal modal-lg" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <h2>
            <Code2 size={17} color="#4f46e5" /> Raw Encrypted Data (Server View)
          </h2>
          <button className="btn btn-ghost btn-icon" onClick={onClose} aria-label="Close">
            <X size={18} />
          </button>
        </div>

        <div className="modal-body">
          <div className="alert alert-emerald">
            <ShieldCheck size={18} style={{ flexShrink: 0, marginTop: 1 }} />
            <span>
              <strong>Zero-Knowledge Sanity Check:</strong> This is the exact unreadable JSON blob
              stored in the backend database&apos;s <span className="mono">TEXT</span> column. Even
              database administrators cannot read your usernames, URLs, or passwords.
            </span>
          </div>

          <div className="row-between text-sm text-muted" style={{ marginBottom: "0.65rem" }}>
            <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap" }}>
              <span className="badge badge-cyan">Version #{version}</span>
              <span className="badge badge-neutral">{byteSize.toLocaleString()} bytes</span>
              {lastSyncedAt && (
                <span className="badge badge-neutral">
                  Synced {new Date(lastSyncedAt).toLocaleTimeString()}
                </span>
              )}
            </div>
            {rawBlob && (
              <button
                className="btn btn-sm"
                onClick={() => onCopy(rawBlob, "Encrypted ciphertext blob")}
              >
                <Copy size={14} /> Copy Raw Blob
              </button>
            )}
          </div>

          <pre className="code-block">{formatted}</pre>

          <p className="text-xs text-muted" style={{ marginTop: "0.85rem", marginBottom: 0 }}>
            <strong>iv</strong>: Fresh 96-bit CSPRNG initialization vector per save.{" "}
            <strong>ciphertext</strong>: AES-256-GCM encrypted payload + 128-bit authentication tag.{" "}
            <strong>aad</strong>: Base64 additional authenticated metadata bound to the tag.
          </p>
        </div>

        <div className="modal-footer">
          <button className="btn" onClick={onClose}>
            Close
          </button>
        </div>
      </div>
    </div>
  );
};
