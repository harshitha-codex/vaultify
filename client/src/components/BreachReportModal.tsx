import React, { useState } from "react";
import { AlertTriangle, CheckCircle2, ShieldAlert, ShieldCheck, X } from "lucide-react";
import { runVaultBreachReport } from "../crypto/breachCheck";
import type { BreachCheckResult, VaultEntry } from "../types/vault";

interface BreachReportModalProps {
  entries: VaultEntry[];
  onClose: () => void;
}

export const BreachReportModal: React.FC<BreachReportModalProps> = ({ entries, onClose }) => {
  const [checkPasswords, setCheckPasswords] = useState(true);
  const [scanning, setScanning] = useState(false);
  const [results, setResults] = useState<BreachCheckResult[] | null>(null);

  const handleScan = async () => {
    setScanning(true);
    try {
      const report = await runVaultBreachReport(entries, { checkPasswords });
      setResults(report);
    } finally {
      setScanning(false);
    }
  };

  const exposedUsers = results?.filter((r) => r.usernameBreached).length ?? 0;
  const exposedPasswords = results?.filter((r) => r.passwordBreached).length ?? 0;

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal modal-lg" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <h2>
            <ShieldAlert size={17} color="#d97706" /> k-Anonymity Breach Report
          </h2>
          <button className="btn btn-ghost btn-icon" onClick={onClose} aria-label="Close">
            <X size={18} />
          </button>
        </div>

        <div className="modal-body">
          <div className="alert alert-cyan">
            <ShieldCheck size={18} style={{ flexShrink: 0, marginTop: 1 }} />
            <span className="text-sm">
              <strong>Privacy Guarantee (k-Anonymity):</strong> Each stored username and password
              is hashed locally using SHA-1. Only the <strong>first 5 hex characters</strong> leave
              your browser — full hashes and plaintext values are compared strictly in memory.
              <br />
              <span className="text-xs">
                Usernames check Vaultify&apos;s local k-Anonymity demo directory (
                <span className="mono">/breach/range/:prefix</span>; HIBP&apos;s email API requires
                a paid key). Passwords check the live HIBP Pwned Passwords Range API.
              </span>
            </span>
          </div>

          <div className="row-between" style={{ marginBottom: "1rem" }}>
            <label className="checkbox-item" style={{ background: "transparent" }}>
              <input
                type="checkbox"
                checked={checkPasswords}
                onChange={(e) => setCheckPasswords(e.target.checked)}
              />
              Also scan passwords against live HIBP Range API
            </label>
            <button
              className="btn btn-primary"
              onClick={handleScan}
              disabled={scanning || entries.length === 0}
            >
              {scanning ? "Scanning via k-Anonymity..." : `Scan ${entries.length} Entries`}
            </button>
          </div>

          {entries.length === 0 && (
            <p className="text-muted text-sm">Add at least one vault entry to run a breach scan.</p>
          )}

          {results && (
            <>
              <div className="two-col" style={{ marginBottom: "1rem" }}>
                <div className="stat-card">
                  <div>
                    <div className="stat-label">Username Exposures</div>
                    <div
                      className="stat-value"
                      style={{ color: exposedUsers > 0 ? "#e11d48" : "#059669" }}
                    >
                      {exposedUsers}
                    </div>
                  </div>
                  {exposedUsers > 0 ? (
                    <AlertTriangle size={22} color="#e11d48" />
                  ) : (
                    <CheckCircle2 size={22} color="#059669" />
                  )}
                </div>
                <div className="stat-card">
                  <div>
                    <div className="stat-label">Password Exposures</div>
                    <div
                      className="stat-value"
                      style={{ color: exposedPasswords > 0 ? "#e11d48" : "#059669" }}
                    >
                      {exposedPasswords}
                    </div>
                  </div>
                  {exposedPasswords > 0 ? (
                    <AlertTriangle size={22} color="#e11d48" />
                  ) : (
                    <CheckCircle2 size={22} color="#059669" />
                  )}
                </div>
              </div>

              <div style={{ overflowX: "auto" }}>
                <table className="breach-table">
                  <thead>
                    <tr>
                      <th>Account</th>
                      <th>SHA-1 Prefix Sent</th>
                      <th>Username Status</th>
                      <th>Password Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {results.map((r) => (
                      <tr key={r.entryId}>
                        <td>
                          <strong>{r.title}</strong>
                          <div className="text-xs text-muted">{r.username}</div>
                        </td>
                        <td className="mono text-xs">
                          <div>User: {r.usernamePrefix || "—"}*</div>
                          {checkPasswords && <div>Pass: {r.passwordPrefix || "—"}*</div>}
                        </td>
                        <td>
                          {r.usernameBreached ? (
                            <>
                              <span className="badge badge-danger">Breached</span>
                              <div className="text-xs text-muted" style={{ marginTop: "0.25rem" }}>
                                {r.usernameBreachSources.join(", ")}
                              </div>
                            </>
                          ) : (
                            <span className="badge badge-emerald">Not in demo set</span>
                          )}
                        </td>
                        <td>
                          {r.passwordStatus === "skipped" ? (
                            <span className="badge badge-neutral">Skipped</span>
                          ) : r.passwordStatus === "error" ? (
                            <span className="badge badge-amber">Offline / Blocked</span>
                          ) : r.passwordBreached ? (
                            <span className="badge badge-danger">
                              Pwned ({r.passwordBreachCount.toLocaleString()}×)
                            </span>
                          ) : (
                            <span className="badge badge-emerald">Clean (HIBP)</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}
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
