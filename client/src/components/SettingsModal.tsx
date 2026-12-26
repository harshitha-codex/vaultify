import React from "react";
import { AlertTriangle, Clock, Shield, X } from "lucide-react";
import { setAutoLockMinutes } from "../store/authSlice";
import { useAppDispatch, useAppSelector } from "../store/hooks";

interface SettingsModalProps {
  onOpen2FA: () => void;
  onClose: () => void;
}

const TIMEOUT_OPTIONS = [
  { label: "15 seconds (demo test)", value: 0.25 },
  { label: "1 minute", value: 1 },
  { label: "5 minutes (default)", value: 5 },
  { label: "10 minutes", value: 10 },
  { label: "15 minutes", value: 15 },
  { label: "30 minutes", value: 30 },
];

export const SettingsModal: React.FC<SettingsModalProps> = ({ onOpen2FA, onClose }) => {
  const dispatch = useAppDispatch();
  const auth = useAppSelector((s) => s.auth);

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <h2>
            <Shield size={17} color="#4f46e5" /> Security Settings
          </h2>
          <button className="btn btn-ghost btn-icon" onClick={onClose} aria-label="Close">
            <X size={18} />
          </button>
        </div>

        <div className="modal-body">
          <div className="field">
            <label htmlFor="autolock-select">
              <span style={{ display: "inline-flex", alignItems: "center", gap: "0.35rem" }}>
                <Clock size={14} /> Auto-Lock Inactivity Timer
              </span>
            </label>
            <select
              id="autolock-select"
              className="select"
              value={auth.autoLockMinutes}
              onChange={(e) => dispatch(setAutoLockMinutes(Number(e.target.value)))}
            >
              {TIMEOUT_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
            <span className="text-xs text-muted">
              Clears all decrypted vault entries from Redux state and drops the non-extractable
              Encryption Key from memory after inactivity.
            </span>
          </div>

          <div className="stat-card" style={{ marginBottom: "1rem" }}>
            <div>
              <div className="stat-label">Cryptographic Parameters</div>
              <div className="text-sm mono" style={{ marginTop: "0.25rem" }}>
                PBKDF2-HMAC-SHA256 ({auth.user?.kdfIterations.toLocaleString()} iter)
                <br />
                HKDF-SHA256 → AES-256-GCM (non-extractable)
              </div>
            </div>
            <span className="badge badge-emerald">Active</span>
          </div>

          <div className="stat-card" style={{ marginBottom: "1rem" }}>
            <div>
              <div className="stat-label">Two-Factor Authentication</div>
              <div className="text-sm" style={{ marginTop: "0.2rem" }}>
                {auth.user?.totpEnabled ? "TOTP 2FA is active" : "Not configured yet"}
              </div>
            </div>
            <button className="btn btn-sm" onClick={onOpen2FA}>
              Manage 2FA
            </button>
          </div>

          <div className="alert alert-amber" style={{ marginBottom: 0 }}>
            <AlertTriangle size={16} style={{ flexShrink: 0, marginTop: 2 }} />
            <span className="text-xs">
              <strong>Threat Model Reminder:</strong> If you forget your Master Password, your data
              is lost forever. Because Vaultify never stores your Master Password or Encryption Key,
              neither admins nor attackers can ever recover or backdoor your vault.
            </span>
          </div>
        </div>

        <div className="modal-footer">
          <button className="btn btn-primary" onClick={onClose}>
            Done
          </button>
        </div>
      </div>
    </div>
  );
};
