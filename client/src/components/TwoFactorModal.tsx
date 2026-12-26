import React, { useState } from "react";
import { AlertTriangle, CheckCircle2, Copy, ShieldCheck, ShieldOff, X } from "lucide-react";
import { deriveKeys } from "../crypto/vaultCrypto";
import { api } from "../services/api";
import { getKdfParams, getSessionToken } from "../services/keySession";
import { setTotpStatus } from "../store/authSlice";
import { useAppDispatch, useAppSelector } from "../store/hooks";

interface TwoFactorModalProps {
  onClose: () => void;
  onCopy: (text: string, label: string) => void;
}

export const TwoFactorModal: React.FC<TwoFactorModalProps> = ({ onClose, onCopy }) => {
  const dispatch = useAppDispatch();
  const user = useAppSelector((s) => s.auth.user);

  const [step, setStep] = useState<"overview" | "setup" | "recovery" | "disable">("overview");
  const [secret, setSecret] = useState("");
  const [qrUrl, setQrUrl] = useState("");
  const [code, setCode] = useState("");
  const [masterPassword, setMasterPassword] = useState("");
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const startSetup = async () => {
    const token = getSessionToken();
    if (!token) return;
    setError(null);
    setBusy(true);
    try {
      const res = await api.setupTwoFactor(token);
      setSecret(res.secret);
      setQrUrl(res.qrCodeDataUrl);
      setStep("setup");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to initialize 2FA setup.");
    } finally {
      setBusy(false);
    }
  };

  const confirmSetup = async (e: React.FormEvent) => {
    e.preventDefault();
    const token = getSessionToken();
    if (!token) return;
    setError(null);
    setBusy(true);
    try {
      const res = await api.verifyTwoFactorSetup(token, code);
      setRecoveryCodes(res.recoveryCodes);
      dispatch(
        setTotpStatus({ enabled: true, recoveryCodesRemaining: res.recoveryCodes.length })
      );
      setCode("");
      setStep("recovery");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Invalid TOTP verification code.");
    } finally {
      setBusy(false);
    }
  };

  const handleDisable = async (e: React.FormEvent) => {
    e.preventDefault();
    const token = getSessionToken();
    const kdf = getKdfParams();
    if (!token || !kdf) return;
    setError(null);
    setBusy(true);
    try {
      const { authKey } = await deriveKeys(masterPassword, kdf.salt, kdf.iterations);
      await api.disableTwoFactor(token, authKey, code);
      dispatch(setTotpStatus({ enabled: false, recoveryCodesRemaining: 0 }));
      setMasterPassword("");
      setCode("");
      setStep("overview");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to disable 2FA.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <h2>
            <ShieldCheck size={17} color="#4f46e5" /> Two-Factor Authentication (TOTP)
          </h2>
          <button className="btn btn-ghost btn-icon" onClick={onClose} aria-label="Close">
            <X size={18} />
          </button>
        </div>

        <div className="modal-body">
          {error && (
            <div className="alert alert-danger">
              <AlertTriangle size={16} /> <span>{error}</span>
            </div>
          )}

          {step === "overview" && (
            <>
              <p className="text-sm text-muted" style={{ marginTop: 0 }}>
                Even if an attacker steals your Auth Key, TOTP 2FA blocks them from receiving a
                session JWT or downloading your encrypted vault blob.
              </p>

              <div
                className="stat-card"
                style={{ marginBottom: "1rem", borderColor: user?.totpEnabled ? "rgba(52,211,153,0.32)" : undefined }}
              >
                <div>
                  <div className="stat-label">Current Status</div>
                  <div className="stat-value" style={{ fontSize: "1.15rem" }}>
                    {user?.totpEnabled ? "Enabled (Protected)" : "Disabled"}
                  </div>
                  {user?.totpEnabled && user.recoveryCodesRemaining !== undefined && (
                    <div className="text-xs text-muted">
                      {user.recoveryCodesRemaining} unused recovery code(s) remaining
                    </div>
                  )}
                </div>
                {user?.totpEnabled ? (
                  <span className="badge badge-emerald">Active</span>
                ) : (
                  <span className="badge badge-amber">Recommended</span>
                )}
              </div>

              {user?.totpEnabled ? (
                <button
                  className="btn btn-danger"
                  style={{ width: "100%" }}
                  onClick={() => {
                    setError(null);
                    setStep("disable");
                  }}
                >
                  <ShieldOff size={16} /> Disable 2FA
                </button>
              ) : (
                <button
                  className="btn btn-primary"
                  style={{ width: "100%" }}
                  onClick={startSetup}
                  disabled={busy}
                >
                  <ShieldCheck size={16} /> {busy ? "Generating TOTP Secret..." : "Enable TOTP 2FA"}
                </button>
              )}
            </>
          )}

          {step === "setup" && (
            <form onSubmit={confirmSetup}>
              <p className="text-sm text-muted" style={{ marginTop: 0 }}>
                Scan this QR code with Google Authenticator, Authy, 1Password, or any RFC 6238
                TOTP app, then enter the 6-digit code to activate 2FA.
              </p>

              <div style={{ textAlign: "center", margin: "0.75rem 0" }}>
                {qrUrl && (
                  <div className="qr-wrap">
                    <img src={qrUrl} alt="TOTP QR Code" width={200} height={200} />
                  </div>
                )}
              </div>

              <div className="field">
                <label>Manual Setup Key (Base32)</label>
                <div className="secret-pill">
                  <span className="secret-text">{secret}</span>
                  <button
                    type="button"
                    className="btn btn-sm btn-ghost"
                    onClick={() => onCopy(secret, "TOTP secret key")}
                  >
                    <Copy size={14} />
                  </button>
                </div>
              </div>

              <div className="field">
                <label htmlFor="verify-totp">6-Digit Verification Code</label>
                <input
                  id="verify-totp"
                  className="input mono"
                  placeholder="123456"
                  value={code}
                  onChange={(e) => setCode(e.target.value)}
                  maxLength={6}
                  autoFocus
                  required
                />
              </div>

              <div style={{ display: "flex", gap: "0.6rem" }}>
                <button type="button" className="btn" onClick={() => setStep("overview")}>
                  Back
                </button>
                <button type="submit" className="btn btn-primary" style={{ flex: 1 }} disabled={busy}>
                  {busy ? "Verifying..." : "Verify & Activate 2FA"}
                </button>
              </div>
            </form>
          )}

          {step === "recovery" && (
            <>
              <div className="alert alert-emerald">
                <CheckCircle2 size={18} />
                <span>
                  <strong>2FA Enabled!</strong> Save these single-use recovery codes somewhere safe
                  offline. They will not be shown again.
                </span>
              </div>

              <div className="recovery-grid">
                {recoveryCodes.map((rc) => (
                  <div key={rc} className="recovery-code">
                    {rc}
                  </div>
                ))}
              </div>

              <button
                className="btn"
                style={{ width: "100%", marginTop: "0.4rem" }}
                onClick={() => onCopy(recoveryCodes.join("\n"), "Recovery codes")}
              >
                <Copy size={15} /> Copy All Recovery Codes
              </button>
            </>
          )}

          {step === "disable" && (
            <form onSubmit={handleDisable}>
              <p className="text-sm text-muted" style={{ marginTop: 0 }}>
                To disable 2FA, confirm both your Master Password and a current TOTP (or recovery)
                code.
              </p>
              <div className="field">
                <label htmlFor="disable-pw">Master Password</label>
                <input
                  id="disable-pw"
                  className="input"
                  type="password"
                  value={masterPassword}
                  onChange={(e) => setMasterPassword(e.target.value)}
                  required
                />
              </div>
              <div className="field">
                <label htmlFor="disable-code">Current TOTP / Recovery Code</label>
                <input
                  id="disable-code"
                  className="input mono"
                  value={code}
                  onChange={(e) => setCode(e.target.value)}
                  required
                />
              </div>
              <div style={{ display: "flex", gap: "0.6rem" }}>
                <button type="button" className="btn" onClick={() => setStep("overview")}>
                  Cancel
                </button>
                <button type="submit" className="btn btn-danger" style={{ flex: 1 }} disabled={busy}>
                  {busy ? "Verifying..." : "Confirm Disable 2FA"}
                </button>
              </div>
            </form>
          )}
        </div>

        <div className="modal-footer">
          <button className="btn" onClick={onClose}>
            Done
          </button>
        </div>
      </div>
    </div>
  );
};
