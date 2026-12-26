import React, { useState } from "react";
import { AlertTriangle, Eye, EyeOff, KeyRound, Lock, Shield, ShieldCheck, Sparkles } from "lucide-react";
import { evaluatePasswordStrength } from "../crypto/passwordGenerator";
import {
  CRYPTO_DEFAULTS,
  decryptVaultBlob,
  deriveKeys,
  encryptVaultBlob,
  generateSalt,
} from "../crypto/vaultCrypto";
import { api, ApiError } from "../services/api";
import {
  clearAllKeySession,
  getEncryptionKey,
  getKdfParams,
  getSessionToken,
  setEncryptionKey,
  setKdfParams,
  setSessionToken,
} from "../services/keySession";
import { logout, setPending2FA, setUnlocked } from "../store/authSlice";
import { useAppDispatch, useAppSelector } from "../store/hooks";
import { loadDecryptedVault, resetVault } from "../store/vaultSlice";
import type { AuthUser, VaultPayload } from "../types/vault";
import { VaultCrystalEmblem } from "./VaultCrystalEmblem";

export const AuthView: React.FC = () => {
  const dispatch = useAppDispatch();
  const auth = useAppSelector((s) => s.auth);

  const [mode, setMode] = useState<"login" | "register">("login");
  const [email, setEmail] = useState(auth.user?.email ?? "");
  const [masterPassword, setMasterPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [totpCode, setTotpCode] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [busyLabel, setBusyLabel] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const strength = evaluatePasswordStrength(masterPassword);

  async function fetchAndDecryptVault(token: string, encryptionKey: CryptoKey): Promise<void> {
    setBusyLabel("Decrypting vault locally...");
    const remote = await api.getVault(token);

    if (!remote.encryptedVault) {
      dispatch(
        loadDecryptedVault({
          entries: [],
          rawEncryptedBlob: null,
          version: remote.version,
          updatedAt: remote.updatedAt,
        })
      );
      return;
    }

    const payload = await decryptVaultBlob<VaultPayload>(remote.encryptedVault, encryptionKey);
    dispatch(
      loadDecryptedVault({
        entries: Array.isArray(payload.entries) ? payload.entries : [],
        rawEncryptedBlob: remote.encryptedVault,
        version: remote.version,
        updatedAt: remote.updatedAt,
      })
    );
  }

  const handleRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    if (masterPassword.length < 10) {
      setError("Master Password must be at least 10 characters long.");
      return;
    }
    if (masterPassword !== confirmPassword) {
      setError("Master Passwords do not match.");
      return;
    }

    try {
      setBusyLabel("Deriving keys locally...");
      const salt = generateSalt();
      const { encryptionKey, authKey, iterations } = await deriveKeys(
        masterPassword,
        salt,
        CRYPTO_DEFAULTS.PBKDF2_ITERATIONS
      );

      setBusyLabel("Creating vault...");
      const res = await api.register({
        email: email.trim().toLowerCase(),
        authKey,
        salt,
        iterations,
      });

      const emptyPayload: VaultPayload = {
        schemaVersion: 1,
        entries: [],
        updatedAt: new Date().toISOString(),
      };
      const encryptedBlob = await encryptVaultBlob(emptyPayload, encryptionKey, {
        aad: "vaultify:vault:v1",
      });
      const saved = await api.putVault(res.token, {
        encryptedVault: encryptedBlob,
        expectedVersion: 0,
      });

      setEncryptionKey(encryptionKey);
      setSessionToken(res.token);
      setKdfParams(salt, iterations);
      setMasterPassword("");
      setConfirmPassword("");

      dispatch(
        loadDecryptedVault({
          entries: [],
          rawEncryptedBlob: encryptedBlob,
          version: saved.version,
          updatedAt: saved.updatedAt,
        })
      );
      dispatch(setUnlocked({ user: res.user }));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create account.");
    } finally {
      setBusyLabel(null);
    }
  };

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    try {
      setBusyLabel("Fetching salt...");
      const { salt, iterations } = await api.getSalt(email);

      setBusyLabel("Deriving keys locally...");
      const { encryptionKey, authKey } = await deriveKeys(masterPassword, salt, iterations);

      setBusyLabel("Verifying Auth Key...");
      const res = await api.login({
        email: email.trim().toLowerCase(),
        authKey,
      });

      setEncryptionKey(encryptionKey);
      setKdfParams(salt, iterations);
      setMasterPassword("");

      if (res.requires2FA) {
        dispatch(
          setPending2FA({
            email: email.trim().toLowerCase(),
            tempToken: res.tempToken,
          })
        );
        return;
      }

      setSessionToken(res.token);
      await fetchAndDecryptVault(res.token, encryptionKey);
      dispatch(setUnlocked({ user: res.user }));
    } catch (err) {
      setError(err instanceof ApiError ? err.message : err instanceof Error ? err.message : "Sign in failed.");
    } finally {
      setBusyLabel(null);
    }
  };

  const handleVerify2FA = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!auth.pendingTempToken) return;

    try {
      setBusyLabel("Verifying code...");
      const res = await api.verifyTwoFactorLogin(auth.pendingTempToken, totpCode);
      setSessionToken(res.token);
      setTotpCode("");

      const key = getEncryptionKey();
      if (!key) {
        throw new Error("Encryption key was cleared from memory. Please sign in again.");
      }
      await fetchAndDecryptVault(res.token, key);
      dispatch(setUnlocked({ user: res.user }));
    } catch (err) {
      setError(err instanceof Error ? err.message : "2FA verification failed.");
    } finally {
      setBusyLabel(null);
    }
  };

  const handleQuickUnlock = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    const kdf = getKdfParams();
    const token = getSessionToken();
    if (!kdf || !token || !auth.user) {
      dispatch(logout());
      dispatch(resetVault());
      return;
    }

    try {
      setBusyLabel("Decrypting locally...");
      const { encryptionKey } = await deriveKeys(masterPassword, kdf.salt, kdf.iterations);
      setEncryptionKey(encryptionKey);
      setMasterPassword("");
      await fetchAndDecryptVault(token, encryptionKey);
      dispatch(setUnlocked({ user: auth.user as AuthUser }));
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Incorrect Master Password — decryption failed."
      );
    } finally {
      setBusyLabel(null);
    }
  };

  const handleCancelToLogin = () => {
    clearAllKeySession();
    dispatch(logout());
    dispatch(resetVault());
    setMasterPassword("");
    setTotpCode("");
    setError(null);
  };

  return (
    <>
      <div className="petals-layer" aria-hidden="true">
        <span className="petal" />
        <span className="petal" />
        <span className="petal" />
        <span className="petal" />
        <span className="petal" />
        <span className="petal" />
      </div>

      <div className="auth-page">
        <div className="auth-showcase">
          {/* Character-free Anime Crystal Shield Showcase */}
          <div className="auth-art-panel">
            <img
              src="/images/vault-hero-bg.jpg"
              alt=""
              className="auth-art-img"
              aria-hidden="true"
            />
            <div className="auth-emblem-stage">
              <VaultCrystalEmblem size={220} className="emblem-float" />
            </div>
            <div className="auth-art-overlay">
              <span className="badge badge-sakura">
                <Sparkles size={11} /> Zero-Knowledge Shield
              </span>
              <h2>Your keys stay with you.</h2>
              <p>
                Encrypted locally with AES-256-GCM before a single byte reaches the server.
              </p>
            </div>
          </div>

          {/* Crisp Light Form Panel */}
          <div className="auth-form-panel">
            <div className="auth-brand-row">
              <div className="brand-mark">
                <Shield size={20} strokeWidth={2} />
              </div>
              <div>
                <h1>Vaultify</h1>
                <span>Zero-Knowledge Password Guardian</span>
              </div>
            </div>

            {auth.status === "pending_2fa" ? (
              <form onSubmit={handleVerify2FA}>
                <div style={{ marginBottom: "1rem" }}>
                  <span className="badge badge-cyan" style={{ marginBottom: "0.5rem" }}>
                    <ShieldCheck size={12} /> Two-Factor Challenge
                  </span>
                  <p className="text-sm text-muted" style={{ margin: "0.3rem 0 0" }}>
                    Enter your 6-digit authenticator code (or a recovery code) for{" "}
                    <strong style={{ color: "var(--text)" }}>{auth.pendingEmail}</strong>.
                  </p>
                </div>

                {error && (
                  <div className="alert alert-danger">
                    <AlertTriangle size={15} style={{ flexShrink: 0, marginTop: 1 }} />
                    <span>{error}</span>
                  </div>
                )}

                <div className="field">
                  <label htmlFor="totp-input">Verification Code</label>
                  <input
                    id="totp-input"
                    className="input mono"
                    placeholder="123456 or A1B2-C3D4"
                    value={totpCode}
                    onChange={(e) => setTotpCode(e.target.value)}
                    autoFocus
                    required
                  />
                </div>

                <button className="btn btn-primary" style={{ width: "100%" }} disabled={Boolean(busyLabel)}>
                  {busyLabel ?? "Verify & Unlock Vault"}
                </button>
                <button
                  type="button"
                  className="btn btn-ghost"
                  style={{ width: "100%", marginTop: "0.45rem" }}
                  onClick={handleCancelToLogin}
                >
                  Cancel &amp; Sign Out
                </button>
              </form>
            ) : auth.status === "locked" ? (
              <form onSubmit={handleQuickUnlock}>
                <div style={{ marginBottom: "1rem" }}>
                  <span className="badge badge-amber" style={{ marginBottom: "0.5rem" }}>
                    <Lock size={12} /> Vault Sealed
                  </span>
                  <p className="text-sm text-muted" style={{ margin: "0.3rem 0 0" }}>
                    Keys were cleared from memory for{" "}
                    <strong style={{ color: "var(--text)" }}>{auth.user?.email}</strong>. Enter your
                    Master Password to unseal your vault.
                  </p>
                </div>

                {error && (
                  <div className="alert alert-danger">
                    <AlertTriangle size={15} style={{ flexShrink: 0, marginTop: 1 }} />
                    <span>{error}</span>
                  </div>
                )}

                <div className="field">
                  <label htmlFor="unlock-password">Master Password</label>
                  <div className="input-group">
                    <input
                      id="unlock-password"
                      className="input"
                      type={showPassword ? "text" : "password"}
                      value={masterPassword}
                      onChange={(e) => setMasterPassword(e.target.value)}
                      placeholder="Enter Master Password"
                      autoFocus
                      required
                    />
                    <button
                      type="button"
                      className="input-action"
                      onClick={() => setShowPassword((v) => !v)}
                      aria-label="Toggle password visibility"
                    >
                      {showPassword ? <EyeOff size={15} /> : <Eye size={15} />}
                    </button>
                  </div>
                </div>

                <button className="btn btn-primary" style={{ width: "100%" }} disabled={Boolean(busyLabel)}>
                  <KeyRound size={15} /> {busyLabel ?? "Unseal Vault"}
                </button>
                <button
                  type="button"
                  className="btn btn-ghost"
                  style={{ width: "100%", marginTop: "0.45rem" }}
                  onClick={handleCancelToLogin}
                >
                  Sign out completely
                </button>
              </form>
            ) : (
              <>
                <div className="auth-tabs">
                  <button
                    type="button"
                    className={`auth-tab ${mode === "login" ? "active" : ""}`}
                    onClick={() => {
                      setMode("login");
                      setError(null);
                    }}
                  >
                    Sign In
                  </button>
                  <button
                    type="button"
                    className={`auth-tab ${mode === "register" ? "active" : ""}`}
                    onClick={() => {
                      setMode("register");
                      setError(null);
                    }}
                  >
                    Create Vault
                  </button>
                </div>

                {error && (
                  <div className="alert alert-danger">
                    <AlertTriangle size={15} style={{ flexShrink: 0, marginTop: 1 }} />
                    <span>{error}</span>
                  </div>
                )}

                <form onSubmit={mode === "login" ? handleLogin : handleRegister}>
                  <div className="field">
                    <label htmlFor="auth-email">Email</label>
                    <input
                      id="auth-email"
                      className="input"
                      type="email"
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      placeholder="you@example.com"
                      autoComplete="email"
                      required
                    />
                  </div>

                  <div className="field">
                    <label htmlFor="auth-password">
                      <span>Master Password</span>
                      <span className="text-xs" style={{ color: "var(--indigo-text)" }}>
                        Never leaves device
                      </span>
                    </label>
                    <div className="input-group">
                      <input
                        id="auth-password"
                        className="input"
                        type={showPassword ? "text" : "password"}
                        value={masterPassword}
                        onChange={(e) => setMasterPassword(e.target.value)}
                        placeholder={
                          mode === "register" ? "Minimum 10 characters" : "Enter Master Password"
                        }
                        autoComplete={mode === "register" ? "new-password" : "current-password"}
                        required
                      />
                      <button
                        type="button"
                        className="input-action"
                        onClick={() => setShowPassword((v) => !v)}
                        aria-label="Toggle password visibility"
                      >
                        {showPassword ? <EyeOff size={15} /> : <Eye size={15} />}
                      </button>
                    </div>

                    {mode === "register" && masterPassword.length > 0 && (
                      <div style={{ marginTop: "0.28rem" }}>
                        <div className="strength-bar">
                          <div
                            className="strength-fill"
                            style={{
                              width: `${(strength.score + 1) * 20}%`,
                              backgroundColor: strength.color,
                            }}
                          />
                        </div>
                        <div className="row-between text-xs text-muted" style={{ marginTop: "0.22rem" }}>
                          <span>
                            Strength: <strong style={{ color: strength.color }}>{strength.label}</strong>
                          </span>
                          <span>~{strength.entropyBits} bits</span>
                        </div>
                      </div>
                    )}
                  </div>

                  {mode === "register" && (
                    <>
                      <div className="field">
                        <label htmlFor="auth-confirm">Confirm Master Password</label>
                        <input
                          id="auth-confirm"
                          className="input"
                          type={showPassword ? "text" : "password"}
                          value={confirmPassword}
                          onChange={(e) => setConfirmPassword(e.target.value)}
                          placeholder="Re-enter Master Password"
                          autoComplete="new-password"
                          required
                        />
                      </div>
                      <div className="alert alert-amber">
                        <AlertTriangle size={15} style={{ flexShrink: 0, marginTop: 2 }} />
                        <span>
                          <strong>No recovery exists.</strong> Forgetting your Master Password makes
                          your vault permanently unreadable.
                        </span>
                      </div>
                    </>
                  )}

                  <button
                    className="btn btn-primary"
                    style={{ width: "100%", marginTop: "0.25rem", padding: "0.68rem 1rem" }}
                    disabled={Boolean(busyLabel)}
                  >
                    <Lock size={15} />{" "}
                    {busyLabel ?? (mode === "login" ? "Unseal Vault" : "Create Vault")}
                  </button>
                </form>

                <div className="auth-trust-strip">
                  <span className="trust-pill">PBKDF2 · 310k</span>
                  <span className="trust-pill">HKDF Split</span>
                  <span className="trust-pill">AES-256-GCM</span>
                </div>
              </>
            )}
          </div>
        </div>
      </div>
    </>
  );
};
