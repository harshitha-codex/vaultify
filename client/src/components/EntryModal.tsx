import React, { useState } from "react";
import { Eye, EyeOff, KeyRound, Wand2, X } from "lucide-react";
import {
  DEFAULT_GENERATOR_OPTIONS,
  evaluatePasswordStrength,
  generatePassword,
} from "../crypto/passwordGenerator";
import type { VaultCategory, VaultEntry } from "../types/vault";

const CATEGORIES: VaultCategory[] = ["Logins", "Finance", "Work", "Social", "Developer", "Other"];

interface EntryModalProps {
  initial?: VaultEntry | null;
  onSave: (entry: Omit<VaultEntry, "id" | "createdAt" | "updatedAt">, existingId?: string) => Promise<void>;
  onClose: () => void;
}

export const EntryModal: React.FC<EntryModalProps> = ({ initial, onSave, onClose }) => {
  const [title, setTitle] = useState(initial?.title ?? "");
  const [username, setUsername] = useState(initial?.username ?? "");
  const [password, setPassword] = useState(initial?.password ?? "");
  const [url, setUrl] = useState(initial?.url ?? "");
  const [category, setCategory] = useState<VaultCategory>(initial?.category ?? "Logins");
  const [notes, setNotes] = useState(initial?.notes ?? "");
  const [showPassword, setShowPassword] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const strength = evaluatePasswordStrength(password);

  const handleGenerate = () => {
    setPassword(generatePassword(DEFAULT_GENERATOR_OPTIONS));
    setShowPassword(true);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!title.trim() || !username.trim() || !password) {
      setError("Title, username/email, and password are required.");
      return;
    }

    try {
      setSaving(true);
      await onSave(
        {
          title: title.trim(),
          username: username.trim(),
          password,
          url: url.trim(),
          notes: notes.trim(),
          category,
        },
        initial?.id
      );
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to save encrypted entry.");
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <h2>
            <KeyRound size={17} color="#4f46e5" /> {initial ? "Edit Item" : "Add Vault Item"}
          </h2>
          <button className="btn btn-ghost btn-icon" onClick={onClose} aria-label="Close">
            <X size={18} />
          </button>
        </div>

        <form onSubmit={handleSubmit}>
          <div className="modal-body">
            {error && <div className="alert alert-danger">{error}</div>}

            <div className="two-col">
              <div className="field">
                <label htmlFor="entry-title">Account / Service</label>
                <input
                  id="entry-title"
                  className="input"
                  placeholder="e.g. GitHub, Gmail"
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  autoFocus
                  required
                />
              </div>
              <div className="field">
                <label htmlFor="entry-category">Category</label>
                <select
                  id="entry-category"
                  className="select"
                  value={category}
                  onChange={(e) => setCategory(e.target.value as VaultCategory)}
                >
                  {CATEGORIES.map((c) => (
                    <option key={c} value={c}>
                      {c}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div className="field">
              <label htmlFor="entry-username">Username / Email</label>
              <input
                id="entry-username"
                className="input"
                placeholder="alice@example.com"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                required
              />
            </div>

            <div className="field">
              <label htmlFor="entry-password">
                <span>Password</span>
                <button
                  type="button"
                  className="btn btn-sm btn-ghost"
                  onClick={handleGenerate}
                  style={{ color: "#4f46e5", padding: "0.15rem 0.45rem" }}
                >
                  <Wand2 size={13} /> Generate Strong
                </button>
              </label>
              <div className="input-group">
                <input
                  id="entry-password"
                  className="input mono"
                  type={showPassword ? "text" : "password"}
                  placeholder="Enter or generate password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  required
                />
                <button
                  type="button"
                  className="input-action"
                  onClick={() => setShowPassword((v) => !v)}
                  aria-label="Toggle visibility"
                >
                  {showPassword ? <EyeOff size={16} /> : <Eye size={16} />}
                </button>
              </div>
              {password && (
                <>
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
                </>
              )}
            </div>

            <div className="field">
              <label htmlFor="entry-url">Website URL (optional)</label>
              <input
                id="entry-url"
                className="input"
                placeholder="https://github.com"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
              />
            </div>

            <div className="field" style={{ marginBottom: 0 }}>
              <label htmlFor="entry-notes">Encrypted Notes (optional)</label>
              <textarea
                id="entry-notes"
                className="textarea"
                placeholder="Security questions, backup pins, account notes..."
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
              />
            </div>
          </div>

          <div className="modal-footer">
            <button type="button" className="btn" onClick={onClose}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={saving}>
              {saving ? "Encrypting & Syncing..." : "Encrypt & Save"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
