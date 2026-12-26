import React, { useState } from "react";
import { Copy, RefreshCw, Wand2, X } from "lucide-react";
import {
  DEFAULT_GENERATOR_OPTIONS,
  evaluatePasswordStrength,
  generatePassword,
  type PasswordGeneratorOptions,
} from "../crypto/passwordGenerator";

interface GeneratorModalProps {
  onClose: () => void;
  onCopy: (text: string, label: string) => void;
}

export const GeneratorModal: React.FC<GeneratorModalProps> = ({ onClose, onCopy }) => {
  const [options, setOptions] = useState<PasswordGeneratorOptions>(DEFAULT_GENERATOR_OPTIONS);
  const [password, setPassword] = useState(() => generatePassword(DEFAULT_GENERATOR_OPTIONS));

  const update = (patch: Partial<PasswordGeneratorOptions>) => {
    const next = { ...options, ...patch };
    const hasAny = next.uppercase || next.lowercase || next.numbers || next.symbols;
    if (!hasAny) return;
    setOptions(next);
    setPassword(generatePassword(next));
  };

  const strength = evaluatePasswordStrength(password);

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <h2>
            <Wand2 size={17} color="#4f46e5" /> Password Generator
          </h2>
          <button className="btn btn-ghost btn-icon" onClick={onClose} aria-label="Close">
            <X size={18} />
          </button>
        </div>

        <div className="modal-body">
          <div className="secret-pill" style={{ padding: "0.85rem 1rem", marginBottom: "0.5rem" }}>
            <span className="secret-text" style={{ fontSize: "1.02rem" }}>
              {password}
            </span>
            <div style={{ display: "flex", gap: "0.3rem" }}>
              <button
                className="btn btn-sm btn-ghost"
                onClick={() => setPassword(generatePassword(options))}
                title="Regenerate"
              >
                <RefreshCw size={15} />
              </button>
              <button
                className="btn btn-sm btn-primary"
                onClick={() => onCopy(password, "Generated password")}
              >
                <Copy size={14} /> Copy
              </button>
            </div>
          </div>

          <div className="strength-bar">
            <div
              className="strength-fill"
              style={{
                width: `${(strength.score + 1) * 20}%`,
                backgroundColor: strength.color,
              }}
            />
          </div>
          <div className="row-between text-xs text-muted" style={{ margin: "0.35rem 0 1.2rem" }}>
            <span>
              Strength: <strong style={{ color: strength.color }}>{strength.label}</strong>
            </span>
            <span>~{strength.entropyBits} bits entropy (Web Crypto CSPRNG)</span>
          </div>

          <div className="field">
            <label>
              <span>Length</span>
              <strong className="mono">{options.length} characters</strong>
            </label>
            <input
              type="range"
              min={8}
              max={64}
              value={options.length}
              onChange={(e) => update({ length: Number(e.target.value) })}
            />
          </div>

          <div className="checkbox-grid">
            <label className="checkbox-item">
              <input
                type="checkbox"
                checked={options.uppercase}
                onChange={(e) => update({ uppercase: e.target.checked })}
              />
              Uppercase (A–Z)
            </label>
            <label className="checkbox-item">
              <input
                type="checkbox"
                checked={options.lowercase}
                onChange={(e) => update({ lowercase: e.target.checked })}
              />
              Lowercase (a–z)
            </label>
            <label className="checkbox-item">
              <input
                type="checkbox"
                checked={options.numbers}
                onChange={(e) => update({ numbers: e.target.checked })}
              />
              Numbers (0–9)
            </label>
            <label className="checkbox-item">
              <input
                type="checkbox"
                checked={options.symbols}
                onChange={(e) => update({ symbols: e.target.checked })}
              />
              Symbols (!@#$%...)
            </label>
          </div>

          <label className="checkbox-item">
            <input
              type="checkbox"
              checked={options.excludeAmbiguous}
              onChange={(e) => update({ excludeAmbiguous: e.target.checked })}
            />
            Exclude ambiguous characters (O, 0, I, l, 1, |)
          </label>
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
