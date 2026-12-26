import React, { useMemo, useRef, useState } from "react";
import {
  Briefcase,
  CheckCircle2,
  Clock,
  Code2,
  Copy,
  Edit3,
  ExternalLink,
  Eye,
  EyeOff,
  FolderOpen,
  Globe,
  KeyRound,
  Landmark,
  Layers,
  Lock,
  LogOut,
  Plus,
  Search,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Trash2,
  Users,
  Wand2,
} from "lucide-react";
import { evaluatePasswordStrength } from "../crypto/passwordGenerator";
import { encryptVaultBlob } from "../crypto/vaultCrypto";
import { useAutoLock } from "../hooks/useAutoLock";
import { api } from "../services/api";
import {
  clearAllKeySession,
  getEncryptionKey,
  getSessionToken,
  lockKeySession,
} from "../services/keySession";
import { logout, setLocked } from "../store/authSlice";
import { useAppDispatch, useAppSelector } from "../store/hooks";
import {
  clearDecryptedVault,
  markSynced,
  markSyncError,
  markSyncing,
  resetVault,
  setEntriesLocal,
  setSearchQuery,
  setSelectedCategory,
} from "../store/vaultSlice";
import type { VaultEntry, VaultPayload } from "../types/vault";
import { BreachReportModal } from "./BreachReportModal";
import { EntryModal } from "./EntryModal";
import { GeneratorModal } from "./GeneratorModal";
import { RawDataModal } from "./RawDataModal";
import { SettingsModal } from "./SettingsModal";
import { TwoFactorModal } from "./TwoFactorModal";
import { VaultCrystalEmblem } from "./VaultCrystalEmblem";

const CATEGORY_ITEMS = [
  { name: "All", icon: Layers },
  { name: "Logins", icon: Globe },
  { name: "Finance", icon: Landmark },
  { name: "Work", icon: Briefcase },
  { name: "Social", icon: Users },
  { name: "Developer", icon: Terminal },
  { name: "Other", icon: FolderOpen },
] as const;

type ModalKind =
  | null
  | { type: "entry"; entry: VaultEntry | null }
  | { type: "generator" }
  | { type: "raw" }
  | { type: "breach" }
  | { type: "2fa" }
  | { type: "settings" };

function formatCountdown(seconds: number): string {
  const m = Math.floor(seconds / 60);
  const s = seconds % 60;
  return `${m}:${String(s).padStart(2, "0")}`;
}

export const Dashboard: React.FC = () => {
  const dispatch = useAppDispatch();
  const auth = useAppSelector((s) => s.auth);
  const vault = useAppSelector((s) => s.vault);

  const [modal, setModal] = useState<ModalKind>(null);
  const [revealedIds, setRevealedIds] = useState<Record<string, boolean>>({});
  const [toast, setToast] = useState<string | null>(null);
  const [loadingDemo, setLoadingDemo] = useState(false);
  const toastTimerRef = useRef<number | null>(null);
  const clipboardTimerRef = useRef<number | null>(null);

  const showToast = (message: string, durationMs = 3000) => {
    setToast(message);
    if (toastTimerRef.current) window.clearTimeout(toastTimerRef.current);
    toastTimerRef.current = window.setTimeout(() => setToast(null), durationMs);
  };

  const handleLockNow = () => {
    setRevealedIds({});
    setModal(null);
    lockKeySession();
    dispatch(clearDecryptedVault());
    dispatch(setLocked());
  };

  const handleLogout = () => {
    if (clipboardTimerRef.current) window.clearTimeout(clipboardTimerRef.current);
    setRevealedIds({});
    setModal(null);
    clearAllKeySession();
    dispatch(resetVault());
    dispatch(logout());
  };

  const { remainingSeconds } = useAutoLock(
    auth.status === "unlocked",
    auth.autoLockMinutes,
    handleLockNow
  );

  const handleCopy = async (text: string, label: string) => {
    try {
      await navigator.clipboard.writeText(text);
      showToast(`${label} copied — clears in 30s`);
      if (clipboardTimerRef.current) window.clearTimeout(clipboardTimerRef.current);
      clipboardTimerRef.current = window.setTimeout(async () => {
        try {
          const current = await navigator.clipboard.readText();
          if (current === text) {
            await navigator.clipboard.writeText("");
          }
        } catch {
          // Clipboard read permission may be unavailable when unfocused
        }
      }, 30_000);
    } catch {
      showToast("Clipboard access denied by browser.");
    }
  };

  const syncEntriesToServer = async (nextEntries: VaultEntry[]) => {
    const key = getEncryptionKey();
    const token = getSessionToken();
    if (!key || !token) {
      handleLockNow();
      throw new Error("Vault is locked. Please unlock again.");
    }

    dispatch(setEntriesLocal(nextEntries));
    dispatch(markSyncing());

    const payload: VaultPayload = {
      schemaVersion: 1,
      entries: nextEntries,
      updatedAt: new Date().toISOString(),
    };

    try {
      const encryptedBlob = await encryptVaultBlob(payload, key, {
        aad: "vaultify:vault:v1",
      });
      const saved = await api.putVault(token, {
        encryptedVault: encryptedBlob,
        expectedVersion: vault.version,
      });
      dispatch(
        markSynced({
          rawEncryptedBlob: encryptedBlob,
          version: saved.version,
          updatedAt: saved.updatedAt,
        })
      );
      showToast("Encrypted locally & synced");
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Failed to sync encrypted vault.";
      dispatch(markSyncError(msg));
      throw new Error(msg);
    }
  };

  const handleSaveEntry = async (
    data: Omit<VaultEntry, "id" | "createdAt" | "updatedAt">,
    existingId?: string
  ) => {
    const now = new Date().toISOString();
    let nextEntries: VaultEntry[];
    if (existingId) {
      nextEntries = vault.entries.map((e) =>
        e.id === existingId ? { ...e, ...data, updatedAt: now } : e
      );
    } else {
      const newEntry: VaultEntry = {
        ...data,
        id: crypto.randomUUID(),
        createdAt: now,
        updatedAt: now,
      };
      nextEntries = [newEntry, ...vault.entries];
    }
    await syncEntriesToServer(nextEntries);
  };

  const handleDeleteEntry = async (entry: VaultEntry) => {
    if (!window.confirm(`Delete "${entry.title}"? This change will be encrypted and synced.`)) {
      return;
    }
    const nextEntries = vault.entries.filter((e) => e.id !== entry.id);
    await syncEntriesToServer(nextEntries);
  };

  /** Add 4 synthetic demo items so users can immediately explore metrics, raw ciphertext, & breach checks. */
  const handleLoadDemoExamples = async () => {
    const now = new Date().toISOString();
    const demoEntries: VaultEntry[] = [
      {
        id: crypto.randomUUID(),
        title: "GitHub (Demo)",
        username: "alice@example.com",
        password: "G9!kL#2xQ@7mP$4vR&8n",
        url: "https://github.com",
        notes: "Demo item: triggers k-Anonymity username breach match in Breach Report.",
        category: "Developer",
        createdAt: now,
        updatedAt: now,
      },
      {
        id: crypto.randomUUID(),
        title: "Gmail (Demo)",
        username: "demo@vaultify.local",
        password: "Z4%tW*9qM!6pX#3cV^8b",
        url: "https://mail.google.com",
        notes: "Demo item: strong password + triggers demo breach match.",
        category: "Logins",
        createdAt: now,
        updatedAt: now,
      },
      {
        id: crypto.randomUUID(),
        title: "Demo Bank",
        username: "alex.morgan@vaultify.local",
        password: "bank1234",
        url: "https://bank.example.com",
        notes: "Demo item: intentionally weak & reused password to showcase health stats.",
        category: "Finance",
        createdAt: now,
        updatedAt: now,
      },
      {
        id: crypto.randomUUID(),
        title: "Acme Work Portal (Demo)",
        username: "alex@acme-demo.test",
        password: "bank1234",
        url: "https://portal.example.com",
        notes: "Demo item: shares password with Demo Bank to demonstrate reuse detection.",
        category: "Work",
        createdAt: now,
        updatedAt: now,
      },
    ];

    try {
      setLoadingDemo(true);
      await syncEntriesToServer([...demoEntries, ...vault.entries]);
      showToast("Added 4 encrypted demo examples");
    } catch (err) {
      showToast(err instanceof Error ? err.message : "Could not load demo examples.");
    } finally {
      setLoadingDemo(false);
    }
  };

  const categoryCounts = useMemo(() => {
    const counts: Record<string, number> = { All: vault.entries.length };
    for (const e of vault.entries) {
      counts[e.category] = (counts[e.category] ?? 0) + 1;
    }
    return counts;
  }, [vault.entries]);

  const filteredEntries = useMemo(() => {
    const q = vault.searchQuery.trim().toLowerCase();
    return vault.entries.filter((e) => {
      const catOk = vault.selectedCategory === "All" || e.category === vault.selectedCategory;
      const queryOk =
        !q ||
        e.title.toLowerCase().includes(q) ||
        e.username.toLowerCase().includes(q) ||
        e.url.toLowerCase().includes(q) ||
        e.notes.toLowerCase().includes(q);
      return catOk && queryOk;
    });
  }, [vault.entries, vault.searchQuery, vault.selectedCategory]);

  const stats = useMemo(() => {
    let weak = 0;
    const freq = new Map<string, number>();
    for (const e of vault.entries) {
      if (evaluatePasswordStrength(e.password).score <= 1) weak++;
      freq.set(e.password, (freq.get(e.password) ?? 0) + 1);
    }
    let reused = 0;
    for (const count of freq.values()) {
      if (count > 1) reused += count;
    }
    return { total: vault.entries.length, weak, reused };
  }, [vault.entries]);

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

      <div className="app-shell">
        {/* ── Anime Sky & Sakura Frosted Sidebar ── */}
        <aside className="sidebar">
          <div className="sidebar-brand">
            <div className="brand-mark brand-mark-sm">
              <Shield size={16} strokeWidth={2} />
            </div>
            <div>
              <div className="sidebar-brand-title">Vaultify</div>
              <div className="sidebar-brand-sub">Zero-Knowledge Guardian</div>
            </div>
          </div>

          <div className="guardian-mini-card">
            <div className="guardian-avatar guardian-emblem-wrap">
              <VaultCrystalEmblem size={38} />
            </div>
            <div>
              <div className="guardian-mini-title">Vault Protected</div>
              <div className="guardian-mini-sub">
                {auth.user?.totpEnabled ? "AES-256 + 2FA Active" : "AES-256-GCM Local"}
              </div>
            </div>
          </div>

        <div className="nav-section">
          <div className="nav-label">Vault</div>
          {CATEGORY_ITEMS.map(({ name, icon: Icon }) => (
            <button
              key={name}
              className={`nav-item ${vault.selectedCategory === name ? "active" : ""}`}
              onClick={() => dispatch(setSelectedCategory(name))}
            >
              <span className="nav-item-left">
                <Icon size={15} />
                <span>{name === "All" ? "All Items" : name}</span>
              </span>
              <span className="nav-count">{categoryCounts[name] ?? 0}</span>
            </button>
          ))}
        </div>

        <div className="nav-section">
          <div className="nav-label">Security &amp; Tools</div>
          <button className="nav-item" onClick={() => setModal({ type: "generator" })}>
            <span className="nav-item-left">
              <Wand2 size={15} /> <span>Password Generator</span>
            </span>
          </button>
          <button className="nav-item" onClick={() => setModal({ type: "breach" })}>
            <span className="nav-item-left">
              <ShieldAlert size={15} /> <span>Breach Report</span>
            </span>
          </button>
          <button className="nav-item" onClick={() => setModal({ type: "raw" })}>
            <span className="nav-item-left">
              <Code2 size={15} /> <span>View Raw Data</span>
            </span>
          </button>
          <button className="nav-item" onClick={() => setModal({ type: "2fa" })}>
            <span className="nav-item-left">
              <ShieldCheck size={15} /> <span>Two-Factor (2FA)</span>
            </span>
            {auth.user?.totpEnabled && (
              <span className="nav-count" style={{ color: "var(--ok)" }}>
                ON
              </span>
            )}
          </button>
          <button className="nav-item" onClick={() => setModal({ type: "settings" })}>
            <span className="nav-item-left">
              <Settings size={15} /> <span>Settings</span>
            </span>
          </button>
        </div>

        <div className="sidebar-footer">
          <div className="user-card">
            <div className="user-email" title={auth.user?.email}>
              {auth.user?.email}
            </div>
            <div className="user-meta">
              <span style={{ display: "inline-flex", alignItems: "center", gap: "0.28rem" }}>
                <Clock size={11} /> Auto-lock {formatCountdown(remainingSeconds)}
              </span>
              <span style={{ color: "var(--ok)" }}>AES-256</span>
            </div>
          </div>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "0.4rem" }}>
            <button className="btn btn-sm" onClick={handleLockNow}>
              <Lock size={13} /> Lock
            </button>
            <button className="btn btn-sm btn-ghost" onClick={handleLogout}>
              <LogOut size={13} /> Sign Out
            </button>
          </div>
        </div>
      </aside>

      {/* ── Main Content Area ── */}
      <div className="main-area">
        <header className="topbar">
          <div className="search-box">
            <Search size={15} />
            <input
              className="input"
              placeholder="Search logins, emails, URLs..."
              value={vault.searchQuery}
              onChange={(e) => dispatch(setSearchQuery(e.target.value))}
            />
          </div>

          <div className="topbar-right">
            {vault.syncState === "syncing" && (
              <span className="badge badge-cyan">Syncing...</span>
            )}
            {vault.syncState === "error" && (
              <span className="badge badge-danger" title={vault.syncError ?? undefined}>
                Sync failed
              </span>
            )}
            <span className="badge badge-neutral">
              <KeyRound size={11} /> v{vault.version}
            </span>
            <button
              className="btn btn-primary"
              onClick={() => setModal({ type: "entry", entry: null })}
            >
              <Plus size={15} /> New Item
            </button>
          </div>
        </header>

        <main className="workspace">
          <div className="page-heading">
            <div>
              <h2>{vault.selectedCategory === "All" ? "All Vault Items" : vault.selectedCategory}</h2>
              <p>
                Encrypted locally with AES-256-GCM before syncing to the server.
              </p>
            </div>
          </div>

          <section className="stats-grid">
            <div className="stat-card">
              <div>
                <div className="stat-label">Total Items</div>
                <div className="stat-value">{stats.total}</div>
              </div>
              <Lock size={18} color="#94a3b8" />
            </div>
            <div className="stat-card">
              <div>
                <div className="stat-label">Weak Passwords</div>
                <div
                  className="stat-value"
                  style={{ color: stats.weak > 0 ? "var(--warn)" : "var(--text)" }}
                >
                  {stats.weak}
                </div>
              </div>
              <ShieldAlert size={18} color={stats.weak > 0 ? "#d97706" : "#94a3b8"} />
            </div>
            <div className="stat-card">
              <div>
                <div className="stat-label">Reused</div>
                <div
                  className="stat-value"
                  style={{ color: stats.reused > 0 ? "var(--danger)" : "var(--text)" }}
                >
                  {stats.reused}
                </div>
              </div>
              <Copy size={18} color={stats.reused > 0 ? "#e11d48" : "#94a3b8"} />
            </div>
            <div
              className="stat-card stat-card-interactive"
              onClick={() => setModal({ type: "2fa" })}
            >
              <div>
                <div className="stat-label">2FA Protection</div>
                <div
                  className="stat-value"
                  style={{
                    fontSize: "1.08rem",
                    color: auth.user?.totpEnabled ? "var(--ok)" : "var(--warn)",
                  }}
                >
                  {auth.user?.totpEnabled ? "Active" : "Not Set"}
                </div>
              </div>
              <ShieldCheck size={18} color={auth.user?.totpEnabled ? "#059669" : "#d97706"} />
            </div>
          </section>

          {filteredEntries.length === 0 ? (
            <div className="empty-state">
              <div className="empty-emblem-wrap">
                <VaultCrystalEmblem size={96} className="emblem-float" />
              </div>
              <h3>
                {vault.entries.length === 0 ? "Your crystal vault is ready!" : "No matching items"}
              </h3>
              <p className="text-sm" style={{ margin: "0 0 1.25rem" }}>
                {vault.entries.length === 0
                  ? "Add your first credential. It is encrypted inside your browser before leaving."
                  : "Try clearing your search filter or switching categories."}
              </p>
              {vault.entries.length === 0 && (
                <div style={{ display: "flex", gap: "0.65rem", justifyContent: "center", flexWrap: "wrap" }}>
                  <button
                    className="btn btn-primary"
                    onClick={() => setModal({ type: "entry", entry: null })}
                  >
                    <Plus size={15} /> Add First Item
                  </button>
                  <button
                    className="btn btn-secondary-light"
                    onClick={handleLoadDemoExamples}
                    disabled={loadingDemo}
                  >
                    <Wand2 size={15} /> {loadingDemo ? "Encrypting demo..." : "Load Demo Examples"}
                  </button>
                </div>
              )}
            </div>
          ) : (
            <div className="vault-panel">
              <div className="vault-panel-head">
                <span>Account</span>
                <span>Password</span>
                <span style={{ textAlign: "right" }}>Actions</span>
              </div>

              {filteredEntries.map((entry) => {
                const revealed = Boolean(revealedIds[entry.id]);
                const strength = evaluatePasswordStrength(entry.password);
                return (
                  <article key={entry.id} className="entry-row">
                    <div className="entry-identity">
                      <div className="entry-avatar">{entry.title.trim().charAt(0) || "?"}</div>
                      <div style={{ minWidth: 0 }}>
                        <div className="entry-title-row">
                          <span className="entry-title">{entry.title}</span>
                          <span className="badge badge-neutral">{entry.category}</span>
                        </div>
                        <div className="entry-sub">{entry.username}</div>
                        {entry.url && (
                          <a
                            href={entry.url.startsWith("http") ? entry.url : `https://${entry.url}`}
                            target="_blank"
                            rel="noreferrer"
                            className="text-xs"
                            style={{
                              display: "inline-flex",
                              alignItems: "center",
                              gap: "0.24rem",
                              marginTop: "0.18rem",
                            }}
                          >
                            {entry.url} <ExternalLink size={10} />
                          </a>
                        )}
                        {entry.notes && (
                          <div className="text-xs" style={{ color: "var(--text-dim)", marginTop: "0.2rem" }}>
                            {entry.notes}
                          </div>
                        )}
                      </div>
                    </div>

                    <div className="entry-secret">
                      <div className="secret-pill">
                        <span className="secret-text">
                          {revealed
                            ? entry.password
                            : "•".repeat(Math.min(18, Math.max(10, entry.password.length)))}
                        </span>
                        <button
                          className="btn btn-ghost btn-icon"
                          style={{ padding: "0.25rem" }}
                          onClick={() =>
                            setRevealedIds((prev) => ({ ...prev, [entry.id]: !prev[entry.id] }))
                          }
                          title={revealed ? "Hide password" : "Reveal password"}
                        >
                          {revealed ? <EyeOff size={14} /> : <Eye size={14} />}
                        </button>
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
                    </div>

                    <div className="entry-actions">
                      <button
                        className="btn btn-sm"
                        onClick={() => handleCopy(entry.username, "Username")}
                        title="Copy username"
                      >
                        <Copy size={12} /> User
                      </button>
                      <button
                        className="btn btn-sm btn-secondary-light"
                        onClick={() => handleCopy(entry.password, "Password")}
                        title="Copy password (clears in 30s)"
                      >
                        <Copy size={12} /> Pass
                      </button>
                      <button
                        className="btn btn-sm btn-ghost btn-icon"
                        onClick={() => setModal({ type: "entry", entry })}
                        title="Edit item"
                      >
                        <Edit3 size={14} />
                      </button>
                      <button
                        className="btn btn-sm btn-ghost btn-icon"
                        onClick={() => handleDeleteEntry(entry)}
                        title="Delete item"
                      >
                        <Trash2 size={14} color="#e11d48" />
                      </button>
                    </div>
                  </article>
                );
              })}
            </div>
          )}
        </main>
      </div>
      </div>

      {modal?.type === "entry" && (
        <EntryModal
          initial={modal.entry}
          onSave={handleSaveEntry}
          onClose={() => setModal(null)}
        />
      )}
      {modal?.type === "generator" && (
        <GeneratorModal onCopy={handleCopy} onClose={() => setModal(null)} />
      )}
      {modal?.type === "raw" && (
        <RawDataModal
          rawBlob={vault.rawEncryptedBlob}
          version={vault.version}
          lastSyncedAt={vault.lastSyncedAt}
          onCopy={handleCopy}
          onClose={() => setModal(null)}
        />
      )}
      {modal?.type === "breach" && (
        <BreachReportModal entries={vault.entries} onClose={() => setModal(null)} />
      )}
      {modal?.type === "2fa" && (
        <TwoFactorModal onCopy={handleCopy} onClose={() => setModal(null)} />
      )}
      {modal?.type === "settings" && (
        <SettingsModal
          onOpen2FA={() => setModal({ type: "2fa" })}
          onClose={() => setModal(null)}
        />
      )}

      {toast && (
        <div className="toast" role="status">
          <CheckCircle2 size={15} color="#059669" /> {toast}
        </div>
      )}
    </>
  );
};
