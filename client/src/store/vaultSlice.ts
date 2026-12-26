import { createSlice, type PayloadAction } from "@reduxjs/toolkit";
import type { VaultEntry } from "../types/vault";

interface VaultState {
  /** Decrypted entries exist ONLY while unlocked; wiped immediately on lock/logout. */
  entries: VaultEntry[];
  /** Exact encrypted JSON envelope currently stored on the server (for "View Raw Data" sanity check). */
  rawEncryptedBlob: string | null;
  version: number;
  lastSyncedAt: string | null;
  syncState: "idle" | "syncing" | "saved" | "error";
  syncError: string | null;
  searchQuery: string;
  selectedCategory: string;
}

const initialState: VaultState = {
  entries: [],
  rawEncryptedBlob: null,
  version: 0,
  lastSyncedAt: null,
  syncState: "idle",
  syncError: null,
  searchQuery: "",
  selectedCategory: "All",
};

const vaultSlice = createSlice({
  name: "vault",
  initialState,
  reducers: {
    loadDecryptedVault(
      state,
      action: PayloadAction<{
        entries: VaultEntry[];
        rawEncryptedBlob: string | null;
        version: number;
        updatedAt: string | null;
      }>
    ) {
      state.entries = action.payload.entries;
      state.rawEncryptedBlob = action.payload.rawEncryptedBlob;
      state.version = action.payload.version;
      state.lastSyncedAt = action.payload.updatedAt;
      state.syncState = "idle";
      state.syncError = null;
    },
    setEntriesLocal(state, action: PayloadAction<VaultEntry[]>) {
      state.entries = action.payload;
    },
    markSyncing(state) {
      state.syncState = "syncing";
      state.syncError = null;
    },
    markSynced(
      state,
      action: PayloadAction<{ rawEncryptedBlob: string; version: number; updatedAt: string }>
    ) {
      state.rawEncryptedBlob = action.payload.rawEncryptedBlob;
      state.version = action.payload.version;
      state.lastSyncedAt = action.payload.updatedAt;
      state.syncState = "saved";
      state.syncError = null;
    },
    markSyncError(state, action: PayloadAction<string>) {
      state.syncState = "error";
      state.syncError = action.payload;
    },
    setSearchQuery(state, action: PayloadAction<string>) {
      state.searchQuery = action.payload;
    },
    setSelectedCategory(state, action: PayloadAction<string>) {
      state.selectedCategory = action.payload;
    },
    /**
     * Auto-lock sanitizer: wipes ALL decrypted entries and search text from Redux state,
     * keeping only the encrypted ciphertext blob reference for demo sanity checking.
     */
    clearDecryptedVault(state) {
      state.entries = [];
      state.searchQuery = "";
      state.selectedCategory = "All";
      state.syncError = null;
    },
    /** Full wipe on logout: clears decrypted entries AND encrypted blob metadata. */
    resetVault() {
      return { ...initialState };
    },
  },
});

export const {
  loadDecryptedVault,
  setEntriesLocal,
  markSyncing,
  markSynced,
  markSyncError,
  setSearchQuery,
  setSelectedCategory,
  clearDecryptedVault,
  resetVault,
} = vaultSlice.actions;

export default vaultSlice.reducer;
