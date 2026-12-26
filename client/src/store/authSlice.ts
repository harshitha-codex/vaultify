import { createSlice, type PayloadAction } from "@reduxjs/toolkit";
import type { AuthUser } from "../types/vault";

export type AuthStatus = "unauthenticated" | "pending_2fa" | "locked" | "unlocked";

interface AuthState {
  status: AuthStatus;
  user: AuthUser | null;
  pendingEmail: string | null;
  pendingTempToken: string | null;
  autoLockMinutes: number;
}

const initialState: AuthState = {
  status: "unauthenticated",
  user: null,
  pendingEmail: null,
  pendingTempToken: null,
  autoLockMinutes: 5,
};

const authSlice = createSlice({
  name: "auth",
  initialState,
  reducers: {
    setPending2FA(
      state,
      action: PayloadAction<{ email: string; tempToken: string }>
    ) {
      state.status = "pending_2fa";
      state.pendingEmail = action.payload.email;
      state.pendingTempToken = action.payload.tempToken;
    },
    setUnlocked(state, action: PayloadAction<{ user: AuthUser }>) {
      state.status = "unlocked";
      state.user = action.payload.user;
      state.pendingEmail = null;
      state.pendingTempToken = null;
    },
    setLocked(state) {
      if (state.user) {
        state.status = "locked";
      } else {
        state.status = "unauthenticated";
      }
    },
    setTotpStatus(
      state,
      action: PayloadAction<{ enabled: boolean; recoveryCodesRemaining?: number }>
    ) {
      if (state.user) {
        state.user.totpEnabled = action.payload.enabled;
        if (action.payload.recoveryCodesRemaining !== undefined) {
          state.user.recoveryCodesRemaining = action.payload.recoveryCodesRemaining;
        }
      }
    },
    setAutoLockMinutes(state, action: PayloadAction<number>) {
      state.autoLockMinutes = action.payload;
    },
    logout() {
      return { ...initialState };
    },
  },
});

export const {
  setPending2FA,
  setUnlocked,
  setLocked,
  setTotpStatus,
  setAutoLockMinutes,
  logout,
} = authSlice.actions;

export default authSlice.reducer;
