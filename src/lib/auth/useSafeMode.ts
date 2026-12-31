"use client";

import { useSyncExternalStore } from "react";
import { isSafeMode, subscribeToSession } from "@/lib/crypto/keystore";

/** Whether the current session is in safe mode. Follows sign-in and sign-out. */
export function useSafeMode(): boolean {
  return useSyncExternalStore(subscribeToSession, isSafeMode, () => false);
}
