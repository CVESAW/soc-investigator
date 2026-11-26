import React, { useCallback, useState } from "react";
import { ApiError } from "../api/client";

// Toast + error-guard, shared by the main window and every pop-out so a
// failed call surfaces the same way wherever the panel happens to live.

export interface Notifier {
  notify: (msg: string, error?: boolean) => void;
  guard: <T>(fn: () => Promise<T>) => Promise<T | undefined>;
  toastNode: React.ReactNode;
}

export function useNotifier(): Notifier {
  const [toast, setToast] = useState<{ msg: string; error?: boolean } | null>(null);

  const notify = useCallback((msg: string, error = false) => {
    setToast({ msg, error });
    setTimeout(() => setToast(null), error ? 6000 : 3000);
  }, []);

  const guard = useCallback(async <T,>(fn: () => Promise<T>): Promise<T | undefined> => {
    try {
      return await fn();
    } catch (e) {
      notify(e instanceof ApiError ? `${e.status}: ${e.message}` : String(e), true);
      return undefined;
    }
  }, [notify]);

  return {
    notify,
    guard,
    toastNode: toast
      ? <div className={`toast ${toast.error ? "error" : ""}`}>{toast.msg}</div>
      : null,
  };
}
