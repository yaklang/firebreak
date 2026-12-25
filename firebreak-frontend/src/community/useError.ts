import { useCallback, useState } from "react";
import { errText } from "./api";

// Resolve the text during render, including for errors received before a
// language change. Never retry or resubmit a request just to update its text.
export function useError() {
  const [cause, save] = useState<unknown>("");
  const set = useCallback((error: unknown) => save(() => error), []);
  return [errText(cause), set] as const;
}
