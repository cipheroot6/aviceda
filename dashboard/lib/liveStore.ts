// A simple interface for session data
export interface LiveSession {
  session_id: string;
  [key: string]: unknown;
}

// A simple interface for alert data
export interface LiveAlert {
  message: string;
  timestamp: string;
  [key: string]: unknown;
}

export const liveSessionsStore: LiveSession[] = [];
export const liveAlertsStore: LiveAlert[] = [];

export function addSessionToStore(session: LiveSession) {
  const idx = liveSessionsStore.findIndex((s) => s.session_id === session.session_id);
  if (idx >= 0) {
    liveSessionsStore[idx] = { ...liveSessionsStore[idx], ...session };
  } else {
    liveSessionsStore.unshift(session);
    if (liveSessionsStore.length > 5000) liveSessionsStore.pop();
  }
}

export function addAlertToStore(alert: LiveAlert) {
  if (!liveAlertsStore.some((a) => a.message === alert.message && a.timestamp === alert.timestamp)) {
    liveAlertsStore.unshift(alert);
    if (liveAlertsStore.length > 10) liveAlertsStore.pop();
  }
}

export function clearStore() {
  liveSessionsStore.length = 0;
  liveAlertsStore.length = 0;
}
