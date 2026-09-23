export const liveSessionsStore: any[] = [];
export const liveAlertsStore: any[] = [];

export function addSessionToStore(session: any) {
  const idx = liveSessionsStore.findIndex((s) => s.session_id === session.session_id);
  if (idx >= 0) {
    liveSessionsStore[idx] = { ...liveSessionsStore[idx], ...session };
  } else {
    liveSessionsStore.unshift(session);
    if (liveSessionsStore.length > 5000) liveSessionsStore.pop();
  }
}

export function addAlertToStore(alert: any) {
  if (!liveAlertsStore.some((a) => a.message === alert.message && a.timestamp === alert.timestamp)) {
    liveAlertsStore.unshift(alert);
    if (liveAlertsStore.length > 10) liveAlertsStore.pop();
  }
}

export function clearStore() {
  liveSessionsStore.length = 0;
  liveAlertsStore.length = 0;
}
