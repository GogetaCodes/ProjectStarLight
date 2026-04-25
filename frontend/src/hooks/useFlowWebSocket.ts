/**
 * REM-004 — Live flow WebSocket hook.
 *
 * Connects to ``/api/v1/ws/flows`` (proxied by nginx, same-origin) and
 * exposes the live stream of scored flows produced by the backend
 * inference worker.
 *
 *  * Auto-reconnect with bounded exponential backoff (1s -> 30s).
 *  * Bounded buffer (defaults to 200 most-recent flows) so an
 *    always-on tab never grows the heap.
 *  * Dev mode (Vite ``npm run dev`` on :5173): falls back to talking
 *    directly to ``ws://localhost:8000/api/v1/ws/flows`` since vite's
 *    own dev server doesn't proxy WebSockets out of the box.
 */
import React, { useEffect, useRef, useState, useCallback } from 'react';

export interface LiveFlow {
  entry_id?: string;
  ts?: string;
  src_ip?: string;
  dst_ip?: string;
  src_port?: number;
  dst_port?: number;
  protocol?: string;
  threat_score: number;
  classification: string;
  confidence: number;
  recommended_action?: string;
  response_action?: string;
  response_severity?: string;
  response_reason?: string;
  response_source?: string;
  enforcement_mode?: string;
  enforcement_enforced?: boolean;
  enforcement_success?: boolean;
}

interface UseFlowWebSocketOptions {
  url?: string;
  bufferSize?: number;
}

function defaultUrl(): string {
  // Same-origin: prefer the nginx-proxied path so CSP connect-src 'self'
  // covers it. Vite dev server (port 3000 or 5173) needs to talk to
  // backend:8000 directly because the dev server has no proxy by default.
  if (typeof window === 'undefined') return '';
  const isViteDev = window.location.port === '3000' || window.location.port === '5173';
  const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  if (isViteDev) {
    return `${proto}//${window.location.hostname}:8000/api/v1/ws/flows`;
  }
  return `${proto}//${window.location.host}/api/v1/ws/flows`;
}

export function useFlowWebSocket(options: UseFlowWebSocketOptions = {}) {
  const { url = defaultUrl(), bufferSize = 200 } = options;

  const [flows, setFlows] = useState<LiveFlow[]>([]);
  const [isConnected, setIsConnected] = useState(false);
  const [lastError, setLastError] = useState<string | null>(null);

  const wsRef = useRef<WebSocket | null>(null);
  const reconnectTimerRef = useRef<number | null>(null);
  const backoffRef = useRef<number>(1000);
  const closedByUserRef = useRef<boolean>(false);

  const clearReconnect = () => {
    if (reconnectTimerRef.current !== null) {
      window.clearTimeout(reconnectTimerRef.current);
      reconnectTimerRef.current = null;
    }
  };

  const connect = useCallback(() => {
    clearReconnect();

    let ws: WebSocket;
    try {
      ws = new WebSocket(url);
    } catch (err) {
      setLastError(String(err));
      reconnectTimerRef.current = window.setTimeout(connect, backoffRef.current);
      backoffRef.current = Math.min(backoffRef.current * 2, 30000);
      return;
    }
    wsRef.current = ws;

    ws.onopen = () => {
      setIsConnected(true);
      setLastError(null);
      backoffRef.current = 1000;
    };

    ws.onmessage = (event) => {
      let msg: any;
      try {
        msg = JSON.parse(event.data);
      } catch {
        return;
      }
      if (!msg || typeof msg !== 'object') return;

      if (msg.type === 'flow' && msg.data) {
        const flow: LiveFlow = msg.data;
        setFlows((prev: LiveFlow[]) => {
          const next = [flow, ...prev];
          return next.length > bufferSize ? next.slice(0, bufferSize) : next;
        });
      }
      // ping / hello / error messages ignored on purpose.
    };

    ws.onerror = () => {
      setLastError('websocket_error');
    };

    ws.onclose = () => {
      setIsConnected(false);
      wsRef.current = null;
      if (closedByUserRef.current) return;
      reconnectTimerRef.current = window.setTimeout(connect, backoffRef.current);
      backoffRef.current = Math.min(backoffRef.current * 2, 30000);
    };
  }, [url, bufferSize]);

  useEffect(() => {
    closedByUserRef.current = false;
    connect();
    return () => {
      closedByUserRef.current = true;
      clearReconnect();
      if (wsRef.current) {
        try {
          wsRef.current.close();
        } catch {
          /* ignore */
        }
        wsRef.current = null;
      }
    };
  }, [connect]);

  const clear = useCallback(() => setFlows([]), []);

  return { flows, isConnected, lastError, clear };
}
