import { OFFICIAL_SITE_HTML } from "./site";

export interface Env {
  ROOMS: DurableObjectNamespace;
}

interface CounterBucket {
  attempts: number;
  success: number;
  total_ms: number;
}

interface TelemetryRecentItem {
  ts: number;
  success: boolean;
  nat_pair: string;
  platform_pair: string;
  strategy: string;
  duration_ms: number;
  version: string;
}

interface GlobalTelemetryStats {
  total_attempts: number;
  total_success: number;
  total_success_ms: number;
  by_strategy: Record<string, CounterBucket>;
  by_nat_pair: Record<string, CounterBucket>;
  by_platform: Record<string, CounterBucket>;
  by_version: Record<string, CounterBucket>;
  daily: Record<string, CounterBucket>;
  recent: TelemetryRecentItem[];
}

const CORS_HEADERS: Record<string, string> = {
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "GET, POST, OPTIONS",
  "access-control-allow-headers": "content-type",
};

interface PeerAttachment {
  peerId: string;
  role: "initiator" | "responder";
  virtualIp: string;
  joinedAt: number;
  lastSeen: number;
  noP2pForward?: boolean;
  deviceName?: string;
  /** 0=Cone+IPv6, 1=Cone, 2=SeqNAT4, 3=PBA-NAT4, 4=RandomNAT4, 5=Unknown */
  natTier?: number;
  hasIpv6?: boolean;
}

interface PendingPunch {
  pairKey: string;
  a: string;
  b: string;
  createdAt: number;
}

interface ActivePunch {
  pairKey: string;
  a: string;
  b: string;
  grantedAt: number;
}

interface RoomConfig {
  no_p2p_forward_all: boolean;
  max_mesh_hops: number;
  preset: string;
  updated_by: string;
  updated_at: number;
}

const MAX_PEERS_PER_ROOM = 64;
const SUBNET_PREFIX = "10.66.0.";
// Strictly evict dead/abruptly-closed peers if no message/keepalive received for 12 seconds
// (clients send keepalive every 5 seconds).
const PEER_STALE_TIMEOUT_MS = 12_000;
// N4P1 magic bytes + FrameType::IpPacket (0x50)
const MAGIC_0 = 0x4e; // 'N'
const MAGIC_1 = 0x34; // '4'
const MAGIC_2 = 0x50; // 'P'
const MAGIC_3 = 0x31; // '1'
const FRAME_IP_PACKET = 0x50;
const FRAME_MESH_IP = 0x51;
const FRAME_HEADER_LEN = 13;

/**
 * Cloudflare Worker entry point:
 * - GET /health -> 200 OK
 * - GET /ws?room=<room_id>&peer=<peer_id>&ip=<optional_10.66.0.x> -> Multi-peer Mesh Durable Object
 *
 * Text frames: JSON signaling (targeted via optional `to` field, or broadcast).
 * Binary frames:
 *   - If N4P1 IpPacket (0x50): routed strictly by IPv4 destination header (bytes 13+16..13+20)
 *     or broadcast for 10.66.0.255 / multicast.
 *   - Otherwise (legacy 2-peer Chat/Tcp/Udp relay): forwarded to all other peers in room.
 */
export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    if (request.method === "OPTIONS" && url.pathname.startsWith("/api/")) {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    if (url.pathname === "/") {
      return new Response(OFFICIAL_SITE_HTML, {
        headers: {
          "content-type": "text/html; charset=utf-8",
          "cache-control": "public, max-age=60",
        },
      });
    }

    if (url.pathname === "/api/stats" || url.pathname === "/api/telemetry") {
      const id = env.ROOMS.idFromName("__global_telemetry_v1__");
      const stub = env.ROOMS.get(id);
      return stub.fetch(request);
    }

    if (url.pathname === "/health") {
      return new Response(
        JSON.stringify({
          service: "nat4punch-signal",
          version: "0.3.0-mesh-telemetry",
          status: "ok",
          max_peers_per_room: MAX_PEERS_PER_ROOM,
          subnet: "10.66.0.0/24",
          usage: "Connect via WebSocket: wss://<host>/ws?room=<room_id>",
        }),
        { headers: { "content-type": "application/json", ...CORS_HEADERS } }
      );
    }

    if (url.pathname === "/ws") {
      const upgradeHeader = request.headers.get("Upgrade");
      if (!upgradeHeader || upgradeHeader.toLowerCase() !== "websocket") {
        return new Response("Expected WebSocket upgrade", { status: 426 });
      }

      const room = url.searchParams.get("room")?.trim();
      if (!room || room.length > 64) {
        return new Response("Missing or invalid 'room' query parameter", { status: 400 });
      }
      const pass = url.searchParams.get("pass") ?? "";
      // Derive isolated Durable Object key from SHA-256(room + "::" + pass)
      const rawKey = new TextEncoder().encode(`${room}::${pass}`);
      const hashBuf = await crypto.subtle.digest("SHA-256", rawKey);
      const roomKey = Array.from(new Uint8Array(hashBuf))
        .map((b) => b.toString(16).padStart(2, "0"))
        .join("");

      const id = env.ROOMS.idFromName(roomKey);
      const stub = env.ROOMS.get(id);
      return stub.fetch(request);
    }

    return new Response("Not Found", { status: 404 });
  },
};

export class PunchRoom implements DurableObject {
  private state: DurableObjectState;
  /** Latest Link-State `direct_neighbors` JSON per peerId for instant 5-hop Mesh bootstrap. */
  private neighborCache: Map<string, string> = new Map();
  /** Signaling-coordinated priority punch queue (prevents newly joined peer from being bombarded). */
  private pendingPunches: Map<string, PendingPunch> = new Map();
  private activePunches: Map<string, ActivePunch> = new Map();

  constructor(state: DurableObjectState) {
    this.state = state;
  }

  private pairKey(a: string, b: string): string {
    return a < b ? `${a}::${b}` : `${b}::${a}`;
  }

  /**
   * Strict environment priority (lower score = higher priority):
   * 1. Dual IPv6 (-100)
   * 2. Cone (relay-capable, noP2pForward=false) -> 10..15
   * 3. Cone (noP2pForward=true) -> 20..25
   * 4. Sequential NAT4 -> 30..35
   * 5. PBA NAT4 -> 40..45
   * 6. Dual Random NAT4 -> 50..55
   */
  private computePairPriority(attA: PeerAttachment, attB: PeerAttachment): number {
    if (attA.hasIpv6 && attB.hasIpv6) {
      const relayPenalty = (attA.noP2pForward ? 1 : 0) + (attB.noP2pForward ? 1 : 0);
      return -100 + relayPenalty;
    }
    const tA = Math.max(1, attA.natTier ?? 5);
    const tB = Math.max(1, attB.natTier ?? 5);
    const minT = Math.min(tA, tB);
    const maxT = Math.max(tA, tB);
    if (minT === 1) {
      // At least one side is Cone: relay-capable Cone strictly ahead of no-forward Cone
      const coneCanRelay =
        (tA === 1 && !attA.noP2pForward) || (tB === 1 && !attB.noP2pForward);
      return (coneCanRelay ? 10 : 20) + maxT;
    }
    return (minT + 1) * 10 + maxT;
  }

  private broadcastPunchStatus(
    byId: Map<string, { ws: WebSocket; att: PeerAttachment }>
  ): void {
    const activePairs: string[] = [];
    for (const act of this.activePunches.values()) {
      const ipA = byId.get(act.a)?.att.virtualIp ?? act.a;
      const ipB = byId.get(act.b)?.att.virtualIp ?? act.b;
      activePairs.push(`${ipA} ↔ ${ipB}`);
    }
    const msg = JSON.stringify({
      type: "punch_status",
      active_pairs: activePairs,
      waiting_count: this.pendingPunches.size,
    });
    for (const { ws } of byId.values()) {
      try {
        ws.send(msg);
      } catch {}
    }
  }

  private clearPeerFromScheduler(peerId: string): void {
    for (const [k, item] of this.pendingPunches.entries()) {
      if (item.a === peerId || item.b === peerId) this.pendingPunches.delete(k);
    }
    for (const [k, item] of this.activePunches.entries()) {
      if (item.a === peerId || item.b === peerId) this.activePunches.delete(k);
    }
  }

  /**
   * Grant exclusive punch slots to the highest-priority non-overlapping pairs.
   * Guarantees every peer only punches 1 remote peer at a time (zero bombardment!).
   */
  private schedulePunches(): void {
    const now = Date.now();
    const sockets = this.state.getWebSockets();
    const byId = new Map<string, { ws: WebSocket; att: PeerAttachment }>();
    for (const ws of sockets) {
      const att = ws.deserializeAttachment() as PeerAttachment | null;
      if (att) byId.set(att.peerId, { ws, att });
    }

    // Expire stale active grants (>45s) or grants involving disconnected peers
    for (const [k, act] of this.activePunches.entries()) {
      if (now - act.grantedAt > 45_000 || !byId.has(act.a) || !byId.has(act.b)) {
        this.activePunches.delete(k);
      }
    }

    // Clean up pending entries for disconnected peers
    const candidates: Array<{ item: PendingPunch; priority: number }> = [];
    for (const [k, item] of this.pendingPunches.entries()) {
      const pa = byId.get(item.a);
      const pb = byId.get(item.b);
      if (!pa || !pb) {
        this.pendingPunches.delete(k);
        continue;
      }
      if (this.activePunches.has(k)) {
        this.pendingPunches.delete(k);
        continue;
      }
      candidates.push({
        item,
        priority: this.computePairPriority(pa.att, pb.att),
      });
    }

    // Sort by priority ascending (easiest/best hub first), tie-break by FIFO
    candidates.sort((x, y) => x.priority - y.priority || x.item.createdAt - y.item.createdAt);

    const busy = new Set<string>();
    for (const act of this.activePunches.values()) {
      busy.add(act.a);
      busy.add(act.b);
    }

    for (const { item, priority } of candidates) {
      if (busy.has(item.a) || busy.has(item.b)) continue;
      const pa = byId.get(item.a);
      const pb = byId.get(item.b);
      if (!pa || !pb) continue;

      this.pendingPunches.delete(item.pairKey);
      this.activePunches.set(item.pairKey, {
        pairKey: item.pairKey,
        a: item.a,
        b: item.b,
        grantedAt: now,
      });
      busy.add(item.a);
      busy.add(item.b);

      const remaining = this.pendingPunches.size;
      try {
        pa.ws.send(
          JSON.stringify({
            type: "punch_grant",
            peer_id: item.b,
            priority,
            queue_remaining: remaining,
          })
        );
      } catch {}
      try {
        pb.ws.send(
          JSON.stringify({
            type: "punch_grant",
            peer_id: item.a,
            priority,
            queue_remaining: remaining,
          })
        );
      } catch {}
    }

    this.broadcastPunchStatus(byId);
  }

  private buildRoster(
    sockets: WebSocket[]
  ): Array<{
    peer_id: string;
    role: string;
    virtual_ip: string;
    no_p2p_forward: boolean;
    device_name: string;
  }> {
    const byPeer = new Map<
      string,
      {
        peer_id: string;
        role: string;
        virtual_ip: string;
        no_p2p_forward: boolean;
        device_name: string;
        joinedAt: number;
      }
    >();
    for (const ws of sockets) {
      if (ws.readyState !== 1) continue;
      const att = ws.deserializeAttachment() as PeerAttachment | null;
      if (!att) continue;
      const prev = byPeer.get(att.peerId);
      if (!prev || att.joinedAt >= prev.joinedAt) {
        byPeer.set(att.peerId, {
          peer_id: att.peerId,
          role: att.role,
          virtual_ip: att.virtualIp,
          no_p2p_forward: Boolean(att.noP2pForward),
          device_name: att.deviceName ?? "",
          joinedAt: att.joinedAt,
        });
      }
    }
    return Array.from(byPeer.values()).map(({ joinedAt: _j, ...rest }) => rest);
  }

  private async ensurePruneAlarm(): Promise<void> {
    try {
      const openCount = this.state.getWebSockets().filter((s) => s.readyState === 1).length;
      if (openCount > 0) {
        const cur = await this.state.storage.getAlarm();
        if (!cur || cur < Date.now()) {
          await this.state.storage.setAlarm(Date.now() + 6_000);
        }
      }
    } catch {}
  }

  async alarm(): Promise<void> {
    const alive = this.pruneStaleSockets();
    if (alive.length > 0) {
      try {
        await this.state.storage.setAlarm(Date.now() + 6_000);
      } catch {}
    }
  }

  private broadcastRoster(sockets: WebSocket[]): void {
    const msg = JSON.stringify({
      type: "peers_sync",
      peers: this.buildRoster(sockets),
    });
    for (const peer of sockets) {
      try {
        peer.send(msg);
      } catch {
        // Ignore
      }
    }
  }

  /**
   * Close and broadcast `peer_left` + authoritative `peers_sync` for any WebSocket
   * that has missed keepalives for > PEER_STALE_TIMEOUT_MS.
   */
  private pruneStaleSockets(): WebSocket[] {
    const now = Date.now();
    const all = this.state.getWebSockets();
    const alive: WebSocket[] = [];
    const stale: Array<{ ws: WebSocket; info: PeerAttachment | null }> = [];

    for (const ws of all) {
      const att = ws.deserializeAttachment() as PeerAttachment | null;
      const last = att?.lastSeen ?? att?.joinedAt ?? 0;
      if (ws.readyState !== 1 || now - last > PEER_STALE_TIMEOUT_MS) {
        stale.push({ ws, info: att });
      } else {
        alive.push(ws);
      }
    }

    for (const item of stale) {
      try {
        item.ws.close(1001, "heartbeat timeout");
      } catch {
        // Ignore
      }
      if (item.info) {
        this.neighborCache.delete(item.info.peerId);
        this.clearPeerFromScheduler(item.info.peerId);
        const leftMsg = JSON.stringify({
          type: "peer_left",
          peer_id: item.info.peerId,
          virtual_ip: item.info.virtualIp,
        });
        for (const peer of alive) {
          try {
            peer.send(leftMsg);
          } catch {
            // Ignore
          }
        }
      }
    }

    if (stale.length > 0) {
      this.broadcastRoster(alive);
      this.schedulePunches();
    }

    return alive;
  }

  private async allocateVirtualIp(
    existing: WebSocket[],
    peerId: string,
    requestedIp: string | null
  ): Promise<string> {
    const used = new Set<string>();
    for (const ws of existing) {
      const att = ws.deserializeAttachment() as PeerAttachment | null;
      if (att?.virtualIp) used.add(att.virtualIp);
    }

    const leases = (await this.state.storage.get<Record<string, string>>("ip_leases")) ?? {};
    const validIp = (ip: string | null | undefined): ip is string => {
      if (!ip || !ip.startsWith(SUBNET_PREFIX)) return false;
      const last = Number(ip.slice(SUBNET_PREFIX.length));
      return Number.isInteger(last) && last >= 1 && last <= 254;
    };

    let chosen: string | null = null;
    // 1. Honor explicit user-requested IP if valid & not currently used by another online peer
    if (validIp(requestedIp) && !used.has(requestedIp)) {
      chosen = requestedIp;
    }
    // 2. Otherwise honor this device's persisted fixed IP lease in this room
    if (!chosen && validIp(leases[peerId]) && !used.has(leases[peerId])) {
      chosen = leases[peerId];
    }
    // 3. Otherwise pick an IP not used online and not reserved by another device's lease
    if (!chosen) {
      const reservedByOthers = new Set<string>(
        Object.entries(leases)
          .filter(([pid]) => pid !== peerId)
          .map(([, ip]) => ip)
      );
      for (let host = 1; host <= 254; host++) {
        const candidate = `${SUBNET_PREFIX}${host}`;
        if (!used.has(candidate) && !reservedByOthers.has(candidate)) {
          chosen = candidate;
          break;
        }
      }
    }
    // 4. Fallback: reclaim any offline IP if all 254 leases were historically taken
    if (!chosen) {
      for (let host = 1; host <= 254; host++) {
        const candidate = `${SUBNET_PREFIX}${host}`;
        if (!used.has(candidate)) {
          chosen = candidate;
          break;
        }
      }
    }
    const finalIp = chosen ?? `${SUBNET_PREFIX}254`;

    // Persist fixed peerId -> virtualIp mapping
    if (leases[peerId] !== finalIp) {
      leases[peerId] = finalIp;
      await this.state.storage.put("ip_leases", leases);
    }
    return finalIp;
  }

  private emptyTelemetry(): GlobalTelemetryStats {
    return {
      total_attempts: 0,
      total_success: 0,
      total_success_ms: 0,
      by_strategy: {},
      by_nat_pair: {},
      by_platform: {},
      by_version: {},
      daily: {},
      recent: [],
    };
  }

  private bumpBucket(
    map: Record<string, CounterBucket>,
    key: string,
    success: boolean,
    durationMs: number
  ): void {
    const clean = key.slice(0, 64) || "unknown";
    if (!map[clean]) {
      map[clean] = { attempts: 0, success: 0, total_ms: 0 };
    }
    map[clean].attempts += 1;
    if (success) {
      map[clean].success += 1;
      map[clean].total_ms += durationMs;
    }
  }

  private async handleTelemetryRequest(request: Request, url: URL): Promise<Response> {
    if (url.pathname === "/api/stats" && request.method === "GET") {
      const stats =
        (await this.state.storage.get<GlobalTelemetryStats>("telemetry_stats_v1")) ??
        this.emptyTelemetry();
      return new Response(JSON.stringify(stats), {
        headers: {
          "content-type": "application/json; charset=utf-8",
          "cache-control": "no-store",
          ...CORS_HEADERS,
        },
      });
    }

    if (url.pathname === "/api/telemetry" && request.method === "POST") {
      let body: Record<string, unknown>;
      try {
        body = (await request.json()) as Record<string, unknown>;
      } catch {
        return new Response(JSON.stringify({ ok: false, error: "invalid json" }), {
          status: 400,
          headers: { "content-type": "application/json", ...CORS_HEADERS },
        });
      }

      const success = Boolean(body.success);
      const localNat = String(body.local_nat ?? "Unknown").slice(0, 32);
      const remoteNat = String(body.remote_nat ?? "Unknown").slice(0, 32);
      const natPair =
        localNat <= remoteNat ? `${localNat} ↔ ${remoteNat}` : `${remoteNat} ↔ ${localNat}`;
      const localPlatform = String(body.platform ?? "unknown").slice(0, 20);
      const remotePlatform = String(body.remote_platform ?? "unknown").slice(0, 20);
      const platformPair = `${localPlatform} ↔ ${remotePlatform}`;
      const strategy = String(body.strategy ?? (success ? "Direct" : "Failed")).slice(0, 64);
      const version = String(body.version ?? "unknown").slice(0, 24);
      const durationMs = Math.max(0, Math.min(300_000, Number(body.duration_ms ?? 0) || 0));

      const stats =
        (await this.state.storage.get<GlobalTelemetryStats>("telemetry_stats_v1")) ??
        this.emptyTelemetry();

      stats.total_attempts += 1;
      if (success) {
        stats.total_success += 1;
        stats.total_success_ms += durationMs;
        this.bumpBucket(stats.by_strategy, strategy, true, durationMs);
      }
      this.bumpBucket(stats.by_nat_pair, natPair, success, durationMs);
      this.bumpBucket(stats.by_platform, localPlatform, success, durationMs);
      this.bumpBucket(stats.by_version, version, success, durationMs);

      const dayKey = new Date().toISOString().slice(0, 10);
      this.bumpBucket(stats.daily, dayKey, success, durationMs);
      const dayKeys = Object.keys(stats.daily).sort();
      if (dayKeys.length > 60) {
        for (const oldKey of dayKeys.slice(0, dayKeys.length - 60)) {
          delete stats.daily[oldKey];
        }
      }

      stats.recent.unshift({
        ts: Date.now(),
        success,
        nat_pair: natPair,
        platform_pair: platformPair,
        strategy,
        duration_ms: durationMs,
        version,
      });
      if (stats.recent.length > 30) {
        stats.recent.length = 30;
      }

      await this.state.storage.put("telemetry_stats_v1", stats);
      return new Response(JSON.stringify({ ok: true }), {
        headers: { "content-type": "application/json", ...CORS_HEADERS },
      });
    }

    return new Response("Method Not Allowed", { status: 405, headers: CORS_HEADERS });
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === "/api/stats" || url.pathname === "/api/telemetry") {
      return this.handleTelemetryRequest(request, url);
    }
    const peerId = url.searchParams.get("peer") || crypto.randomUUID().slice(0, 8);
    const requestedIp = url.searchParams.get("ip");

    let existingSockets = this.pruneStaleSockets();

    // Evict any previous stale socket belonging to the exact same fixed device peerId
    const keptSockets: WebSocket[] = [];
    for (const ws of existingSockets) {
      const att = ws.deserializeAttachment() as PeerAttachment | null;
      if (att?.peerId === peerId) {
        try {
          ws.close(1000, "replaced by reconnect");
        } catch {
          // Ignore
        }
      } else {
        keptSockets.push(ws);
      }
    }
    existingSockets = keptSockets;

    if (existingSockets.length >= MAX_PEERS_PER_ROOM) {
      return new Response(`Room is full (max ${MAX_PEERS_PER_ROOM} peers)`, { status: 409 });
    }

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);

    const role: "initiator" | "responder" =
      existingSockets.length === 0 ? "initiator" : "responder";
    const virtualIp = await this.allocateVirtualIp(existingSockets, peerId, requestedIp);
    const savedNames =
      (await this.state.storage.get<Record<string, string>>("device_names")) ?? {};
    const deviceName = savedNames[peerId] ?? "";

    const now = Date.now();
    const attachment: PeerAttachment = {
      peerId,
      role,
      virtualIp,
      joinedAt: now,
      lastSeen: now,
      noP2pForward: false,
      deviceName,
    };

    const existingPeers = this.buildRoster(existingSockets);

    this.state.acceptWebSocket(server);
    server.serializeAttachment(attachment);
    await this.ensurePruneAlarm();

    // Send Welcome with assigned virtual_ip and current peer roster
    server.send(
      JSON.stringify({
        type: "welcome",
        peer_id: peerId,
        role,
        virtual_ip: virtualIp,
        peers_in_room: existingSockets.length + 1,
        peers: existingPeers,
      })
    );

    // Notify all existing peers that a new peer joined, and notify the new peer about existing ones
    for (const other of existingSockets) {
      const otherInfo = other.deserializeAttachment() as PeerAttachment | null;
      try {
        other.send(
          JSON.stringify({
            type: "peer_joined",
            peer_id: peerId,
            role,
            virtual_ip: virtualIp,
          })
        );
      } catch {
        // Ignore stale socket
      }
      if (otherInfo) {
        try {
          server.send(
            JSON.stringify({
              type: "peer_joined",
              peer_id: otherInfo.peerId,
              role: otherInfo.role,
              virtual_ip: otherInfo.virtualIp,
            })
          );
        } catch {
          // Ignore
        }
      }
    }

    // Push persisted room-wide configuration (if any) immediately to the newly joined peer
    const savedRoomCfg = await this.state.storage.get<RoomConfig>("room_config");
    if (savedRoomCfg) {
      try {
        server.send(
          JSON.stringify({
            type: "room_config",
            no_p2p_forward_all: Boolean(savedRoomCfg.no_p2p_forward_all),
            max_mesh_hops: savedRoomCfg.max_mesh_hops ?? 5,
            preset: savedRoomCfg.preset ?? "",
            updated_by: savedRoomCfg.updated_by ?? "",
          })
        );
      } catch {
        // Ignore
      }
    }

    // Push cached 5-hop Link-State neighbor maps immediately to the newly joined peer
    for (const [pid, cachedMsg] of this.neighborCache.entries()) {
      if (pid === peerId) continue;
      if (existingSockets.some((s) => (s.deserializeAttachment() as PeerAttachment | null)?.peerId === pid)) {
        try {
          server.send(cachedMsg);
        } catch {
          // Ignore
        }
      } else {
        this.neighborCache.delete(pid);
      }
    }

    return new Response(null, { status: 101, webSocket: client });
  }

  async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
    const sender = ws.deserializeAttachment() as PeerAttachment | null;
    if (sender) {
      sender.lastSeen = Date.now();
      ws.serializeAttachment(sender);
    }
    const sockets = this.state.getWebSockets();

    if (typeof message === "string") {
      // Check if JSON signaling message is an app-level keepalive or specifies a target `to` peer_id
      let targetPeerId: string | null = null;
      let outText = message;
      try {
        const parsed = JSON.parse(message);
        if (parsed && typeof parsed === "object") {
          if (parsed.type === "keepalive") {
            try {
              ws.send(JSON.stringify({ type: "keepalive_ack" }));
            } catch {
              try { ws.close(1011, "stale"); } catch {}
            }
            // Opportunistically evict any dead peers that stopped sending keepalives
            this.pruneStaleSockets();
            return;
          }
          if (parsed.type === "sync_peers") {
            const alive = this.pruneStaleSockets();
            try {
              ws.send(
                JSON.stringify({
                  type: "peers_sync",
                  peers: this.buildRoster(alive),
                })
              );
            } catch {
              try { ws.close(1011, "stale"); } catch {}
            }
            return;
          }
          if (parsed.type === "peer_nat_info" && sender) {
            const rawTier = Number(parsed.nat_tier ?? 5);
            sender.natTier = Number.isFinite(rawTier) ? Math.max(0, Math.min(5, Math.round(rawTier))) : 5;
            sender.hasIpv6 = Boolean(parsed.has_ipv6);
            if (typeof parsed.no_p2p_forward === "boolean") {
              sender.noP2pForward = parsed.no_p2p_forward;
            }
            ws.serializeAttachment(sender);
            this.schedulePunches();
            return;
          }
          if (parsed.type === "punch_request" && sender && typeof parsed.target === "string" && parsed.target.length > 0) {
            if (parsed.target !== sender.peerId) {
              const pk = this.pairKey(sender.peerId, parsed.target);
              if (!this.activePunches.has(pk) && !this.pendingPunches.has(pk)) {
                this.pendingPunches.set(pk, {
                  pairKey: pk,
                  a: sender.peerId < parsed.target ? sender.peerId : parsed.target,
                  b: sender.peerId < parsed.target ? parsed.target : sender.peerId,
                  createdAt: Date.now(),
                });
              }
              this.schedulePunches();
            }
            return;
          }
          if (parsed.type === "punch_done" && sender && typeof parsed.peer_id === "string" && parsed.peer_id.length > 0) {
            const pk = this.pairKey(sender.peerId, parsed.peer_id);
            this.activePunches.delete(pk);
            this.pendingPunches.delete(pk);
            this.schedulePunches();
            return;
          }
          if (parsed.type === "rename_peer" && sender && typeof parsed.target_peer_id === "string") {
            const targetId = parsed.target_peer_id.trim();
            const cleanName = typeof parsed.name === "string" ? parsed.name.trim().slice(0, 32) : "";
            if (targetId.length > 0) {
              const names =
                (await this.state.storage.get<Record<string, string>>("device_names")) ?? {};
              if (cleanName.length > 0) {
                names[targetId] = cleanName;
              } else {
                delete names[targetId];
              }
              await this.state.storage.put("device_names", names);

              for (const sock of sockets) {
                if (sock.readyState !== 1) continue;
                const att = sock.deserializeAttachment() as PeerAttachment | null;
                if (att && att.peerId === targetId) {
                  att.deviceName = cleanName;
                  sock.serializeAttachment(att);
                }
              }

              const renameMsg = JSON.stringify({
                type: "rename_peer",
                target_peer_id: targetId,
                name: cleanName,
                from: sender.peerId,
              });
              for (const peer of sockets) {
                if (peer.readyState !== 1) continue;
                try {
                  peer.send(renameMsg);
                } catch {}
              }
              this.broadcastRoster(sockets);
            }
            return;
          }
          if (parsed.type === "peer_config" && sender) {
            sender.noP2pForward = Boolean(parsed.no_p2p_forward);
            ws.serializeAttachment(sender);
            if (sender.noP2pForward) {
              this.neighborCache.delete(sender.peerId);
            }
            const cfgBroadcast = JSON.stringify({
              type: "peer_config",
              virtual_ip: sender.virtualIp,
              no_p2p_forward: sender.noP2pForward,
              from: sender.peerId,
            });
            for (const peer of sockets) {
              if (peer === ws) continue;
              try {
                peer.send(cfgBroadcast);
              } catch {
                try { peer.close(1011, "stale"); } catch {}
              }
            }
            this.broadcastRoster(sockets);
            return;
          }
          if (parsed.type === "room_config") {
            const rawHops = Number(parsed.max_mesh_hops ?? 5);
            const hops = Number.isFinite(rawHops) ? Math.max(1, Math.min(5, Math.round(rawHops))) : 5;
            const roomCfg: RoomConfig = {
              no_p2p_forward_all: Boolean(parsed.no_p2p_forward_all),
              max_mesh_hops: hops,
              preset: typeof parsed.preset === "string" ? parsed.preset.slice(0, 32) : "",
              updated_by: sender?.peerId ?? "",
              updated_at: Date.now(),
            };
            await this.state.storage.put("room_config", roomCfg);
            if (roomCfg.no_p2p_forward_all) {
              this.neighborCache.clear();
            }
            const pushMsg = JSON.stringify({
              type: "room_config",
              no_p2p_forward_all: roomCfg.no_p2p_forward_all,
              max_mesh_hops: roomCfg.max_mesh_hops,
              preset: roomCfg.preset,
              updated_by: roomCfg.updated_by,
            });
            for (const peer of sockets) {
              try {
                peer.send(pushMsg);
              } catch {
                try { peer.close(1011, "stale"); } catch {}
              }
            }
            return;
          }
          if (typeof parsed.to === "string" && parsed.to.length > 0) {
            targetPeerId = parsed.to;
          }
          if (sender?.peerId && !parsed.from) {
            parsed.from = sender.peerId;
            outText = JSON.stringify(parsed);
          }
          if (parsed.type === "direct_neighbors" && sender?.peerId) {
            this.neighborCache.set(sender.peerId, outText);
          }
        }
      } catch {
        // Forward raw string if not JSON
      }

      for (const peer of sockets) {
        if (peer === ws) continue;
        if (targetPeerId) {
          const info = peer.deserializeAttachment() as PeerAttachment | null;
          if (info?.peerId !== targetPeerId) continue;
        }
        try {
          peer.send(outText);
        } catch {
          try { peer.close(1011, "stale"); } catch {}
        }
      }
      return;
    }

    // Binary frame relay: route N4P1 IpPacket by IPv4 destination header (bytes 13+16..13+20)
    const bytes = new Uint8Array(message);
    if (
      bytes.length >= FRAME_HEADER_LEN + 20 &&
      bytes[0] === MAGIC_0 &&
      bytes[1] === MAGIC_1 &&
      bytes[2] === MAGIC_2 &&
      bytes[3] === MAGIC_3 &&
      (bytes[4] === FRAME_IP_PACKET || bytes[4] === FRAME_MESH_IP)
    ) {
      const ipOffset = bytes[4] === FRAME_MESH_IP ? FRAME_HEADER_LEN + 1 : FRAME_HEADER_LEN;
      if (bytes.length >= ipOffset + 20 && (bytes[ipOffset] >> 4) === 4) {
        const d0 = bytes[ipOffset + 16];
        const d1 = bytes[ipOffset + 17];
        const d2 = bytes[ipOffset + 18];
        const d3 = bytes[ipOffset + 19];
        const dstIp = `${d0}.${d1}.${d2}.${d3}`;
        const isBroadcastOrMulticast = d3 === 255 || (d0 >= 224 && d0 <= 239);

        for (const peer of sockets) {
          if (peer === ws) continue;
          if (!isBroadcastOrMulticast) {
            const info = peer.deserializeAttachment() as PeerAttachment | null;
            if (info?.virtualIp !== dstIp) continue;
          }
          try {
            peer.send(message);
          } catch {
            // Ignore
          }
        }
        return;
      }
    }

    // Fallback for non-IP binary frames (legacy 2-peer bench/tcp/udp relay)
    for (const peer of sockets) {
      if (peer !== ws) {
        try {
          peer.send(message);
        } catch {
          // Ignore
        }
      }
    }
  }

  private handleSocketDisconnect(ws: WebSocket): void {
    const info = ws.deserializeAttachment() as PeerAttachment | null;
    const sockets = this.state
      .getWebSockets()
      .filter((p) => p !== ws && p.readyState === 1);
    // Avoid broadcasting peer_left if another newer socket with the exact same peerId already replaced it
    const replaced =
      info?.peerId != null &&
      sockets.some((p) => {
        const a = p.deserializeAttachment() as PeerAttachment | null;
        return a?.peerId === info.peerId;
      });
    if (!replaced && info?.peerId) {
      this.neighborCache.delete(info.peerId);
      this.clearPeerFromScheduler(info.peerId);
      const leftMsg = JSON.stringify({
        type: "peer_left",
        peer_id: info.peerId,
        virtual_ip: info.virtualIp ?? "",
      });
      for (const peer of sockets) {
        try {
          peer.send(leftMsg);
        } catch {
          // Ignore
        }
      }
    }
    this.broadcastRoster(sockets);
    this.schedulePunches();
  }

  async webSocketClose(ws: WebSocket): Promise<void> {
    this.handleSocketDisconnect(ws);
  }

  async webSocketError(ws: WebSocket): Promise<void> {
    try {
      ws.close(1011, "WebSocket error");
    } catch {
      // Ignore
    }
    this.handleSocketDisconnect(ws);
  }
}
