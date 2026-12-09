export interface ApiResponse<T> {
    code: number
    msg: string
    data: T
}

export interface Page<T> {
    total: number
    page: number
    pageSize: number
    items: T[]
}

export interface SystemInfo {
    version: string
    config: SystemConfig
    status: SystemStatus
    /** #8: read-only auth summary + caller role; never carries secrets. */
    auth: AuthSummary
}

export interface AuthSummary {
    methods: string[]
    /** Caller's role; null under disableAuth (treated as admin). */
    role: 'admin' | 'viewer' | null
    oidcIssuer: string | null
    oidcAllowedDomains: string[]
    oidcRoleMap: Record<string, string>
    oidcDefaultRole: string | null
    oidcAllowedSubjectCount: number
    oidcSessionTtlSecs: number | null
}

export interface SystemConfig {
    listen: string
    quicPort: number
    kcpPort: number
    httpGwPort: number
    httpsGwPort: number
    rootDomain: string
    tcpMux: boolean
    tlsForce: boolean
    maxConnPool: number
    heartbeatTimeout: number
}

export interface SystemStatus {
    clientCounts: number
    totalClientCounts: number
    tunnelTypeCount: Record<string, number>
    activeConnections: number
    totalTrafficIn: number
    totalTrafficOut: number
}

/** Known values: 'online' | 'offline'. The union with `string & {}` keeps
 *  the type open for future server additions while surfacing completions. */
export type PresenceStatus = 'online' | 'offline' | (string & {})

export interface ClientInfo {
    sessionId: string
    user: string
    hostname: string
    os: string
    arch: string
    clientIP: string
    version: string
    tunnelCount: number
    activeConnections: number
    connectedSecs: number
    status: PresenceStatus
    /** #4, slice 2: total reconnects ever recorded for this client.
        Absent from an old server; treat as 0. */
    reconnectCount?: number
    /** #7 slice 4: P2P visitors this client last reported.
        Absent from an old server; treat as []. */
    p2pVisitors?: P2pVisitorInfo[]
    totalTrafficIn?: number
    totalTrafficOut?: number
}

/** #4, slice 2: one reconnect event, as returned by
 *  `GET /api/v1/clients/:id/reconnects` (newest first). */
export type ReconnectReason = 'replaced' | 'heartbeat_timeout' | 'kicked' | 'closed_by_client'

export interface ReconnectEvent {
    /** RFC 3339 (UTC) timestamp when the previous connection ended. */
    at: string
    reason: ReconnectReason
    /** How long the previous connection lasted, in seconds. */
    prevDurationSecs: number
    /** The client's own reconnect attempt count from its `Login`. */
    attempt: number
}

export type HealthState = 'healthy' | 'unhealthy' | 'unknown' | 'offline'

/** #7 slice 4: P2P visitor negotiation state. */
export type P2pVisitorState = 'negotiating' | 'direct' | 'relay' | 'failed'

export interface P2pVisitorInfo {
    name: string
    tunnelName: string
    peerSessionId: string
    state: P2pVisitorState | (string & {})
    /** Direct-channel RTT in ms; absent unless direct + measured. */
    rttMs?: number
    /** Seconds since the server received this report. */
    reportedSecsAgo: number
}

export interface TunnelInfo {
    name: string
    type: string
    remoteAddr: string
    localAddr: string
    sessionId: string
    status: PresenceStatus
    /** #10: `config` (from the client's config file) or `pushed`
        (registered through the push API). Absent from an old server. */
    origin?: 'config' | 'pushed' | (string & {})
    /** #4: backend health as last reported by the owning client.
        Absent from an old server; treat as `unknown`. */
    health?: HealthState
    todayTrafficIn: number
    todayTrafficOut: number
    /** #5, slice 1: cumulative bytes for this tunnel since process start.
        Absent from an old server; treat as 0. */
    totalTrafficIn?: number
    /** #5, slice 1: cumulative bytes for this tunnel since process start.
        Absent from an old server; treat as 0. */
    totalTrafficOut?: number
    /** #5, slice 1: cumulative accepted connections since process start.
        Absent from an old server; treat as 0. */
    connectionsTotal?: number
    activeConnections: number
    lastStartTime?: string
    historyConns?: number
}

export interface TunnelTrafficPoint {
    date: string
    trafficIn: number
    trafficOut: number
}

export interface TunnelTrafficResp {
    name: string
    unit: 'bytes' | string
    granularity: 'day' | string
    history: TunnelTrafficPoint[]
}

export interface TokenMetricItem {
    token: string
    activeConns: number
    allowedTunnels: string[]
    allowedProtocols: string[]
    allowedRemotePorts: number[]
}

export interface TokenMetricsResp {
    tokens: TokenMetricItem[]
}

/** A single active connection through a tunnel. */
export interface ConnectionInfo {
    /** Unique connection identifier (may be a number or opaque string). */
    id: string | number
    /** Remote visitor address, e.g. "1.2.3.4:54321". */
    remoteAddr: string
    /** Local target address, e.g. "127.0.0.1:3000". */
    localAddr?: string
    /** ISO-8601 timestamp when the connection was established. */
    connectedAt?: string
    /** Bytes received from the visitor side. */
    trafficIn?: number
    /** Bytes sent to the visitor side. */
    trafficOut?: number
    /** Connection status, typically 'active'. */
    status?: string
}

/**
 * Response from `POST /api/v1/config/reload`.
 * `changed` lists top-level config keys that differed from the previous load.
 * An empty array means the file was re-read successfully with no observable changes.
 * `changed` is the union of `applied` and `requiresRestart` (deprecated — prefer those).
 * `applied` took effect without a restart; `requiresRestart` needs a process restart.
 */
export interface ConfigReloadResp {
    changed: string[]
    applied: string[]
    requiresRestart: string[]
}

/**
 * Response from `GET /api/v1/system/health`.
 * Used by the Settings page health card and any external health polling.
 */
export interface HealthInfo {
    status: 'ok' | string
    uptimeSecs: number
    version: string
    onlineClients: number
    activeConnections: number
}
