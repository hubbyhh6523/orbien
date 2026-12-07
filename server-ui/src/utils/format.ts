export function formatFileSize(bytes: number | null | undefined): string {
    const n = Number(bytes ?? 0)
    if (!Number.isFinite(n) || n <= 0) return '0 B'
    const units = ['B', 'KB', 'MB', 'GB', 'TB']
    let v = n
    let i = 0
    while (v >= 1024 && i < units.length - 1) {
        v /= 1024
        i += 1
    }
    const digits = i === 0 ? 0 : v < 10 ? 2 : v < 100 ? 1 : 0
    return `${v.toFixed(digits)} ${units[i]}`
}

/** Live rate in bytes/second, derived from two polls of a cumulative counter. */
export interface LiveRate {
    inRate: number
    outRate: number
}

// #5, slice 3: the rate is (new - old) / elapsed; a counter that went down
// (e.g. the server restarted and its counters reset to zero) clamps to zero
// instead of showing a negative rate.
export function computeLiveRate(
    prevIn: number,
    prevOut: number,
    nextIn: number,
    nextOut: number,
    elapsedMs: number,
): LiveRate {
    if (!Number.isFinite(elapsedMs) || elapsedMs <= 0) return {inRate: 0, outRate: 0}
    const secs = elapsedMs / 1000
    return {
        inRate: Math.max(0, (nextIn - prevIn) / secs),
        outRate: Math.max(0, (nextOut - prevOut) / secs),
    }
}

export function formatRate(bytesPerSec: number | null | undefined): string {
    return `${formatFileSize(bytesPerSec)}/s`
}

export function isUnsetPort(value: number | null | undefined): boolean {
    return value == null || value === 0
}

export function isUnsetText(value: string | null | undefined): boolean {
    return value == null || value.trim() === ''
}

export function formatPort(value: number | null | undefined): string | null {
    if (isUnsetPort(value)) return null
    return String(value)
}

export function formatText(value: string | null | undefined): string | null {
    if (isUnsetText(value)) return null
    return value!.trim()
}

export function isHttpTunnelType(type?: string | null): boolean {
    const t = (type || '').toLowerCase()
    return t === 'http' || t === 'https'
}

// #6: http/https tunnels share a port by domain; tcpmux tunnels share
// a port by the prefix protocol. All three get the shared-port badge.
export function isSharedPortTunnelType(type?: string | null): boolean {
    const t = (type || '').toLowerCase()
    return isHttpTunnelType(t) || t === 'tcpmux'
}

export function formatTunnelEndpoint(
    type?: string | null,
    remoteAddr?: string | null,
): string {
    const raw = (remoteAddr || '').trim()
    if (!raw) return '—'
    if (isHttpTunnelType(type)) return raw
    return raw.replace(/^:/, '') || '—'
}
