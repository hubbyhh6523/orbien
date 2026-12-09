<script setup lang="ts">
import {computed, ref, watch} from 'vue'
import {useRouter} from 'vue-router'
import PaginationBar from '@/components/PaginationBar.vue'
import TrafficIO from '@/components/TrafficIO.vue'
import AppIcon from '@/components/AppIcon.vue'
import EmptyState from '@/components/EmptyState.vue'
import HealthDot from '@/components/HealthDot.vue'
import StatusBadge from '@/components/StatusBadge.vue'
import {useDashboardStore} from '@/stores/dashboard'
import {useAuthStore} from '@/stores/auth'
import {useLocale} from '@/composables/useLocale'
import {usePresence} from '@/composables/usePresence'
import {useToast} from '@/composables/useToast'
import {formatTunnelEndpoint, isHttpTunnelType, isSharedPortTunnelType} from '@/utils/format'
import {kickProxy} from '@/api'

type ProtocolFilter = 'all' | 'tcp' | 'udp' | 'http' | 'https' | 'socks5' | 'tcpmux'

const PROTOCOLS: ProtocolFilter[] = ['all', 'tcp', 'udp', 'http', 'https', 'socks5', 'tcpmux']

const store = useDashboardStore()
const auth = useAuthStore()
const {t} = useLocale()
const {isOnline, statusLabel} = usePresence()
const router = useRouter()
const {show: showToast} = useToast()

const page = ref(1)
const pageSize = ref(10)
const protocol = ref<ProtocolFilter>('all')
const searchQuery = ref('')
const deleting = ref<string | null>(null)

const filtered = computed(() => {
  let list = store.tunnels
  if (protocol.value !== 'all') {
    list = list.filter((p) => (p.type || '').toLowerCase() === protocol.value)
  }
  const q = searchQuery.value.trim().toLowerCase()
  if (q) {
    list = list.filter((p) => {
      const name = (p.name || '').toLowerCase()
      const endpoint = (p.remoteAddr || '').toLowerCase()
      const local = (p.localAddr || '').toLowerCase()
      return name.includes(q) || endpoint.includes(q) || local.includes(q)
    })
  }
  return list
})

const total = computed(() => filtered.value.length)

const pageItems = computed(() => {
  const start = (page.value - 1) * pageSize.value
  return filtered.value.slice(start, start + pageSize.value)
})

const typeCounts = computed(() => {
  const counts: Record<ProtocolFilter, number> = {
    all: store.tunnels.length,
    tcp: 0,
    udp: 0,
    http: 0,
    https: 0,
    socks5: 0,
    tcpmux: 0,
  }
  for (const tunnel of store.tunnels) {
    const ty = (tunnel.type || '').toLowerCase() as ProtocolFilter
    if (ty in counts && ty !== 'all') counts[ty] += 1
  }
  return counts
})

watch([total, pageSize, protocol], () => {
  const maxPage = Math.max(1, Math.ceil(total.value / Math.max(pageSize.value, 1)))
  if (page.value > maxPage) page.value = maxPage
})

watch(protocol, () => {
  page.value = 1
})

watch(searchQuery, () => {
  page.value = 1
})

function protocolLabel(key: ProtocolFilter) {
  if (key === 'all') return t('tunnels.filterAll')
  return key.toUpperCase()
}

function openDetail(name: string) {
  router.push({name: 'tunnel-detail', params: {name}})
}

function onKeyOpen(evt: KeyboardEvent, name: string) {
  if (evt.key === 'Enter' || evt.key === ' ') {
    evt.preventDefault()
    openDetail(name)
  }
}

async function onDelete(name: string, evt: Event) {
  evt.stopPropagation()
  if (deleting.value) return
  deleting.value = name
  try {
    await kickProxy(name)
    await store.refresh()
    showToast('info', t('tunnels.deleteSuccess', {name}))
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e)
    showToast('error', msg || t('tunnels.deleteFailed', {name}))
  } finally {
    deleting.value = null
  }
}
</script>

<template>
  <section class="tunnel-list">
    <div class="list-toolbar" role="group" :aria-label="t('tunnels.filter')">
      <button
          v-for="key in PROTOCOLS"
          :key="key"
          type="button"
          class="filter-chip"
          :class="{ active: protocol === key }"
          @click="protocol = key"
      >
        <span>{{ protocolLabel(key) }}</span>
        <em>{{ typeCounts[key] }}</em>
      </button>

      <div class="search-wrap">
        <span class="search-icon" aria-hidden="true">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none"
               stroke="currentColor" stroke-width="2.2"
               stroke-linecap="round" stroke-linejoin="round">
            <circle cx="11" cy="11" r="8"/>
            <path d="M21 21l-4.35-4.35"/>
          </svg>
        </span>
        <input
            v-model="searchQuery"
            type="search"
            class="search-input"
            :placeholder="t('tunnels.searchPlaceholder')"
            :aria-label="t('tunnels.searchPlaceholder')"
        />
        <button
            v-if="searchQuery"
            type="button"
            class="search-clear"
            :aria-label="t('tunnels.searchClear')"
            @click="searchQuery = ''"
        >
          <svg width="12" height="12" viewBox="0 0 24 24" fill="none"
               stroke="currentColor" stroke-width="2.5"
               stroke-linecap="round" stroke-linejoin="round">
            <path d="M18 6L6 18M6 6l12 12"/>
          </svg>
        </button>
      </div>
    </div>

    <EmptyState
        v-if="!store.tunnels.length"
        type="tunnels"
        :title="t('tunnels.empty')"
    />
    <EmptyState
        v-else-if="searchQuery && !filtered.length"
        type="search"
        :title="t('tunnels.searchEmpty')"
    />
    <EmptyState
        v-else-if="!filtered.length"
        type="filter"
        :title="t('tunnels.filterEmpty')"
    />

    <article
        v-for="tunnel in pageItems"
        :key="`${tunnel.name}:${tunnel.sessionId}`"
        class="tunnel-card"
        role="button"
        tabindex="0"
        @click="openDetail(tunnel.name)"
        @keydown="onKeyOpen($event, tunnel.name)"
    >
      <div class="tunnel-main">
        <div class="tunnel-title">
          <h3 class="tunnel-name">{{ tunnel.name }}</h3>
          <span class="tunnel-type">{{ (tunnel.type || '—').toUpperCase() }}</span>
          <span
              v-if="isSharedPortTunnelType(tunnel.type)"
              class="tunnel-shared"
              :title="t('tunnels.sharedPort')"
          >{{ t('tunnels.sharedPort') }}</span>
          <span v-if="tunnel.origin === 'pushed'" class="tunnel-pushed">{{ t('tunnels.pushed') }}</span>
        </div>
        <div class="tunnel-meta">
          <span class="meta-endpoint">
            <em>{{ isHttpTunnelType(tunnel.type) ? t('tunnels.domain') : t('tunnels.port') }}</em>
            <code>{{ formatTunnelEndpoint(tunnel.type, tunnel.remoteAddr) }}</code>
          </span>
          <span class="meta-arrow" aria-hidden="true">→</span>
          <span class="meta-endpoint">
            <em>{{ t('tunnels.localAddr') }}</em>
            <code>{{ tunnel.localAddr || '—' }}</code>
          </span>
          <span>
            <em>{{ t('tunnels.activeConnections') }}</em>
            {{ tunnel.activeConnections ?? 0 }}
          </span>
          <span class="meta-client">
            <em>{{ t('tunnels.client') }}</em>
            {{ tunnel.sessionId || '—' }}
          </span>
        </div>
      </div>

      <div class="tunnel-side">
        <TrafficIO :traffic-in="tunnel.todayTrafficIn" :traffic-out="tunnel.todayTrafficOut"/>
        <HealthDot :health="tunnel.health"/>
        <StatusBadge
            :status="isOnline(tunnel.status) ? 'online' : 'offline'"
            :label="statusLabel(tunnel.status)"
        />
        <button
            v-if="!auth.isViewer"
            type="button"
            class="delete-btn"
            :disabled="deleting === tunnel.name"
            :title="t('tunnels.delete')"
            :aria-label="t('tunnels.delete')"
            @click="onDelete(tunnel.name, $event)"
        >
          <AppIcon name="kick"/>
        </button>
      </div>
    </article>

    <PaginationBar
        v-model:page="page"
        v-model:page-size="pageSize"
        :total="total"
    />
  </section>
</template>

<style scoped>
.tunnel-list {
  display: flex;
  flex-direction: column;
  gap: 0.75rem;
}

.list-toolbar {
  display: flex;
  flex-wrap: wrap;
  gap: 0.45rem;
  align-items: center;
}

.filter-chip {
  display: inline-flex;
  align-items: center;
  gap: 0.4rem;
  border: 1px solid var(--line);
  background: var(--panel);
  color: var(--muted);
  font: inherit;
  font-size: 0.78rem;
  font-weight: 650;
  padding: 0.38rem 0.75rem;
  border-radius: var(--radius-pill);
  cursor: pointer;
  box-shadow: var(--shadow);
  transition: border-color 0.15s ease,
  color 0.15s ease,
  background 0.15s ease;
}

.filter-chip em {
  font-style: normal;
  font-variant-numeric: tabular-nums;
  font-size: 0.72rem;
  font-weight: 600;
  min-width: 1.1rem;
  padding: 0.05rem 0.4rem;
  border-radius: var(--radius-pill);
  text-align: center;
  color: var(--muted);
  background: color-mix(in srgb, var(--muted) 12%, transparent);
}

.filter-chip:hover:not(.active) {
  color: var(--text);
  border-color: var(--line-strong);
}

.filter-chip.active {
  color: var(--accent-text);
  border-color: color-mix(in srgb, var(--accent) 35%, transparent);
  background: var(--accent-soft);
}

.filter-chip.active em {
  color: var(--accent-text);
  background: color-mix(in srgb, var(--accent) 18%, transparent);
}

/* ── Search ── */
.search-wrap {
  position: relative;
  display: inline-flex;
  align-items: center;
  margin-left: auto;
}

.search-icon {
  position: absolute;
  left: 0.6rem;
  color: var(--muted);
  display: flex;
  align-items: center;
  pointer-events: none;
  line-height: 1;
}

.search-input {
  height: 2rem;
  padding: 0 2rem 0 2rem;
  border: 1px solid var(--line);
  border-radius: var(--radius-pill);
  background: var(--panel);
  color: var(--text);
  font: inherit;
  font-size: 0.8rem;
  box-shadow: var(--shadow);
  width: 13rem;
  transition: border-color 0.15s ease, box-shadow 0.15s ease, width 0.2s ease;
  -webkit-appearance: none;
  appearance: none;
}
.search-input::-webkit-search-cancel-button { display: none; }

.search-input::placeholder { color: var(--muted); }

.search-input:focus {
  outline: none;
  border-color: color-mix(in srgb, var(--accent) 55%, transparent);
  box-shadow: 0 0 0 3px color-mix(in srgb, var(--accent) 12%, transparent);
  width: 16rem;
}

.search-clear {
  position: absolute;
  right: 0.5rem;
  display: flex;
  align-items: center;
  justify-content: center;
  width: 1.1rem;
  height: 1.1rem;
  border-radius: var(--radius-pill);
  background: color-mix(in srgb, var(--muted) 20%, transparent);
  color: var(--muted);
  border: none;
  padding: 0;
  cursor: pointer;
  transition: background 0.15s ease, color 0.15s ease;
}

.search-clear:hover {
  background: color-mix(in srgb, var(--muted) 35%, transparent);
  color: var(--text);
}

@media (max-width: 560px) {
  .search-wrap { margin-left: 0; width: 100%; }
  .search-input { width: 100%; }
  .search-input:focus { width: 100%; }
}

/* ── Cards ── */
.tunnel-card {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 1.25rem;
  padding: 1rem 1.2rem;
  background: var(--panel);
  border: 1px solid var(--line);
  border-radius: var(--radius);
  box-shadow: var(--shadow);
  cursor: pointer;
  transition: border-color 0.18s ease,
  box-shadow 0.18s ease,
  transform 0.18s ease;
}

.tunnel-card:hover {
  border-color: var(--line-strong);
  box-shadow: 0 6px 18px color-mix(in srgb, var(--text) 6%, transparent);
}

.tunnel-card:focus-visible {
  outline: 2px solid color-mix(in srgb, var(--accent) 55%, transparent);
  outline-offset: 2px;
}

.tunnel-main {
  min-width: 0;
  flex: 1;
  display: flex;
  flex-direction: column;
  gap: 0.45rem;
}

.tunnel-title {
  display: flex;
  align-items: baseline;
  flex-wrap: wrap;
  gap: 0.55rem;
}

.tunnel-name {
  margin: 0;
  font-size: 0.95rem;
  font-weight: 700;
  color: var(--text);
  letter-spacing: -0.01em;
}

.tunnel-type {
  font-size: 0.72rem;
  font-weight: 700;
  letter-spacing: 0.06em;
  color: var(--muted);
}

.tunnel-pushed {
  font-size: 0.72rem;
  font-weight: 600;
  padding: 0.1rem 0.4rem;
  border: 1px solid var(--border);
  border-radius: 999px;
  color: var(--muted);
}

.tunnel-shared {
  font-size: 0.72rem;
  font-weight: 600;
  padding: 0.1rem 0.4rem;
  border: 1px solid var(--border);
  border-radius: 999px;
  color: var(--muted);
}

.tunnel-meta {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: 0.35rem 1.15rem;
  font-size: 0.8rem;
  color: var(--text);
}

.tunnel-meta em {
  font-style: normal;
  color: var(--muted);
  margin-right: 0.3rem;
  font-weight: 500;
}

.meta-endpoint {
  display: inline-flex;
  align-items: baseline;
  min-width: 0;
}

.meta-endpoint code {
  font-family: 'IBM Plex Mono', ui-monospace, monospace;
  font-size: 0.78rem;
  font-weight: 600;
  color: var(--text);
  word-break: break-all;
}

.meta-arrow {
  color: var(--muted);
  font-size: 0.85rem;
  font-weight: 600;
  margin: 0 -0.55rem;
  user-select: none;
}

.meta-client {
  font-family: 'IBM Plex Mono', ui-monospace, monospace;
  font-size: 0.76rem;
  word-break: break-all;
}

@media (max-width: 560px) {
  .meta-arrow {
    display: none;
  }
}

.tunnel-side {
  display: flex;
  align-items: center;
  gap: 1.1rem;
  flex-shrink: 0;
}

.delete-btn {
  box-sizing: border-box;
  width: 1.85rem;
  height: 1.85rem;
  padding: 0;
  border-radius: var(--radius);
  border: 1px solid color-mix(in srgb, var(--danger, #ef4444) 45%, transparent);
  background: transparent;
  color: var(--danger, #ef4444);
  display: inline-grid;
  place-items: center;
  cursor: pointer;
  font-size: 1rem;
  transition: border-color 0.15s ease;
}

.delete-btn:hover:not(:disabled) {
  border-color: var(--danger, #ef4444);
}

.delete-btn:disabled {
  opacity: 0.45;
  cursor: wait;
}

@media (max-width: 720px) {
  .tunnel-card {
    flex-direction: column;
    align-items: stretch;
    gap: 0.85rem;
  }

  .tunnel-side {
    justify-content: space-between;
  }
}
</style>
