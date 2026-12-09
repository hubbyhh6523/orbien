<script setup lang="ts">
import {computed, ref, watch} from 'vue'
import {useRouter} from 'vue-router'
import AppIcon from '@/components/AppIcon.vue'
import EmptyState from '@/components/EmptyState.vue'
import OsBadge from '@/components/OsBadge.vue'
import PaginationBar from '@/components/PaginationBar.vue'
import StatusBadge from '@/components/StatusBadge.vue'
import {kickClient} from '@/api'
import {useDashboardStore} from '@/stores/dashboard'
import {useAuthStore} from '@/stores/auth'
import {useLocale} from '@/composables/useLocale'
import {usePresence} from '@/composables/usePresence'
import {useToast} from '@/composables/useToast'
import signalIcon from '@/assets/icon/signal.svg?raw'

type StatusFilter = 'all' | 'online' | 'offline'
type SortKey = 'default' | 'tunnels' | 'activeConnections' | 'uptime'
type SortDir = 'asc' | 'desc'

const FILTERS: StatusFilter[] = ['all', 'online', 'offline']
const SORT_KEYS: SortKey[] = ['default', 'tunnels', 'activeConnections', 'uptime']

const store = useDashboardStore()
const auth = useAuthStore()
const router = useRouter()
const {t} = useLocale()
const {isOnline, statusLabel, formatSeen} = usePresence()
const {show: showToast} = useToast()

const page = ref(1)
const pageSize = ref(10)
const statusFilter = ref<StatusFilter>('all')
const kicking = ref<string | null>(null)
const searchQuery = ref('')
const sortKey = ref<SortKey>('default')
const sortDir = ref<SortDir>('desc')

function toggleSort(key: SortKey) {
  if (key === 'default') {
    sortKey.value = 'default'
    sortDir.value = 'desc'
    return
  }
  if (sortKey.value === key) {
    sortDir.value = sortDir.value === 'desc' ? 'asc' : 'desc'
  } else {
    sortKey.value = key
    sortDir.value = 'desc'
  }
}

const filtered = computed(() => {
  let list = store.clients
  if (statusFilter.value === 'online') list = list.filter((c) => isOnline(c.status))
  else if (statusFilter.value === 'offline') list = list.filter((c) => !isOnline(c.status))
  const q = searchQuery.value.trim().toLowerCase()
  if (q) {
    list = list.filter(
      (c) =>
        c.sessionId?.toLowerCase().includes(q) ||
        c.hostname?.toLowerCase().includes(q) ||
        c.clientIP?.toLowerCase().includes(q) ||
        c.user?.toLowerCase().includes(q),
    )
  }
  if (sortKey.value === 'default') return list
  const dir = sortDir.value === 'desc' ? -1 : 1
  return [...list].sort((a, b) => {
    if (sortKey.value === 'tunnels') return ((a.tunnelCount ?? 0) - (b.tunnelCount ?? 0)) * dir
    if (sortKey.value === 'activeConnections') return ((a.activeConnections ?? 0) - (b.activeConnections ?? 0)) * dir
    if (sortKey.value === 'uptime') return ((a.connectedSecs ?? 0) - (b.connectedSecs ?? 0)) * dir
    return 0
  })
})

const total = computed(() => filtered.value.length)

const pageItems = computed(() => {
  const start = (page.value - 1) * pageSize.value
  return filtered.value.slice(start, start + pageSize.value)
})

const statusCounts = computed(() => {
  let online = 0
  let offline = 0
  for (const c of store.clients) {
    if (isOnline(c.status)) online += 1
    else offline += 1
  }
  return {
    all: store.clients.length,
    online,
    offline,
  } as Record<StatusFilter, number>
})

watch([total, pageSize, statusFilter], () => {
  const maxPage = Math.max(1, Math.ceil(total.value / Math.max(pageSize.value, 1)))
  if (page.value > maxPage) page.value = maxPage
})

watch(statusFilter, () => {
  page.value = 1
})

watch(searchQuery, () => {
  page.value = 1
})

function filterLabel(key: StatusFilter) {
  if (key === 'all') return t('clients.filterAll')
  if (key === 'online') return t('status.online')
  return t('status.offline')
}

function sortLabel(key: SortKey) {
  if (key === 'default') return t('clients.sortDefault')
  if (key === 'tunnels') return t('clients.sortTunnels')
  if (key === 'activeConnections') return t('clients.sortConnections')
  return t('clients.sortUptime')
}

function openDetail(sessionId: string) {
  router.push({name: 'client-detail', params: {sessionId}})
}

function onKeyOpen(evt: KeyboardEvent, sessionId: string) {
  if (evt.key === 'Enter' || evt.key === ' ') {
    evt.preventDefault()
    openDetail(sessionId)
  }
}

async function onKick(sessionId: string, evt: Event) {
  evt.stopPropagation()
  if (kicking.value) return

  kicking.value = sessionId
  try {
    await kickClient(sessionId)
    await store.refresh()
    showToast('info', t('clients.kickSuccess'))
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e)
    showToast('error', t('clients.kickFailed', {msg}))
  } finally {
    kicking.value = null
  }
}
</script>

<template>
  <section class="client-list">
    <div class="list-toolbar" role="group" :aria-label="t('clients.filter')">
      <button
          v-for="key in FILTERS"
          :key="key"
          type="button"
          class="filter-chip"
          :class="{ active: statusFilter === key }"
          @click="statusFilter = key"
      >
        <span>{{ filterLabel(key) }}</span>
        <em>{{ statusCounts[key] }}</em>
      </button>

      <!-- sort buttons -->
      <div class="sort-wrap" role="group" :aria-label="t('clients.sort')">
        <button
            v-for="key in SORT_KEYS"
            :key="key"
            type="button"
            class="sort-chip"
            :class="{ active: sortKey === key }"
            :aria-pressed="sortKey === key"
            @click="toggleSort(key)"
        >
          {{ sortLabel(key) }}
          <span
              v-if="sortKey === key && key !== 'default'"
              class="sort-arrow"
              :class="{ asc: sortDir === 'asc' }"
              aria-hidden="true"
          >↓</span>
        </button>
      </div>

      <div class="search-wrap">
        <span class="search-icon" aria-hidden="true">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none"
               stroke="currentColor" stroke-width="2.2"
               stroke-linecap="round" stroke-linejoin="round">
            <circle cx="11" cy="11" r="8"/>
            <line x1="21" y1="21" x2="16.65" y2="16.65"/>
          </svg>
        </span>
        <input
            v-model="searchQuery"
            type="search"
            class="search-input"
            :placeholder="t('clients.search')"
            :aria-label="t('clients.search')"
        />
        <button
            v-if="searchQuery"
            type="button"
            class="search-clear"
            :aria-label="t('clients.searchClear')"
            @click="searchQuery = ''"
        >
          <svg width="12" height="12" viewBox="0 0 24 24" fill="none"
               stroke="currentColor" stroke-width="2.5"
               stroke-linecap="round">
            <line x1="18" y1="6" x2="6" y2="18"/>
            <line x1="6" y1="6" x2="18" y2="18"/>
          </svg>
        </button>
      </div>
    </div>

    <EmptyState
        v-if="!store.clients.length"
        type="clients"
        :title="t('clients.empty')"
    />
    <EmptyState
        v-else-if="!filtered.length && searchQuery"
        type="search"
        :title="t('clients.searchEmpty')"
    />
    <EmptyState
        v-else-if="!filtered.length"
        type="filter"
        :title="t('clients.filterEmpty')"
    />

    <article
        v-for="c in pageItems"
        :key="c.sessionId"
        class="client-card"
        :class="{ offline: !isOnline(c.status) }"
        role="button"
        tabindex="0"
        :aria-label="t('clients.detail')"
        @click="openDetail(c.sessionId)"
        @keydown="onKeyOpen($event, c.sessionId)"
    >
      <div class="client-left">
        <div class="os-avatar" :class="{ online: isOnline(c.status) }" aria-hidden="true">
          <OsBadge :os="c.os" :arch="c.arch" icon-only/>
          <span class="dot"/>
        </div>

        <div class="client-body">
          <div class="client-title">
            <h3 class="client-id">{{ c.sessionId }}</h3>
            <span v-if="c.hostname" class="tag">{{ c.hostname }}</span>
            <span v-if="c.user" class="tag">{{ c.user }}</span>
            <span v-if="c.version" class="tag">v{{ c.version }}</span>
            <span class="tag soft">
              {{ t('clients.tunnels') }} {{ c.tunnelCount ?? 0 }}
            </span>
            <span
                v-if="(c.reconnectCount ?? 0) > 0"
                class="tag soft"
                :title="t('clients.reconnectsBadge', {n: c.reconnectCount})"
            >
              ↻ {{ c.reconnectCount }}
            </span>
          </div>
          <div class="client-meta">
            <span>
              {{ t('clients.ip') }}
              <strong class="mono">{{ c.clientIP || '—' }}</strong>
            </span>
            <OsBadge :os="c.os" :arch="c.arch" text-only/>
            <span class="seen">
              <span class="seen-icon" aria-hidden="true" v-html="signalIcon"/>
              {{ formatSeen(c.connectedSecs, isOnline(c.status)) }}
            </span>
          </div>
        </div>
      </div>

      <div class="client-right">
        <button
            v-if="isOnline(c.status) && !auth.isViewer"
            type="button"
            class="kick-btn"
            :disabled="kicking === c.sessionId"
            :title="t('clients.kick')"
            :aria-label="t('clients.kick')"
            @click="onKick(c.sessionId, $event)"
        >
          <AppIcon name="kick"/>
        </button>
        <StatusBadge
            :status="isOnline(c.status) ? 'online' : 'offline'"
            :label="statusLabel(c.status)"
        />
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
.client-list {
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

/* ── sort chips ── */
.sort-wrap {
  display: inline-flex;
  align-items: center;
  gap: 0.3rem;
  padding: 0.2rem 0.35rem;
  border: 1px solid var(--line);
  border-radius: var(--radius-pill);
  background: var(--panel);
  box-shadow: var(--shadow);
}

.sort-chip {
  display: inline-flex;
  align-items: center;
  gap: 0.25rem;
  border: none;
  background: transparent;
  color: var(--muted);
  font: inherit;
  font-size: 0.75rem;
  font-weight: 600;
  padding: 0.18rem 0.55rem;
  border-radius: var(--radius-pill);
  cursor: pointer;
  transition: color 0.15s ease, background 0.15s ease;
}

.sort-chip:hover:not(.active) {
  color: var(--text);
  background: color-mix(in srgb, var(--muted) 10%, transparent);
}

.sort-chip.active {
  color: var(--accent-text);
  background: color-mix(in srgb, var(--accent) 14%, transparent);
}

.sort-arrow {
  display: inline-block;
  font-size: 0.7rem;
  line-height: 1;
  transition: transform 0.18s ease;
}

.sort-arrow.asc {
  transform: rotate(180deg);
}

/* ── search box ── */
.search-wrap {
  position: relative;
  display: inline-flex;
  align-items: center;
  margin-left: auto;
}

.search-icon {
  position: absolute;
  left: 0.55rem;
  display: inline-grid;
  place-items: center;
  color: var(--muted);
  pointer-events: none;
  line-height: 0;
}

.search-input {
  height: 2rem;
  width: 13rem;
  padding: 0 1.8rem 0 1.9rem;
  border: 1px solid var(--line);
  border-radius: var(--radius-pill);
  background: var(--panel);
  color: var(--text);
  font: inherit;
  font-size: 0.78rem;
  box-shadow: var(--shadow);
  transition: width 0.2s ease, border-color 0.15s ease, box-shadow 0.15s ease;
  appearance: none;
}

.search-input::-webkit-search-cancel-button {
  display: none;
}

.search-input::placeholder {
  color: var(--muted);
  opacity: 0.7;
}

.search-input:focus {
  outline: none;
  width: 16rem;
  border-color: color-mix(in srgb, var(--accent) 55%, transparent);
  box-shadow: 0 0 0 3px color-mix(in srgb, var(--accent) 14%, transparent);
}

.search-clear {
  position: absolute;
  right: 0.45rem;
  display: inline-grid;
  place-items: center;
  width: 1.2rem;
  height: 1.2rem;
  border-radius: var(--radius-pill);
  color: var(--muted);
  background: transparent;
  border: none;
  cursor: pointer;
  padding: 0;
  transition: color 0.15s ease, background 0.15s ease;
}

.search-clear:hover {
  color: var(--text);
  background: color-mix(in srgb, var(--muted) 14%, transparent);
}

.client-card {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 1rem;
  padding: 1rem 1.15rem;
  background: var(--panel);
  border: 1px solid var(--line);
  border-radius: var(--radius);
  box-shadow: var(--shadow);
  cursor: pointer;
  transition: border-color 0.18s ease, box-shadow 0.18s ease, background 0.18s ease;
}

.client-card:hover {
  border-color: var(--line-strong);
  background: var(--panel-hover);
}

.client-card:focus-visible {
  outline: none;
  box-shadow: var(--focus-ring);
}

.client-card.offline {
  opacity: 0.92;
}

.client-left {
  display: flex;
  align-items: flex-start;
  gap: 0.85rem;
  min-width: 0;
  flex: 1;
}

.os-avatar {
  position: relative;
  width: 2.45rem;
  height: 2.45rem;
  border-radius: var(--radius);
  display: grid;
  place-items: center;
  flex-shrink: 0;
  background: color-mix(in srgb, var(--muted) 10%, transparent);
  border: 1px solid color-mix(in srgb, var(--muted) 14%, transparent);
}

.os-avatar.online {
  background: var(--accent-soft);
  border-color: color-mix(in srgb, var(--accent) 22%, transparent);
}

.os-avatar :deep(.os-icon) {
  width: 1.25rem;
  height: 1.25rem;
}

.os-avatar .dot {
  position: absolute;
  right: -0.12rem;
  bottom: -0.12rem;
  width: 0.52rem;
  height: 0.52rem;
  border-radius: var(--radius-circle);
  background: var(--muted);
  border: 2px solid var(--panel);
  box-sizing: content-box;
}

.os-avatar.online .dot {
  background: var(--accent);
  box-shadow: 0 0 0 2px color-mix(in srgb, var(--accent) 18%, transparent);
  animation: pulse-dot 2s ease-in-out infinite;
}

@keyframes pulse-dot {
  0%,
  100% {
    box-shadow: 0 0 0 2px color-mix(in srgb, var(--accent) 18%, transparent);
    opacity: 1;
  }
  50% {
    box-shadow: 0 0 0 4px color-mix(in srgb, var(--accent) 8%, transparent);
    opacity: 0.85;
  }
}

.client-body {
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 0.4rem;
}

.client-title {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 0.4rem;
}

.client-id {
  margin: 0;
  font-size: 1rem;
  font-weight: 700;
  font-family: 'IBM Plex Mono', ui-monospace, monospace;
  letter-spacing: -0.01em;
  color: var(--text);
}

.tag {
  display: inline-flex;
  align-items: center;
  padding: 0.12rem 0.5rem;
  border-radius: var(--radius-pill);
  font-size: 0.72rem;
  font-weight: 600;
  color: var(--muted);
  background: color-mix(in srgb, var(--muted) 10%, transparent);
  border: 1px solid color-mix(in srgb, var(--muted) 14%, transparent);
}

.tag.soft {
  font-weight: 550;
}

.client-meta {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 0.75rem 1.1rem;
  font-size: 0.8rem;
  color: var(--muted);
}

.client-meta strong {
  font-weight: 600;
  color: var(--text-secondary, var(--text));
  margin-left: 0.25rem;
}

.mono {
  font-family: 'IBM Plex Mono', ui-monospace, monospace;
  font-size: 0.78rem;
}

.seen {
  display: inline-flex;
  align-items: center;
  gap: 0.3rem;
}

.seen-icon {
  width: 0.82rem;
  height: 0.82rem;
  display: inline-grid;
  place-items: center;
  line-height: 0;
  color: inherit;
  opacity: 0.85;
  flex-shrink: 0;
}

.seen-icon :deep(svg) {
  width: 100%;
  height: 100%;
  display: block;
  fill: currentColor;
  stroke: none;
}

.client-right {
  display: flex;
  align-items: center;
  gap: 0.65rem;
  flex-shrink: 0;
}

.kick-btn {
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

.kick-btn:hover:not(:disabled) {
  border-color: var(--danger, #ef4444);
}

.kick-btn:disabled {
  opacity: 0.45;
  cursor: wait;
}

@media (max-width: 720px) {
  .client-card {
    flex-direction: column;
    align-items: stretch;
  }

  .client-right {
    align-self: flex-end;
  }
}

@media (max-width: 560px) {
  .sort-wrap {
    width: 100%;
    justify-content: space-between;
  }

  .search-wrap {
    width: 100%;
    margin-left: 0;
  }

  .search-input {
    width: 100%;
  }

  .search-input:focus {
    width: 100%;
  }
}
</style>
