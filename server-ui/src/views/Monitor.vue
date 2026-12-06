<script setup lang="ts">
import {computed, ref} from 'vue'
import ConfigValue from '@/components/ConfigValue.vue'
import DonutChart, {type ChartSlice} from '@/components/DonutChart.vue'
import EmptyText from '@/components/EmptyText.vue'
import SectionCard from '@/components/SectionCard.vue'
import StatCard from '@/components/StatCard.vue'
import TrafficChart from '@/components/TrafficChart.vue'
import TrafficSummary from '@/components/TrafficSummary.vue'
import type {TrafficRange} from '@/api/client'
import {useDashboardStore} from '@/stores/dashboard'
import {useLocale} from '@/composables/useLocale'
import {isUnsetPort, isUnsetText} from '@/utils/format'

const store = useDashboardStore()
const {t} = useLocale()
const trafficRange = ref<TrafficRange>('24h')
const chartVariant = ref<'bar' | 'line'>('line')

const TUNNEL_COLORS: Record<string, string> = {
  http: '#3b82f6',
  https: '#93c5fd',
  tcp: '#cbd5e1',
  udp: '#2dd4bf',
}

const FALLBACK_COLORS = ['#60a5fa', '#34d399', '#fbbf24', '#f87171', '#818cf8', '#94a3b8']

const cfg = computed(() => store.info?.config)
const status = computed(() => store.info?.status)
const tokenMetricsRaw = computed(() => store.tokens ?? [])

const tokenSortKey = ref<'activeConns' | 'token'>('activeConns')
const tokenSortDir = ref<'desc' | 'asc'>('desc')

const tokenMetrics = computed(() => {
  const list = [...tokenMetricsRaw.value]
  const key = tokenSortKey.value
  const dir = tokenSortDir.value
  list.sort((a, b) => {
    if (key === 'activeConns') {
      const av = a.activeConns ?? 0
      const bv = b.activeConns ?? 0
      return dir === 'desc' ? bv - av : av - bv
    }
    const at = a.token || ''
    const bt = b.token || ''
    return dir === 'desc' ? bt.localeCompare(at) : at.localeCompare(bt)
  })
  return list
})

const trafficIn = computed(() => status.value?.totalTrafficIn ?? 0)
const trafficOut = computed(() => status.value?.totalTrafficOut ?? 0)

const onlineClients = computed(() => status.value?.clientCounts ?? 0)
const totalClients = computed(() =>
    Math.max(status.value?.totalClientCounts ?? 0, onlineClients.value),
)

const tunnelTotal = computed(() => {
  const m = status.value?.tunnelTypeCount || {}
  return Object.values(m).reduce((a, b) => a + b, 0)
})

const chartSlices = computed<ChartSlice[]>(() => {
  const m = status.value?.tunnelTypeCount || {}
  const entries = Object.entries(m).sort(([a], [b]) => a.localeCompare(b))
  return entries.map(([key, value], i) => ({
    key,
    label: key,
    value,
    color: TUNNEL_COLORS[key.toLowerCase()] ?? FALLBACK_COLORS[i % FALLBACK_COLORS.length]!,
  }))
})

function formatHeartbeat(secs: number | undefined | null): string {
  if (secs == null) return '—'
  if (secs < 0) return t('common.disabled')
  return `${secs}s`
}

function formatRuleList(values: Array<string | number> | undefined | null): string {
  if (!values || values.length === 0) return t('monitor.noRestriction')
  return values.join(', ')
}

type ConfigValueType = 'text' | 'port' | 'bool' | 'raw'

interface ConfigField {
  key: string
  label: string
  type: ConfigValueType
  value: string | number | boolean | null
}

const configFields = computed<ConfigField[]>(() => {
  const c = cfg.value
  if (!c) return []

  const fields: ConfigField[] = []

  const version = store.info?.version?.trim()
  if (version) {
    fields.push({
      key: 'version',
      label: t('monitor.version'),
      type: 'raw',
      value: version,
    })
  }

  fields.push({
    key: 'listen',
    label: t('monitor.listen'),
    type: 'raw',
    value: c.listen || '—',
  })

  if (!isUnsetPort(c.kcpPort)) {
    fields.push({
      key: 'kcp',
      label: t('monitor.kcpPort'),
      type: 'port',
      value: c.kcpPort,
    })
  }
  if (!isUnsetPort(c.quicPort)) {
    fields.push({
      key: 'quic',
      label: t('monitor.quicPort'),
      type: 'port',
      value: c.quicPort,
    })
  }
  if (!isUnsetPort(c.httpGwPort)) {
    fields.push({
      key: 'http',
      label: t('monitor.httpGwPort'),
      type: 'port',
      value: c.httpGwPort,
    })
  }
  if (!isUnsetPort(c.httpsGwPort)) {
    fields.push({
      key: 'https',
      label: t('monitor.httpsGwPort'),
      type: 'port',
      value: c.httpsGwPort,
    })
  }
  if (!isUnsetText(c.rootDomain ?? '')) {
    fields.push({
      key: 'rootDomain',
      label: t('monitor.rootDomain'),
      type: 'text',
      value: c.rootDomain,
    })
  }

  fields.push(
      {
        key: 'mux',
        label: t('monitor.tcpMux'),
        type: 'bool',
        value: c.tcpMux,
      },
      {
        key: 'tls',
        label: t('monitor.tlsForce'),
        type: 'bool',
        value: c.tlsForce,
      },
      {
        key: 'pool',
        label: t('monitor.maxConnPool'),
        type: 'raw',
        value: c.maxConnPool ?? 0,
      },
      {
        key: 'heartbeat',
        label: t('monitor.heartbeatTimeout'),
        type: 'raw',
        value: formatHeartbeat(c.heartbeatTimeout),
      },
  )
  return fields
})
</script>

<template>
  <div class="monitor">
    <!-- ── KPI row ── -->
    <section class="kpi-grid" aria-label="Overview metrics">
      <StatCard :label="t('overview.totalClients')" icon="users" tone="blue">
        {{ totalClients }}
      </StatCard>
      <StatCard :label="t('overview.onlineClients')" icon="user" tone="green">
        {{ onlineClients }}
      </StatCard>
      <StatCard :label="t('overview.tunnels')" icon="tunnels" tone="violet">
        {{ tunnelTotal }}
      </StatCard>
      <StatCard :label="t('overview.connections')" icon="link" tone="orange">
        {{ status?.activeConnections ?? 0 }}
      </StatCard>
    </section>

    <!-- ── Traffic + Proxy distribution ── -->
    <div class="middle-row">
      <SectionCard class="panel traffic-panel" :title="t('traffic.network')">
        <template #extra>
          <span class="badge">{{ t('traffic.total') }}</span>
        </template>
        <TrafficSummary :traffic-in="trafficIn" :traffic-out="trafficOut"/>
      </SectionCard>

      <SectionCard class="panel" :title="t('monitor.tunnelDist')">
        <DonutChart :slices="chartSlices"/>
      </SectionCard>
    </div>

    <!-- ── Traffic history ── -->
    <SectionCard class="history-panel" :title="t('traffic.historyAll')">
      <template #extra>
        <div class="chart-toolbar">
          <div class="seg" role="group" :aria-label="t('traffic.chartType')">
            <button type="button" class="seg-btn" :class="{active: chartVariant==='line'}" @click="chartVariant='line'">{{ t('traffic.chartLine') }}</button>
            <button type="button" class="seg-btn" :class="{active: chartVariant==='bar'}" @click="chartVariant='bar'">{{ t('traffic.chartBar') }}</button>
          </div>
          <div class="seg" role="group" :aria-label="t('traffic.range')">
            <button type="button" class="seg-btn" :class="{active: trafficRange==='24h'}" @click="trafficRange='24h'">{{ t('traffic.range24h') }}</button>
            <button type="button" class="seg-btn" :class="{active: trafficRange==='7d'}" @click="trafficRange='7d'">{{ t('traffic.range7d') }}</button>
          </div>
        </div>
      </template>
      <TrafficChart :variant="chartVariant" :range="trafficRange" :refresh-ms="5000"/>
    </SectionCard>

    <!-- ── Server config + token metrics ── -->
    <div class="bottom-row">
      <SectionCard class="config-panel" :title="t('monitor.serverConfig')">
        <div v-if="configFields.length" class="config-grid">
          <div v-for="field in configFields" :key="field.key" class="config-row">
            <span class="config-label">{{ field.label }}</span>
            <span class="config-val"><ConfigValue :type="field.type" :value="field.value"/></span>
          </div>
        </div>
        <EmptyText v-else :title="t('overview.emptyConfig')" />
      </SectionCard>

      <SectionCard class="token-panel" :title="t('monitor.tokenConns')">
        <template #extra>
          <span class="badge">{{ tokenMetricsRaw.length }}</span>
        </template>
        <div v-if="tokenMetricsRaw.length" class="token-table-wrap">
          <div class="token-table-head token-grid">
            <span>{{ t('monitor.token') }}</span>
            <span class="sort-cell">
              {{ t('monitor.activeConns') }}
              <button
                  type="button"
                  class="sort-btn"
                  :aria-label="t('monitor.sortByConns')"
                  @click="() => {
                    tokenSortKey = 'activeConns'
                    tokenSortDir = tokenSortDir === 'desc' ? 'asc' : 'desc'
                  }"
              >
                <span class="sort-icon" :class="tokenSortKey === 'activeConns' ? tokenSortDir : ''">⇅</span>
              </button>
            </span>
            <span class="sort-cell">
              {{ t('monitor.allowedTunnels') }}
            </span>
            <span>{{ t('monitor.allowedProtocols') }}</span>
            <span>{{ t('monitor.allowedRemotePorts') }}</span>
          </div>
          <div class="token-table-body">
            <div v-for="item in tokenMetrics" :key="item.token" class="token-row token-grid">
              <span class="token-name" :title="item.token">{{ item.token }}</span>
              <span class="token-count">{{ item.activeConns }}</span>
              <span class="token-rules" :title="formatRuleList(item.allowedTunnels)">{{ formatRuleList(item.allowedTunnels) }}</span>
              <span class="token-rules" :title="formatRuleList(item.allowedProtocols)">{{ formatRuleList(item.allowedProtocols) }}</span>
              <span class="token-rules" :title="formatRuleList(item.allowedRemotePorts)">{{ formatRuleList(item.allowedRemotePorts) }}</span>
            </div>
          </div>
        </div>
        <EmptyText v-else :title="t('monitor.emptyTokens')" />
      </SectionCard>
    </div>
  </div>
</template>

<style scoped>
.monitor {
  display: flex;
  flex-direction: column;
  gap: 1.1rem;
  animation: page-in 0.35s ease both;
}

@keyframes page-in {
  from { opacity: 0; transform: translateY(6px); }
  to   { opacity: 1; transform: translateY(0); }
}

/* KPI grid */
.kpi-grid {
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  gap: 1rem;
  margin: 0;
}

/* Middle row */
.middle-row {
  display: grid;
  grid-template-columns: minmax(280px, 1.1fr) minmax(240px, 0.9fr);
  gap: 1rem;
  align-items: stretch;
}

.panel { height: 100%; }

.bottom-row {
  display: grid;
  grid-template-columns: minmax(320px, 1.25fr) minmax(260px, 0.75fr);
  gap: 1rem;
  align-items: stretch;
}

/* Badge */
.badge {
  display: inline-flex;
  align-items: center;
  padding: 0.18rem 0.55rem;
  border-radius: var(--radius-pill);
  font-size: 0.78rem;
  font-weight: 600;
  color: var(--accent-text);
  background: var(--accent-soft);
  border: 1px solid color-mix(in srgb, var(--accent) 28%, transparent);
  letter-spacing: 0.01em;
}

/* Chart toolbar */
.chart-toolbar {
  display: inline-flex;
  flex-wrap: wrap;
  gap: 0.45rem;
  justify-content: flex-end;
}

.seg {
  display: inline-flex;
  padding: 2px;
  border-radius: var(--radius-pill);
  background: color-mix(in srgb, var(--muted) 10%, transparent);
  border: 1px solid var(--line);
}

.seg-btn {
  border: 0;
  background: transparent;
  color: var(--muted);
  font: inherit;
  font-size: 0.75rem;
  font-weight: 600;
  padding: 0.28rem 0.7rem;
  border-radius: var(--radius-pill);
  cursor: pointer;
  transition: color 0.15s, background 0.15s, box-shadow 0.15s;
}

.seg-btn.active {
  color: var(--text);
  background: var(--panel);
  box-shadow: 0 1px 3px rgba(0,0,0,0.3);
}

.seg-btn:hover:not(.active) { color: var(--text); }

/* Config grid */
.config-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 0;
}

.config-row {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 0.5rem;
  padding: 0.58rem 0.65rem;
  border-bottom: 1px solid var(--line);
  border-radius: 0;
  transition: background 0.15s;
}

.config-row:hover { background: color-mix(in srgb, var(--muted) 5%, transparent); }
.config-row:last-child, .config-row:nth-last-child(2):nth-child(odd) { border-bottom: none; }
.config-row:nth-child(odd) { border-right: 1px solid var(--line); }

.config-label {
  font-size: 0.8rem;
  color: var(--muted);
  font-weight: 500;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.config-val {
  font-size: 0.82rem;
  font-weight: 600;
  color: var(--text);
  font-variant-numeric: tabular-nums;
  text-align: right;
}

.token-table-wrap { display: flex; flex-direction: column; }
.token-table-head, .token-row { display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: 0.75rem; align-items: center; }
.token-table-head { padding: 0.2rem 0.2rem 0.55rem; color: var(--muted); font-size: 0.76rem; font-weight: 600; }
.token-table-body { display: flex; flex-direction: column; border-top: 1px solid var(--line); }
.token-row { padding: 0.7rem 0.2rem; border-bottom: 1px solid var(--line); }
.token-row:last-child { border-bottom: none; }
.token-name { min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: 0.84rem; font-weight: 600; color: var(--text); }
.token-count { display: inline-flex; align-items: center; justify-content: center; min-width: 2rem; padding: 0.15rem 0.5rem; border-radius: 999px; background: color-mix(in srgb, var(--accent) 14%, transparent); color: var(--accent-text); font-size: 0.78rem; font-weight: 700; font-variant-numeric: tabular-nums; }

.sort-cell {
  display: inline-flex;
  align-items: center;
  gap: 0.25rem;
}

.sort-btn {
  border: 0;
  padding: 0;
  background: transparent;
  cursor: pointer;
  color: var(--muted);
}

.sort-icon {
  font-size: 0.75rem;
  opacity: 0.6;
}

.sort-icon.asc { transform: rotate(180deg); }
.sort-icon.desc { transform: rotate(0deg); }

/* Responsive */
@media (max-width: 1200px) {
  .kpi-grid { grid-template-columns: 1fr 1fr; }
}
@media (max-width: 1000px) {
  .middle-row { grid-template-columns: 1fr; }
  .bottom-row { grid-template-columns: 1fr; }
}
@media (max-width: 900px) {
  .token-grid { grid-template-columns: minmax(120px, 1fr) auto; }
  .token-grid > :nth-child(n+3) { grid-column: 1 / -1; }
}
@media (max-width: 640px) {
  .kpi-grid { grid-template-columns: 1fr 1fr; }
  .config-grid { grid-template-columns: 1fr; }
  .config-row:nth-child(odd) { border-right: none; }
}
@media (max-width: 400px) {
  .kpi-grid { grid-template-columns: 1fr; }
}
</style>
